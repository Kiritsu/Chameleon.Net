using System.Collections.Frozen;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using Chameleon.Net.Http.Http1;
using Chameleon.Net.Http.Http2;
using Chameleon.Net.Http.Http3;

namespace Chameleon.Net.Http;

/// <summary>The span and metrics of one request, with the names, units and buckets <see cref="SocketsHttpHandler"/> uses.
/// See <see cref="ChameleonTelemetry"/> for what is deliberately left out.</summary>
internal static class RequestTelemetry
{
    internal static readonly Meter Meter = new(ChameleonTelemetry.MeterName);

    /// <summary>OpenTelemetry's recommended buckets for <c>http.client.request.duration</c>.</summary>
    private static readonly InstrumentAdvice<double> RequestBuckets = new()
    {
        HistogramBucketBoundaries = [0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10],
    };

    private static readonly ActivitySource Source = new(ChameleonTelemetry.ActivitySourceName);

    private static readonly Histogram<double> Duration = Meter.CreateHistogram(
        "http.client.request.duration", "s", "Duration of HTTP client requests.", tags: null, RequestBuckets);

    private static readonly UpDownCounter<long> ActiveRequests = Meter.CreateUpDownCounter<long>(
        "http.client.active_requests", "{request}", "Number of outbound HTTP requests that are currently active on the client.");

    private static readonly Histogram<double> TimeInQueue = Meter.CreateHistogram(
        "http.client.request.time_in_queue", "s", "The amount of time requests spent waiting for an available connection.", tags: null, RequestBuckets);

    /// <summary>Methods reported as they are; any other becomes <c>_OTHER</c>, so callers can't blow up the number of time series.</summary>
    private static readonly FrozenSet<string> KnownMethods = FrozenSet.Create(StringComparer.OrdinalIgnoreCase,
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH", "QUERY");

    public static bool IsEnabled => Source.HasListeners() || Duration.Enabled || ActiveRequests.Enabled;

    /// <param name="uri">The request's absolute http(s) URI; <paramref name="send"/> may not change it.</param>
    /// <param name="resendCount">How many requests came before this one: redirects, and answers that asked for client hints.</param>
    public static async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Uri uri, int resendCount, Func<Task<HttpResponseMessage>> send)
    {
        var method = MethodName(request.Method.Method);
        var tags = new TagList
        {
            { "http.request.method", method ?? "_OTHER" },
            { "server.address", HttpUris.ConnectHost(uri) },
            { "server.port", HttpUris.Port(uri) },
            { "url.scheme", uri.Scheme },
        };

        // Decided once: a listener that comes or goes meanwhile must not unbalance the counter.
        var countActive = ActiveRequests.Enabled;
        if (countActive)
        {
            ActiveRequests.Add(1, tags);
        }

        using var activity = StartActivity(request, uri, method, resendCount, tags);
        var started = Stopwatch.GetTimestamp();
        HttpResponseMessage? response = null;
        string? errorType = null;
        try
        {
            response = await send().ConfigureAwait(false);
            errorType = (int)response.StatusCode >= 400 ? StatusCode(response).ToString(CultureInfo.InvariantCulture) : null;
            return response;
        }
        catch (Exception exception)
        {
            errorType = ErrorType(exception);
            throw;
        }
        finally
        {
            if (countActive)
            {
                ActiveRequests.Add(-1, tags);
            }

            var outcome = new TagList();
            if (response is not null)
            {
                outcome.Add("http.response.status_code", StatusCode(response));
                outcome.Add("network.protocol.version", ProtocolVersion(response.Version));
            }

            if (errorType is not null)
            {
                outcome.Add("error.type", errorType);
                activity?.SetStatus(ActivityStatusCode.Error);
            }

            foreach (var (name, value) in outcome)
            {
                activity?.SetTag(name, value);
                tags.Add(name, value);
            }

            // Before the span ends, so that exemplars can refer to it.
            Duration.Record(Stopwatch.GetElapsedTime(started).TotalSeconds, tags);
        }
    }

    /// <summary>The request had to wait for <paramref name="connection"/>, usually because it had to be opened first.</summary>
    /// <param name="queuedAt">The <see cref="Stopwatch"/> timestamp when the wait began.</param>
    public static void LeftQueue(HttpRequestMessage request, Origin origin, IHttpConnection connection, long queuedAt)
    {
        if (!TimeInQueue.Enabled)
        {
            return;
        }

        var tags = new TagList
        {
            { "http.request.method", MethodName(request.Method.Method) ?? "_OTHER" },
            { "server.address", origin.Host },
            { "server.port", origin.Port },
            { "url.scheme", origin.Scheme },
        };
        if (connection switch { Http1Connection => "1.1", Http2Connection => "2", Http3Connection => "3", _ => null } is { } version)
        {
            tags.Add("network.protocol.version", version);
        }

        TimeInQueue.Record(Stopwatch.GetElapsedTime(queuedAt).TotalSeconds, tags);
    }

    private static Activity? StartActivity(HttpRequestMessage request, Uri uri, string? method, int resendCount, TagList tags)
    {
        if (!Source.HasListeners())
        {
            return null;
        }

        // Given at creation, so samplers can decide on them.
        tags.Add("url.full", Redacted(uri));
        if (method != request.Method.Method)
        {
            tags.Add("http.request.method_original", request.Method.Method);
        }

        if (resendCount > 0)
        {
            tags.Add("http.request.resend_count", resendCount);
        }

        return Source.StartActivity(method ?? "HTTP", ActivityKind.Client, default(ActivityContext), tags);
    }

    /// <summary>Without user info and fragment, and with <c>*</c> for the query, as <see cref="SocketsHttpHandler"/> reports it.</summary>
    private static string Redacted(Uri uri) =>
        $"{uri.Scheme}://{HttpUris.Authority(uri)}{uri.AbsolutePath}{(uri.Query.Length > 0 ? "?*" : string.Empty)}";

    private static string? MethodName(string method) => KnownMethods.TryGetValue(method, out var known) ? known : null;

    private static int StatusCode(HttpResponseMessage response) => (int)response.StatusCode;

    private static string ProtocolVersion(Version version) => version.Minor == 0 && version.Major >= 2
        ? version.Major.ToString(CultureInfo.InvariantCulture)
        : version.ToString(2);

    /// <summary>The type and never the message, which may quote anything: proxy and content exceptions can come from the caller's code.</summary>
    private static string ErrorType(Exception exception) => (exception as HttpRequestException)?.HttpRequestError switch
    {
        HttpRequestError.NameResolutionError => "name_resolution_error",
        HttpRequestError.ConnectionError => "connection_error",
        HttpRequestError.SecureConnectionError => "secure_connection_error",
        HttpRequestError.HttpProtocolError => "http_protocol_error",
        HttpRequestError.ExtendedConnectNotSupported => "extended_connect_not_supported",
        HttpRequestError.VersionNegotiationError => "version_negotiation_error",
        HttpRequestError.UserAuthenticationError => "user_authentication_error",
        HttpRequestError.ProxyTunnelError => "proxy_tunnel_error",
        HttpRequestError.InvalidResponse => "invalid_response",
        HttpRequestError.ResponseEnded => "response_ended",
        HttpRequestError.ConfigurationLimitExceeded => "configuration_limit_exceeded",
        _ => exception.GetType().FullName!,
    };
}
