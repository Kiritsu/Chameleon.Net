using System.Diagnostics;
using System.Net;
using Chameleon.Net.Http.Http3;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Org.BouncyCastle.Security;

namespace Chameleon.Net.Http;

/// <summary><see cref="HttpMessageHandler"/> whose connections look like the profile's client: TLS ClientHello, ALPN, HTTP/2 preface and
/// framing, header order and casing, default headers.
/// <code>using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13));</code>
/// For https the profile's ALPN offer decides between HTTP/2 and HTTP/1.1, whatever <see cref="HttpRequestMessage.Version"/> says —
/// the real client doesn't let the caller choose either. Plain http uses HTTP/1.1, or HTTP/2 with prior knowledge when the request
/// asks for exactly version 2.0. HTTP/3 is off unless <see cref="ChameleonOptions.EnableHttp3"/> is set.</summary>
/// <remarks>Emits OpenTelemetry-style traces and metrics, without ever adding trace headers to a request: see <see cref="ChameleonTelemetry"/>.</remarks>
public sealed class ChameleonHttpMessageHandler : HttpMessageHandler
{
    private const int MaxAttempts = 5;
    private const int MaxRefusedStreamAttempts = 20;

    private readonly ConnectionPool _pool;
    private readonly ProxyRouting _routing;

    /// <summary>Null unless HTTP/3 is enabled.</summary>
    private readonly Http3Pool? _http3;

    internal Http3Pool? Http3 => _http3;

    internal ConnectionPool Pool => _pool;

    /// <summary>What a WebSocket connector made from this handler shares with it, besides the pool.</summary>
    internal (ITlsConnectionFactory Tls, ProxyRouting Routing, TimeSpan ConnectTimeout, CookieContainer? Cookies, ILogger Logger) Shared { get; }

    /// <summary>When every connection gets the same profile: asking for that one is asking for nothing in particular.</summary>
    private readonly ClientProfile? _fixedProfile;
    private readonly bool _allowAutoRedirect;
    private readonly int _maxAutomaticRedirections;
    private readonly CookieContainer? _cookies;
    private readonly PublicSuffixes _publicSuffixes;
    private readonly ClientHintMemory? _clientHints;
    private readonly ILogger _logger;
    private volatile bool _disposed;

    public ChameleonHttpMessageHandler(ClientProfile profile, ChameleonOptions? options = null)
        : this(options ?? new ChameleonOptions(), SingleProfile(profile, options))
    {
    }

    public ChameleonHttpMessageHandler(ChameleonOptions options)
        : this(options, ProfileSelectorOf(options))
    {
    }

    private ChameleonHttpMessageHandler(ChameleonOptions options, IProfileSelector profileSelector)
    {
        ProxyRouting.Validate(options.Proxy);

        if (options.ConnectTimeout <= TimeSpan.Zero && options.ConnectTimeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.ConnectTimeout, "ConnectTimeout must be positive or infinite.");
        }

        if (options.AllowAutoRedirect && options.MaxAutomaticRedirections <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.MaxAutomaticRedirections, "MaxAutomaticRedirections must be positive.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxConnectionsPerServer);

        var random = new SecureRandom();
        var tls = new BouncyCastleTlsConnectionFactory(
            new ProfileTlsClientFactory(),
            new ClientHelloEncoder(random),
            options.CertificateValidator ?? new SystemCertificateValidator(),
            random)
        {
            ResumeSessions = options.TlsSessionResumption,
            SessionCache = options.TlsSessionCache ?? new TlsSessionCache(),
            ClientCertificates = ClientCertificateSource.From(options),
            EchConfigProvider = options.EchConfigProvider,
        };

        _logger = options.LoggerFactory?.CreateLogger(Log.Category) ?? NullLogger.Instance;
        var direct = new TcpTransport(options.DnsResolver, options.LocalAddress);
        _routing = new ProxyRouting(direct, options.Proxy, tls, options.TcpFingerprintApplicator);
        _pool = new ConnectionPool(profileSelector, tls, _routing, options.ConnectTimeout, _logger, options.MaxConnectionsPerServer);
        _http3 = options.EnableHttp3
            ? new Http3Pool(_pool, profileSelector, new Http3Connector(tls, direct, random, _logger), options.ConnectTimeout, _logger)
            : null;
        _fixedProfile = (profileSelector as FixedProfileSelector)?.Profile;
        _allowAutoRedirect = options.AllowAutoRedirect;
        _maxAutomaticRedirections = options.MaxAutomaticRedirections;
        _cookies = options.Cookies;
        _publicSuffixes = options.PublicSuffixRules is { } rules ? new PublicSuffixes(rules) : PublicSuffixes.Default;
        _clientHints = options.RememberClientHints ? new ClientHintMemory() : null;
        Shared = (tls, _routing, options.ConnectTimeout, _cookies, _logger);
    }

    /// <summary>Synchronous <see cref="HttpClient.Send(HttpRequestMessage)"/>: runs the asynchronous path and blocks until the response headers are in.</summary>
    /// <remarks>The calling thread is held for the whole exchange, connecting included, and thread-pool threads still complete the I/O:
    /// a synchronous request costs more threads than <see cref="SendAsync"/>, not fewer, and many at once from pool threads can starve the
    /// pool. Prefer the asynchronous methods where possible. Safe to call under a <see cref="SynchronizationContext"/> or a limited
    /// <see cref="TaskScheduler"/>. The request content is serialized asynchronously, so content without synchronous support works too.</remarks>
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // The library never resumes on the caller's context, but the caller's HttpContent may, and that context is about to be blocked.
        var free = SynchronizationContext.Current is null && TaskScheduler.Current == TaskScheduler.Default;
        var sending = free ? SendAsync(request, cancellationToken) : Task.Run(() => SendAsync(request, cancellationToken), CancellationToken.None);
        return sending.GetAwaiter().GetResult();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        var kind = request.Options.TryGetValue(ChameleonRequestOptions.Kind, out var requestKind) ? requestKind : RequestKind.Fetch;
        var context = BrowserRequestContext.Attach(request, kind, _publicSuffixes, _clientHints);
        var (response, sent) = await SendHopAsync(request, kind, context, sent: 0, cancellationToken).ConfigureAwait(false);

        for (var redirects = 0; _allowAutoRedirect && redirects < _maxAutomaticRedirections; redirects++)
        {
            if (RedirectTarget(request, response) is not { } target
                || (!BecomesGet(request.Method, response.StatusCode) && !HttpContentReplay.IsReplayable(request.Content)))
            {
                // A streamed body was consumed by the first request and can't be sent again: hand back the redirect, as OkHttp does.
                break;
            }

            response.Dispose();
            Log.Redirecting(_logger, (int)response.StatusCode, target);
            context?.Redirect(request.RequestUri!, target);
            PrepareRedirect(request, response.StatusCode, target);
            (response, sent) = await SendHopAsync(request, kind, context, sent, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _http3?.Dispose();
            _pool.Dispose();
        }

        base.Dispose(disposing);
    }

    /// <summary><see cref="SendOnceAsync"/>, with a span and metrics when somebody listens.</summary>
    private Task<HttpResponseMessage> SendObservedAsync(HttpRequestMessage request, RequestKind kind, int resendCount, CancellationToken cancellationToken) =>
        RequestTelemetry.IsEnabled && request.RequestUri is { IsAbsoluteUri: true, Scheme: "http" or "https" } uri
            ? SendWithTelemetryAsync(request, uri, kind, resendCount, cancellationToken)
            : SendOnceAsync(request, kind, cancellationToken);

    /// <summary>Apart, so that the closure is only allocated when it is needed.</summary>
    private Task<HttpResponseMessage> SendWithTelemetryAsync(HttpRequestMessage request, Uri uri, RequestKind kind, int resendCount, CancellationToken cancellationToken) =>
        RequestTelemetry.SendAsync(request, uri, resendCount, () => SendOnceAsync(request, kind, cancellationToken));

    /// <param name="sent">How many requests the caller's one took so far; returned with those of this hop added.</param>
    private async Task<(HttpResponseMessage Response, int Sent)> SendHopAsync(
        HttpRequestMessage request, RequestKind kind, BrowserRequestContext? context, int sent, CancellationToken cancellationToken)
    {
        var response = await SendObservedAsync(request, kind, sent++, cancellationToken).ConfigureAwait(false);
        if (context is null || !context.LearnClientHints(request, response))
        {
            return (response, sent);
        }

        // Once per hop, as Chromium does: a server that keeps asking gets no third request.
        response.Dispose();
        response = await SendObservedAsync(request, kind, sent++, cancellationToken).ConfigureAwait(false);
        context.LearnClientHints(request, response);
        return (response, sent);
    }

    private async Task<HttpResponseMessage> SendOnceAsync(HttpRequestMessage request, RequestKind kind, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri;
        if (uri is null || !uri.IsAbsoluteUri)
        {
            throw new InvalidOperationException("The request URI must be absolute.");
        }

        if (uri.Scheme is not ("http" or "https"))
        {
            throw new NotSupportedException($"The '{uri.Scheme}' scheme is not supported.");
        }

        var origin = Origin.Of(uri);
        // Once per request and not per attempt: a replay goes through the same proxy. A redirect is a new target, so it asks again.
        var profile = request.Options.TryGetValue(ChameleonRequestOptions.Profile, out var requestProfile) && requestProfile != _fixedProfile ? requestProfile : null;
        var route = new Route(origin, _routing.Resolve(uri, request.Options.TryGetValue(ChameleonRequestOptions.Proxy, out var requestProxy) ? requestProxy : null), profile);
        var cookies = request.Options.TryGetValue(ChameleonRequestOptions.Cookies, out var requestCookies) && requestCookies is not null ? requestCookies : _cookies;
        var cookieHeader = cookies is not null && !request.Headers.Contains("Cookie") ? cookies.GetCookieHeader(uri) : null;
        var http2PriorKnowledge = uri.Scheme == "http" && request.Version.Major >= 2 && request.VersionPolicy == HttpVersionPolicy.RequestVersionExact;

        HttpResponseMessage response;
        var refusals = 0;
        for (var attempt = 1; ; attempt++)
        {
            var queuedAt = Stopwatch.GetTimestamp();
            var replayable = HttpContentReplay.IsReplayable(request.Content);
            var renting = _http3 is not null && uri.Scheme == "https"
                ? _http3.RentAsync(route, Http3Pool.IsRequired(request), replayable, cancellationToken)
                : _pool.RentAsync(route, http2PriorKnowledge, replayable, cancellationToken);
            var queued = !renting.IsCompleted;
            var connection = await renting.ConfigureAwait(false);
            if (queued)
            {
                RequestTelemetry.LeftQueue(request, origin, connection, queuedAt);
            }

            try
            {
                response = await connection.SendAsync(request, kind, cookieHeader, cancellationToken).ConfigureAwait(false);
                _http3?.Learn(route, connection, response);
                break;
            }
            catch (StaleConnectionException exception)
            {
                // The server provably didn't process the request (closed pooled connection, GOAWAY, REFUSED_STREAM): replay it.
                // Refused streams get their own, larger budget and a short pause: a server at its stream limit (Kestrel counts a
                // stream until its app pipeline returns, a moment after END_STREAM) frees a slot soon. SocketsHttpHandler retries
                // them without limit.
                var refused = exception.InnerException is Http2.Http2RetryableException { RefusedStream: true };
                if (refused ? ++refusals == MaxRefusedStreamAttempts : attempt - refusals == MaxAttempts)
                {
                    throw new HttpRequestException(HttpRequestError.Unknown, $"{origin.Host} kept refusing the request.", exception.InnerException);
                }

                Log.Replaying(_logger, request.Method.Method, uri, exception.InnerException?.Message ?? exception.Message);
                if (refused)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(refusals * 5), cancellationToken).ConfigureAwait(false);
                }
            }
        }

        StoreCookies(cookies, uri, response);
        return response;
    }

    private static void StoreCookies(CookieContainer? cookies, Uri uri, HttpResponseMessage response)
    {
        if (cookies is null || !response.Headers.TryGetValues("Set-Cookie", out var values))
        {
            return;
        }

        foreach (var value in values)
        {
            try
            {
                cookies.SetCookies(uri, value);
            }
            catch (CookieException)
            {
                // Malformed cookies are dropped, as browsers do.
            }
        }
    }

    private static Uri? RedirectTarget(HttpRequestMessage request, HttpResponseMessage response)
    {
        if (response.StatusCode is not (HttpStatusCode.MultipleChoices or HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
            || response.Headers.Location is not { } location)
        {
            return null;
        }

        var target = location.IsAbsoluteUri ? location : new Uri(request.RequestUri!, location);
        var downgrade = request.RequestUri!.Scheme == "https" && target.Scheme == "http";
        return target.Scheme is "http" or "https" && !downgrade ? target : null;
    }

    private static bool BecomesGet(HttpMethod method, HttpStatusCode status) => status switch
    {
        HttpStatusCode.MultipleChoices or HttpStatusCode.MovedPermanently or HttpStatusCode.Found => method == HttpMethod.Post,
        HttpStatusCode.SeeOther => method != HttpMethod.Head,
        _ => false,
    };

    private static void PrepareRedirect(HttpRequestMessage request, HttpStatusCode status, Uri target)
    {
        var crossOrigin = Origin.Of(request.RequestUri!) != Origin.Of(target);
        request.RequestUri = target;

        if (BecomesGet(request.Method, status))
        {
            request.Method = HttpMethod.Get;
            request.Content = null;
        }

        if (crossOrigin)
        {
            // Credentials the caller set for one origin don't go to another (Fetch, curl). Cookies come back from the jar if it has
            // any for the new origin; a caller-set Host would name the old one.
            request.Headers.Authorization = null;
            request.Headers.ProxyAuthorization = null;
            request.Headers.Remove("Cookie");
            request.Headers.Host = null;
        }
    }


    private static FixedProfileSelector SingleProfile(ClientProfile profile, ChameleonOptions? options)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (options?.ProfileSelector is not null)
        {
            throw new ArgumentException("Pass either a profile or options.ProfileSelector, not both.", nameof(options));
        }

        return new FixedProfileSelector(profile);
    }

    private static IProfileSelector ProfileSelectorOf(ChameleonOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.ProfileSelector ?? throw new ArgumentException("options.ProfileSelector must be set.", nameof(options));
    }
}
