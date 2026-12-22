using System.Net;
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
/// asks for exactly version 2.0.</summary>
public sealed class ChameleonHttpMessageHandler : HttpMessageHandler
{
    private const int MaxAttempts = 5;
    private const int MaxRefusedStreamAttempts = 20;

    private readonly ConnectionPool _pool;
    private readonly ProxyRouting _routing;

    internal ConnectionPool Pool => _pool;

    /// <summary>What a WebSocket connector made from this handler shares with it, besides the pool.</summary>
    internal (ITlsConnectionFactory Tls, ProxyRouting Routing, TimeSpan ConnectTimeout, CookieContainer? Cookies, ILogger Logger) Shared { get; }

    /// <summary>When every connection gets the same profile: asking for that one is asking for nothing in particular.</summary>
    private readonly ClientProfile? _fixedProfile;
    private readonly bool _allowAutoRedirect;
    private readonly int _maxAutomaticRedirections;
    private readonly CookieContainer? _cookies;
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
        _routing = new ProxyRouting(new TcpTransport(options.DnsResolver, options.LocalAddress), options.Proxy, tls, options.TcpFingerprintApplicator);
        _pool = new ConnectionPool(profileSelector, tls, _routing, options.ConnectTimeout, _logger, options.MaxConnectionsPerServer);
        _fixedProfile = (profileSelector as FixedProfileSelector)?.Profile;
        _allowAutoRedirect = options.AllowAutoRedirect;
        _maxAutomaticRedirections = options.MaxAutomaticRedirections;
        _cookies = options.Cookies;
        Shared = (tls, _routing, options.ConnectTimeout, _cookies, _logger);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        var kind = request.Options.TryGetValue(ChameleonRequestOptions.Kind, out var requestKind) ? requestKind : RequestKind.Fetch;
        var response = await SendOnceAsync(request, kind, cancellationToken).ConfigureAwait(false);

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
            PrepareRedirect(request, response.StatusCode, target);
            response = await SendOnceAsync(request, kind, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _pool.Dispose();
        }

        base.Dispose(disposing);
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

        var origin = OriginOf(uri);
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
            var connection = await _pool.RentAsync(route, http2PriorKnowledge, HttpContentReplay.IsReplayable(request.Content), cancellationToken).ConfigureAwait(false);
            try
            {
                response = await connection.SendAsync(request, kind, cookieHeader, cancellationToken).ConfigureAwait(false);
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
        var crossOrigin = OriginOf(request.RequestUri!) != OriginOf(target);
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

    private static Origin OriginOf(Uri uri) => new(uri.Scheme, HttpUris.ConnectHost(uri), HttpUris.Port(uri));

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
