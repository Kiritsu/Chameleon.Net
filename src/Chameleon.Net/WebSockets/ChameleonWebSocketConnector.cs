using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Http.Http1;
using Chameleon.Net.Http.Http2;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Chameleon.Net.WebSockets;

public sealed class ChameleonWebSocketConnector : IWebSocketConnector
{
    private const string AcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private static readonly FrozenSet<string> ReservedHeaders = FrozenSet.Create(StringComparer.OrdinalIgnoreCase,
        "Host", "Upgrade", "Connection", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol");

    private readonly ITlsConnectionFactory _tlsConnectionFactory;
    private readonly ProxyRouting _routing;
    private readonly TimeSpan _connectTimeout;
    private readonly CookieContainer? _cookies;
    private readonly ConnectionPool? _pool;
    private readonly ILogger _logger = NullLogger.Instance;

    /// <summary>Direct TCP, profile-driven TLS, OS trust store validation.</summary>
    public ChameleonWebSocketConnector()
        : this(new ChameleonOptions())
    {
    }

    /// <summary>Uses <see cref="ChameleonOptions.Proxy"/>, <see cref="ChameleonOptions.CertificateValidator"/>, <see cref="ChameleonOptions.ClientCertificates"/>,
    /// <see cref="ChameleonOptions.ClientCertificateSelector"/>, <see cref="ChameleonOptions.ConnectTimeout"/>,
    /// <see cref="ChameleonOptions.Cookies"/>, <see cref="ChameleonOptions.DnsResolver"/>, <see cref="ChameleonOptions.LocalAddress"/> and
    /// <see cref="ChameleonOptions.TcpFingerprintApplicator"/>; the profile is chosen per call.</summary>
    public ChameleonWebSocketConnector(ChameleonOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ProxyRouting.Validate(options.Proxy);
        var random = new Org.BouncyCastle.Security.SecureRandom();
        _tlsConnectionFactory = new BouncyCastleTlsConnectionFactory(
            new ProfileTlsClientFactory(), new ClientHelloEncoder(random), options.CertificateValidator ?? new SystemCertificateValidator(), random)
        {
            ResumeSessions = options.TlsSessionResumption,
            SessionCache = options.TlsSessionCache ?? new TlsSessionCache(),
            ClientCertificates = ClientCertificateSource.From(options),
            EchConfigProvider = options.EchConfigProvider,
        };
        _routing = new ProxyRouting(new TcpTransport(options.DnsResolver, options.LocalAddress), options.Proxy, _tlsConnectionFactory, options.TcpFingerprintApplicator);
        _connectTimeout = options.ConnectTimeout;
        _cookies = options.Cookies;
        _logger = options.LoggerFactory?.CreateLogger(Log.Category) ?? NullLogger.Instance;
    }

    /// <summary>Works as one client with the handler: same proxy, certificate validation, cookies, connect timeout and TLS sessions, and
    /// WebSockets can use the HTTP/2 connections it has open. That happens (RFC 8441) when the profile's client does it
    /// (<see cref="WebSocketProfile.Http2"/>), the connection was opened with the same profile through the same proxy, and its server
    /// announced support; otherwise the WebSocket gets an HTTP/1.1 connection of its own. Disposing the handler closes the WebSockets on its
    /// connections.</summary>
    public ChameleonWebSocketConnector(ChameleonHttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        (_tlsConnectionFactory, _routing, _connectTimeout, _cookies, _logger) = handler.Shared;
        _pool = handler.Pool;
    }

    public ChameleonWebSocketConnector(ITlsConnectionFactory tlsConnectionFactory, ITransport transport)
    {
        ArgumentNullException.ThrowIfNull(tlsConnectionFactory);
        ArgumentNullException.ThrowIfNull(transport);

        _tlsConnectionFactory = tlsConnectionFactory;
        _routing = new ProxyRouting(transport, null, tlsConnectionFactory);
        _connectTimeout = Timeout.InfiniteTimeSpan;
    }

    public async Task<WebSocket> ConnectAsync(Uri uri, ClientProfile profile, ChameleonWebSocketOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(profile);
        if (!uri.IsAbsoluteUri || uri.Scheme is not ("ws" or "wss"))
        {
            throw new ArgumentException("Expected an absolute ws:// or wss:// URI.", nameof(uri));
        }

        options ??= new ChameleonWebSocketOptions();
        var httpUri = HttpEquivalent(uri);
        var cookies = options.Cookies ?? _cookies;
        var cookieHeader = cookies is not null && !options.Headers.Any(static h => string.Equals(h.Key, "Cookie", StringComparison.OrdinalIgnoreCase))
            ? cookies.GetCookieHeader(httpUri)
            : null;
        var proxy = _routing.Resolve(httpUri, options.Proxy);
        if (HttpUris.IsSecure(uri.Scheme) && profile.WebSocket.Http2 is { } http2
            && _pool?.FindForWebSocket(new Origin(httpUri.Scheme, HttpUris.ConnectHost(httpUri), HttpUris.Port(httpUri)), proxy, profile) is { } shared
            && await ConnectOverHttp2Async(shared, http2, uri, httpUri, profile, options, cookies, cookieHeader, cancellationToken).ConfigureAwait(false) is { } multiplexed)
        {
            return multiplexed;
        }

        var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        // ws:// behind an HTTP proxy goes to the proxy in absolute form, as OkHttp sends any plain-http request.
        var forwardProxy = HttpUris.IsSecure(uri.Scheme) ? null : _routing.ForwardProxyFor(proxy, profile);
        var requestHead = BuildRequestHead(uri, profile, options, key, cookieHeader, forwardProxy is null ? null : httpUri, forwardProxy?.Authorization);

        var (connected, resumed) = await OpenStreamAsync(uri, proxy, profile, forwardProxy, cancellationToken).ConfigureAwait(false);
        var stream = new HttpReadStream(connected);
        try
        {
            Http1ResponseHead response;
            // Blocking TLS reads ignore the token; closing the stream is what unblocks them.
            await using (cancellationToken.Register(static state => ((Stream)state!).Dispose(), stream).ConfigureAwait(false))
            {
                await stream.WriteAsync(requestHead, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                response = await stream.ReadResponseHeadAsync(cancellationToken).ConfigureAwait(false);
            }

            StoreCookies(cookies, httpUri, response);
            EnsureAccepted(uri, response, HttpStatusCode.SwitchingProtocols);
            ValidateUpgrade(response, key);
            var webSocket = CreateWebSocket(stream, response, profile, options);
            Log.WebSocketUpgraded(_logger, uri, profile.Identity.Name, resumed);
            return webSocket;
        }
        catch (Exception exception)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested && exception is not OperationCanceledException)
            {
                throw new OperationCanceledException("The WebSocket handshake was canceled.", exception, cancellationToken);
            }

            if (exception is HttpIOException)
            {
                throw new WebSocketException(WebSocketError.HeaderError, "The server's handshake response is invalid.", exception);
            }

            throw;
        }
    }

    /// <summary>Opens the WebSocket on a stream of an HTTP/2 connection (RFC 8441).</summary>
    /// <returns>Null when the connection went away or the server wants HTTP/1.1: the WebSocket needs a connection of its own then.</returns>
    private async Task<WebSocket?> ConnectOverHttp2Async(
        Http2Connection connection, WebSocketHttp2Profile http2, Uri uri, Uri httpUri, ClientProfile profile, ChameleonWebSocketOptions options,
        CookieContainer? cookies, string? cookieHeader, CancellationToken cancellationToken)
    {
        var (caller, client) = HandshakeHeaders(profile, options, [new("Sec-WebSocket-Version", "13")], cookieHeader, http2: true);
        var headers = HeaderOrdering.Order(caller, client, http2.HeaderOrder, HeaderCasing.LowerCase, profile.Headers.OrderMode);

        Http1ResponseHead response;
        Stream stream;
        try
        {
            (var responseHeaders, stream) = await connection.ConnectTunnelAsync(httpUri, "websocket", headers, http2.HeadersPriority, cancellationToken).ConfigureAwait(false);
            // The checks are the same as for an HTTP/1.1 response.
            var status = int.Parse(responseHeaders.Find(static header => header.Key == ":status").Value, NumberStyles.None, CultureInfo.InvariantCulture);
            response = new Http1ResponseHead(HttpVersion.Version20, status, string.Empty, [.. responseHeaders.Where(static header => !header.Key.StartsWith(':'))]);
        }
        catch (StaleConnectionException exception)
        {
            Log.WebSocketNeedsConnection(_logger, uri, exception.InnerException!.Message);
            return null;
        }
        catch (IOException exception)
        {
            throw new WebSocketException(WebSocketError.Faulted, $"The WebSocket handshake with {httpUri.IdnHost} over HTTP/2 failed.", exception);
        }

        try
        {
            StoreCookies(cookies, httpUri, response);
            EnsureAccepted(uri, response, HttpStatusCode.OK);
            var webSocket = CreateWebSocket(stream, response, profile, options);
            Log.WebSocketMultiplexed(_logger, uri, profile.Identity.Name);
            return webSocket;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Cookie scoping and proxy selection use the http(s) form of the URI, as ClientWebSocket does.</summary>
    private static Uri HttpEquivalent(Uri uri) => new UriBuilder(uri) { Scheme = uri.Scheme == "wss" ? "https" : "http", Port = HttpUris.Port(uri) }.Uri;

    private static void StoreCookies(CookieContainer? cookies, Uri httpUri, Http1ResponseHead response)
    {
        if (cookies is null)
        {
            return;
        }

        foreach (var value in response.GetValues("Set-Cookie"))
        {
            try
            {
                cookies.SetCookies(httpUri, value);
            }
            catch (CookieException)
            {
                // Malformed cookies are dropped, as browsers do.
            }
        }
    }

    private static byte[] BuildRequestHead(
        Uri uri, ClientProfile profile, ChameleonWebSocketOptions options, string key, string? cookieHeader, Uri? absoluteTarget, string? proxyAuthorization)
    {
        var (caller, client) = HandshakeHeaders(
            profile,
            options,
            [
                new("Upgrade", "websocket"),
                new("Connection", "Upgrade"),
                new("Sec-WebSocket-Key", key),
                new("Sec-WebSocket-Version", "13"),
                new("Host", HttpUris.Authority(uri)),
            ],
            cookieHeader,
            http2: false);
        var headers = profile.Headers.Over(http2: false);
        var ordered = HeaderOrdering.Order(caller, client, profile.WebSocket.HandshakeHeaderOrder, headers.Http1Casing, headers.OrderMode);
        if (proxyAuthorization is not null)
        {
            ordered = [.. ordered, new("Proxy-Authorization", proxyAuthorization)];
        }

        return Http1RequestHead.Encode("GET", absoluteTarget?.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped) ?? uri.PathAndQuery, ordered);
    }

    /// <summary>The caller's headers and those the client adds, not yet in the profile's order.</summary>
    /// <param name="protocolHeaders">What the handshake needs over this HTTP version.</param>
    private static (List<KeyValuePair<string, string>> Caller, List<KeyValuePair<string, string>> Client) HandshakeHeaders(
        ClientProfile profile, ChameleonWebSocketOptions options, List<KeyValuePair<string, string>> protocolHeaders, string? cookieHeader, bool http2)
    {
        var caller = new List<KeyValuePair<string, string>>();
        foreach (var header in options.Headers)
        {
            if (ReservedHeaders.Contains(header.Key))
            {
                throw new ArgumentException($"'{header.Key}' is part of the WebSocket handshake and cannot be set.", nameof(options));
            }

            caller.Add(header);
        }

        // OkHttp has no sub-protocol API: apps set the header themselves, so it sits with the caller's headers.
        if (options.SubProtocols.Count > 0)
        {
            caller.Add(new("Sec-WebSocket-Protocol", string.Join(", ", options.SubProtocols)));
        }

        var client = protocolHeaders;
        if (profile.WebSocket.PerMessageDeflateOffer is { } offer)
        {
            client.Add(new("Sec-WebSocket-Extensions", offer));
        }

        if (!string.IsNullOrEmpty(cookieHeader))
        {
            client.Add(new("Cookie", cookieHeader));
        }

        foreach (var (name, value) in profile.Headers.DefaultsFor(RequestKind.WebSocket, http2))
        {
            if (!caller.Concat(client).Any(header => string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase)))
            {
                client.Add(new(name, value));
            }
        }

        return (caller, client);
    }

    private async Task<(Stream Stream, bool Resumed)> OpenStreamAsync(Uri uri, ProxyServer? proxy, ClientProfile profile, ForwardProxy? forwardProxy, CancellationToken cancellationToken)
    {
        var host = HttpUris.ConnectHost(uri);
        var port = HttpUris.Port(uri);
        var transport = _routing.TransportThrough(proxy, profile);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_connectTimeout);

        TlsConnection connection;
        try
        {
            if (!HttpUris.IsSecure(uri.Scheme))
            {
                var plain = forwardProxy is null
                    ? await transport.ConnectAsync(new DnsEndPoint(host, port), timeout.Token).ConfigureAwait(false)
                    : await forwardProxy.Transport.ConnectAsync(forwardProxy.Endpoint, timeout.Token).ConfigureAwait(false);
                return (plain, false);
            }

            var tls = profile.WebSocket.Alpn is { } alpn ? profile.SessionTls().WithAlpn(alpn) : profile.SessionTls();
            connection = await _tlsConnectionFactory.ConnectAsync(transport, host, port, tls, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (cancellationToken.IsCancellationRequested && exception is not OperationCanceledException)
        {
            // Cancelling aborts the connect by disposing the stream, which surfaces as an I/O error.
            throw new OperationCanceledException("Connecting the WebSocket was canceled.", exception, cancellationToken);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested && exception is not ArgumentException)
        {
            var reason = timeout.IsCancellationRequested ? new TimeoutException($"Connecting took longer than {_connectTimeout}.", exception) : exception;
            throw new WebSocketException(WebSocketError.Faulted, $"Unable to connect to {host}:{port}.", reason);
        }

        if (connection.NegotiatedProtocol is not (null or "http/1.1"))
        {
            await connection.Stream.DisposeAsync().ConfigureAwait(false);
            throw new WebSocketException(WebSocketError.UnsupportedProtocol,
                $"The server negotiated '{connection.NegotiatedProtocol}'; WebSockets need http/1.1. Restrict the profile's WebSocket ALPN to http/1.1.");
        }

        return (connection.Stream, connection.SessionResumed);
    }

    /// <param name="accepted">101 over HTTP/1.1, 200 over HTTP/2.</param>
    private void EnsureAccepted(Uri uri, Http1ResponseHead response, HttpStatusCode accepted)
    {
        if (response.StatusCode != (int)accepted)
        {
            Log.WebSocketRejected(_logger, uri, response.StatusCode);
            throw new WebSocketException(WebSocketError.NotAWebSocket,
                $"The server answered the WebSocket upgrade with HTTP {response.StatusCode}.",
                new WebSocketUpgradeRejectedException((HttpStatusCode)response.StatusCode, response.Headers));
        }
    }

    private static void ValidateUpgrade(Http1ResponseHead response, string key)
    {
        if (!response.HasToken("Upgrade", "websocket") || !response.HasToken("Connection", "Upgrade"))
        {
            throw new WebSocketException(WebSocketError.HeaderError, "The 101 response lacks 'Upgrade: websocket' or 'Connection: Upgrade'.");
        }

#pragma warning disable CA5350 // SHA-1 is mandated by RFC 6455 for Sec-WebSocket-Accept, not a security use.
        var expectedAccept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + AcceptGuid)));
#pragma warning restore CA5350
        if (!string.Equals(response.GetValue("Sec-WebSocket-Accept"), expectedAccept, StringComparison.Ordinal))
        {
            throw new WebSocketException(WebSocketError.HeaderError, "Sec-WebSocket-Accept does not match the key that was sent.");
        }
    }

    private static WebSocket CreateWebSocket(Stream stream, Http1ResponseHead response, ClientProfile profile, ChameleonWebSocketOptions options)
    {
        var subProtocol = response.GetValue("Sec-WebSocket-Protocol");
        if (subProtocol is not null && !options.SubProtocols.Contains(subProtocol, StringComparer.OrdinalIgnoreCase))
        {
            throw new WebSocketException(WebSocketError.UnsupportedProtocol, $"The server selected sub-protocol '{subProtocol}', which was not offered.");
        }

        var deflate = PerMessageDeflate.Negotiate(response.GetValues("Sec-WebSocket-Extensions"), profile.WebSocket.PerMessageDeflateOffer is not null);
        return WebSocket.CreateFromStream(stream, new WebSocketCreationOptions
        {
            IsServer = false,
            SubProtocol = subProtocol,
            KeepAliveInterval = options.KeepAliveInterval,
            DangerousDeflateOptions = deflate,
        });
    }
}
