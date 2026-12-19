using System.Net;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net;

/// <summary>Read once, when the handler is constructed.</summary>
public sealed class ChameleonOptions
{
    /// <summary>Picks the profile for each new connection. Required unless the handler is given a single profile.</summary>
    public IProfileSelector? ProfileSelector { get; set; }

    /// <summary>HTTP proxies tunnel https and wss with CONNECT and receive plain http and ws requests in absolute form, as OkHttp does; SOCKS5 proxies natively
    /// (<c>socks5://user:pass@host:1080</c>). Credentials come from the proxy URI or <see cref="IWebProxy.Credentials"/> and are sent preemptively.
    /// SOCKS4 proxies (<c>socks4://userid@host:1080</c>) reach IPv4 only and take a user ID but no password; plain <c>socks4</c> resolves host names
    /// locally, <c>socks4a</c> leaves that to the proxy. SOCKS URIs without a port use 1080.
    /// <c>https</c> proxies are HTTP proxies reached over TLS, with the profile's ClientHello; <see cref="CertificateValidator"/> then checks the
    /// proxy's certificate as well, against the proxy's host name.
    /// The TLS and HTTP fingerprints seen by the target are unchanged.
    /// <para>Asked once per request, so an <see cref="IWebProxy"/> that rotates is followed; connections and TLS sessions are only reused
    /// through the same proxy with the same credentials. <see cref="Http.ChameleonRequestOptions.Proxy"/> and
    /// <see cref="WebSockets.ChameleonWebSocketOptions.Proxy"/> replace it for one request or WebSocket.</para></summary>
    public IWebProxy? Proxy { get; set; }

    /// <summary>TCP connect plus TLS handshake.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public bool AllowAutoRedirect { get; set; } = true;

    public int MaxAutomaticRedirections { get; set; } = 20;

    /// <summary>Null (the default) means no cookie handling, like OkHttp without a CookieJar.</summary>
    public CookieContainer? Cookies { get; set; }

    /// <summary>Defaults to <see cref="SystemCertificateValidator"/>.</summary>
    public IServerCertificateValidator? CertificateValidator { get; set; }

    /// <summary>Not supported yet; setting it throws.</summary>
    public ITcpFingerprintApplicator? TcpFingerprintApplicator { get; set; }

    public ILoggerFactory? LoggerFactory { get; set; }

    /// <summary>Resume TLS 1.3 sessions with tickets from earlier connections to the same host, as Chrome and OkHttp (Conscrypt) do.
    /// Applies to profiles that list psk_key_exchange_modes. On by default; turn off to make every connection a full handshake.</summary>
    public bool TlsSessionResumption { get; set; } = true;

    /// <summary>Null (the default): each handler or connector keeps its own tickets. Give the handler and the WebSocket connector the same
    /// instance to have them resume each other's sessions, like one OkHttpClient used for both.</summary>
    public TlsSessionCache? TlsSessionCache { get; set; }
}
