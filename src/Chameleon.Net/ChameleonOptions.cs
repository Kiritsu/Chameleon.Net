using System.Net;
using System.Security.Cryptography.X509Certificates;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net;

/// <summary>Read once, when the handler is constructed.</summary>
public sealed class ChameleonOptions
{
    /// <summary>Picks the profile for each new connection. Required unless the handler is given a single profile.
    /// <see cref="Http.ChameleonRequestOptions.Profile"/> replaces it for one request.</summary>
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

    /// <summary>HTTP/1.1 connections in use at once to one origin (per proxy, and per profile when requests choose theirs); further requests
    /// wait for one to finish, body included. Unlimited by default, like OkHttp's connection pool and <see cref="SocketsHttpHandler"/>.
    /// Browsers use 6. HTTP/2 isn't affected: it shares one connection. Neither are WebSockets.</summary>
    public int MaxConnectionsPerServer { get; set; } = int.MaxValue;

    public bool AllowAutoRedirect { get; set; } = true;

    public int MaxAutomaticRedirections { get; set; } = 20;

    /// <summary>Null (the default) means no cookie handling, like OkHttp without a CookieJar.
    /// <see cref="Http.ChameleonRequestOptions.Cookies"/> and <see cref="WebSockets.ChameleonWebSocketOptions.Cookies"/> replace it for one
    /// request or WebSocket.</summary>
    public CookieContainer? Cookies { get; set; }

    /// <summary>Remember the high-entropy client hints each origin asks for (<c>Accept-CH</c> on the response to a navigation over https or
    /// to localhost) and send them on later navigations to it and same-origin fetches, as Chromium does; a <c>Critical-CH</c> repeats the
    /// navigation. Only for profiles with <see cref="Profiles.HeaderProfile.ClientHints"/>. Off by default.</summary>
    public bool RememberClientHints { get; set; }

    /// <summary>Tells which hosts are the same site for <see cref="Http.ChameleonRequestOptions.Initiator"/>: rules in the format of the Public
    /// Suffix List, so the lines of its <c>public_suffix_list.dat</c> as they are. Null (the default) uses a short built-in list of common
    /// country suffixes (<c>co.uk</c>) and shared hosting domains (<c>github.io</c>). Under a suffix missing from it, unrelated sites are taken for
    /// one (<c>same-site</c> instead of <c>cross-site</c>): give the full list when that matters. Replaces the built-in list.</summary>
    public IEnumerable<string>? PublicSuffixRules { get; set; }

    /// <summary>Defaults to <see cref="SystemCertificateValidator"/>.</summary>
    public IServerCertificateValidator? CertificateValidator { get; set; }

    /// <summary>Certificates for servers that ask for one (mutual TLS), with an RSA or ECDSA private key. The first one meant for client
    /// authentication that fits the server's signature algorithms and acceptable issuers is sent; if none does, the handshake goes on without
    /// one and the server decides. Entries without a private key are taken as intermediate certificates, sent along where they belong.
    /// Null or empty (the default) sends none.
    /// <para>Any target that asks gets the certificate, redirects included: use <see cref="ClientCertificateSelector"/> to limit it to some
    /// hosts. It is never offered to an <c>https</c> <see cref="Proxy"/>, unlike SocketsHttpHandler: it would tell the proxy who is
    /// behind the connection. TLS 1.2 sends it unencrypted.</para>
    /// <para>The key is used through .NET and never exported, so it can live in the Windows certificate store or an HSM. Keep the
    /// certificates undisposed for as long as the handler or connector is in use. TLS sessions are only resumed with the same certificates.
    /// The ClientHello doesn't change.</para></summary>
    public X509Certificate2Collection? ClientCertificates { get; set; }

    /// <summary>Picks the client certificate itself each time a target asks for one, instead of the automatic choice from
    /// <see cref="ClientCertificates"/> (which then only provides the intermediate certificates). Returning null sends none; a certificate that
    /// can't sign what the server accepts fails the handshake.
    /// <para>Called once per connection, not per request, during the handshake and possibly from several connections at a time. Sessions for
    /// which a certificate was asked are not resumed, so that every new connection asks again.</para></summary>
    public ClientCertificateSelector? ClientCertificateSelector { get; set; }

    /// <summary>Looks up host names, for example over DNS over HTTPS; the OS when null. Used for whatever this client connects to itself: the
    /// target, or the proxy when there is one, and the target as well behind a plain <c>socks4</c> proxy. Other proxies resolve the target.</summary>
    public IDnsResolver? DnsResolver { get; set; }

    /// <summary>Local address to connect from, to targets and proxies alike, on a machine with several; the OS picks one when null.
    /// Limits connections to its own address family.</summary>
    public IPAddress? LocalAddress { get; set; }

    /// <summary>Shapes each socket after <see cref="Profiles.ClientProfile.Transport"/> before it connects; not called for profiles without one.
    /// <see cref="TtlFingerprintApplicator"/> does what managed sockets can. Behind a proxy only the proxy sees the result: the target sees
    /// the proxy's own TCP stack.</summary>
    public ITcpFingerprintApplicator? TcpFingerprintApplicator { get; set; }

    public ILoggerFactory? LoggerFactory { get; set; }

    /// <summary>Resume TLS 1.3 sessions with tickets from earlier connections to the same host, as Chrome and OkHttp (Conscrypt) do.
    /// Applies to profiles that list psk_key_exchange_modes. On by default; turn off to make every connection a full handshake.</summary>
    public bool TlsSessionResumption { get; set; } = true;

    /// <summary>Null (the default): each handler or connector keeps its own tickets. Give the handler and the WebSocket connector the same
    /// instance to have them resume each other's sessions, like one OkHttpClient used for both.</summary>
    public TlsSessionCache? TlsSessionCache { get; set; }

    /// <summary>Turns on real Encrypted ClientHello (RFC 9849) for profiles that send an ECH extension, as Chrome and Firefox do: the host name is
    /// encrypted with the key this returns for the host, e.g. <see cref="DnsOverHttpsEchConfigProvider"/> from its HTTPS DNS record. Null (the
    /// default) sends GREASE ECH and looks nothing up.
    /// <para>Hosts without a configuration are reached as before, host name in clear; if the lookup itself fails, so does the connection. A server
    /// may replace the key or turn ECH off, but only once <see cref="CertificateValidator"/> accepted its certificate for the configuration's
    /// public name: a validator that accepts anything lets anyone on the path turn it off. Proxied connections are looked up too, without going
    /// through <see cref="Proxy"/>.</para></summary>
    public IEchConfigProvider? EchConfigProvider { get; set; }

    /// <summary>Use HTTP/3 where the server offers it. Off by default, and only for profiles with an <see cref="Profiles.ClientProfile.Http3"/>
    /// section: without one, what the client looks like over QUIC isn't known and TCP is used as always.
    /// <para>As browsers do, the first requests to an https origin go over TCP; once a response announces HTTP/3 with <c>Alt-Svc</c>, later ones
    /// use it, and TCP takes over after a moment where UDP is blocked. A request with <see cref="HttpRequestMessage.Version"/> 3.0 and
    /// <see cref="HttpVersionPolicy.RequestVersionExact"/> uses HTTP/3 right away, without falling back.</para>
    /// <para>Never used for requests that go through a proxy: UDP would go around it and show the server the real address. Nor for hosts whose name
    /// <see cref="EchConfigProvider"/> encrypts, which HTTP/3 can't do yet. WebSockets always use TCP.</para></summary>
    public bool EnableHttp3 { get; set; }
}
