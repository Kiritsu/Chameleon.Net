using System.Net;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Transport;

/// <summary>Finds the proxy for each request (its own, or else the configured one) and builds the transport through it: an HTTP CONNECT
/// tunnel, SOCKS4(a) or SOCKS5. An <c>https</c> proxy is an HTTP proxy spoken to over TLS (see <see cref="TlsTransport"/>).
/// Plain-http targets behind an HTTP proxy are not tunnelled: like OkHttp, the client talks to the proxy and sends absolute-form requests
/// (see <see cref="ForwardProxyFor"/>).</summary>
/// <param name="direct">Opens the connections to targets and proxies.</param>
/// <param name="applicator">Shapes the sockets of a <see cref="TcpTransport"/> after the profile; other transports open their own.</param>
internal sealed class ProxyRouting(
    ITransport direct, IWebProxy? proxy, ITlsConnectionFactory tlsConnectionFactory, ITcpFingerprintApplicator? applicator = null)
{
    /// <summary><see cref="Uri"/> knows no default port for the socks schemes and reports -1.</summary>
    private const int DefaultSocksPort = 1080;

    /// <summary>The proxy a request goes through, or null to go direct. Asks the <see cref="IWebProxy"/> once per request, so one that
    /// rotates is followed, and everything about the request then uses that one answer.</summary>
    /// <param name="requestProxy">The request's own proxy; replaces the configured one when set.</param>
    public ProxyServer? Resolve(Uri target, IWebProxy? requestProxy)
    {
        var selected = requestProxy ?? proxy;
        if (selected is null || selected.IsBypassed(target) || selected.GetProxy(target) is not { } proxyUri || proxyUri == target)
        {
            return null;
        }

        // Validate only sees the address of a WebProxy in the options, not custom or per-request ones.
        EnsureSupported(proxyUri);
        var credentials = Credentials(proxyUri, selected);
        return new ProxyServer(
            proxyUri.Scheme.ToLowerInvariant(),
            proxyUri.IdnHost.ToLowerInvariant(),
            proxyUri.Port == -1 ? DefaultSocksPort : proxyUri.Port,
            credentials?.UserName,
            credentials?.Password);
    }

    /// <summary>Connects to targets directly, or through a tunnel when there is a proxy.</summary>
    public ITransport TransportThrough(ProxyServer? server, ClientProfile profile) => server is null ? Direct(profile) : new ProxiedTransport(
        server.Scheme switch
        {
            "http" or "https" => new HttpConnectTransport(ToHttpProxy(server, profile), server.Endpoint, server.Credentials,
                profile.Headers.DefaultHeaders.FirstOrDefault(static h => string.Equals(h.Key, "User-Agent", StringComparison.OrdinalIgnoreCase)).Value),
            "socks4" => new Socks4Transport(Direct(profile), server.Endpoint, server.UserName),
            "socks4a" => new Socks4Transport(Direct(profile), server.Endpoint, server.UserName, proxyResolvesHostNames: true),
            "socks5" or "socks5h" => new Socks5Transport(Direct(profile), server.Endpoint, server.Credentials),
            _ => throw Unsupported(server.Scheme),
        },
        server);

    /// <summary>For plain-http targets only. Behind an HTTP proxy: where to connect and the preemptive Proxy-Authorization, if any.
    /// Null when the request should go direct or through a tunnel.</summary>
    public ForwardProxy? ForwardProxyFor(ProxyServer? server, ClientProfile profile)
    {
        if (server is not { Scheme: "http" or "https" })
        {
            return null;
        }

        var authorization = server.UserName is null
            ? null
            : "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{server.UserName}:{server.Password}"));
        return new ForwardProxy(ToHttpProxy(server, profile), server.Endpoint, authorization);
    }

    public static void Validate(IWebProxy? proxy)
    {
        if (proxy is WebProxy { Address: { } address })
        {
            EnsureSupported(address);
        }
    }

    /// <summary>SOCKS4 has a user ID but no password: one in the URI would otherwise be dropped without a word.
    /// A password from <see cref="IWebProxy.Credentials"/> may serve other proxies too, so that one is ignored instead.</summary>
    private static void EnsureSupported(Uri proxyUri)
    {
        switch (proxyUri.Scheme.ToLowerInvariant())
        {
            case "http" or "https" or "socks5" or "socks5h":
                return;
            case "socks4" or "socks4a":
                if (proxyUri.UserInfo.Split(':', 2) is [_, { Length: > 0 }])
                {
                    throw new NotSupportedException(
                        $"{proxyUri.Scheme} proxies take a user ID but no password; remove the password from the proxy URI or use socks5.");
                }

                return;
            default:
                throw Unsupported(proxyUri.Scheme);
        }
    }

    private static NotSupportedException Unsupported(string scheme) =>
        new($"Proxy scheme '{scheme}' is not supported; use http, https, socks4, socks4a or socks5.");

    private ITransport Direct(ClientProfile profile) =>
        applicator is not null && profile.Transport is { } fingerprint && direct is TcpTransport tcp ? tcp.WithFingerprint(applicator, fingerprint) : direct;

    private ITransport ToHttpProxy(ProxyServer server, ClientProfile profile) =>
        server.Scheme == "https" ? new TlsTransport(Direct(profile), tlsConnectionFactory, profile.SessionTls()) : Direct(profile);

    private static NetworkCredential? Credentials(Uri proxyUri, IWebProxy source)
    {
        if (!string.IsNullOrEmpty(proxyUri.UserInfo))
        {
            var parts = proxyUri.UserInfo.Split(':', 2);
            return new NetworkCredential(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty);
        }

        return source.Credentials?.GetCredential(proxyUri, "Basic");
    }
}

/// <summary>An HTTP proxy that receives absolute-form requests directly (no CONNECT).</summary>
internal sealed record ForwardProxy(ITransport Transport, DnsEndPoint Endpoint, string? Authorization);
