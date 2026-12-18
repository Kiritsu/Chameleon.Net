using System.Net;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Transport;

/// <summary>Maps each target to a transport from an <see cref="IWebProxy"/>: direct, an HTTP CONNECT tunnel, SOCKS4(a) or SOCKS5.
/// An <c>https</c> proxy is an HTTP proxy spoken to over TLS (see <see cref="TlsTransport"/>).
/// Plain-http targets behind an HTTP proxy are not tunnelled: like OkHttp, the client talks to the proxy and sends absolute-form requests
/// (see <see cref="ForwardProxyFor"/>).</summary>
internal sealed class ProxyRouting(ITransport direct, IWebProxy? proxy, ITlsConnectionFactory tlsConnectionFactory)
{
    /// <summary><see cref="Uri"/> knows no default port for the socks schemes and reports -1.</summary>
    private const int DefaultSocksPort = 1080;

    public ITransport For(Uri target, ClientProfile profile)
    {
        if (proxy is null || proxy.IsBypassed(target) || proxy.GetProxy(target) is not { } proxyUri || proxyUri == target)
        {
            return direct;
        }

        // A custom IWebProxy is only seen here, not by Validate.
        EnsureSupported(proxyUri);
        var endpoint = new DnsEndPoint(proxyUri.IdnHost, proxyUri.Port == -1 ? DefaultSocksPort : proxyUri.Port);
        return proxyUri.Scheme.ToLowerInvariant() switch
        {
            "http" or "https" => new HttpConnectTransport(ToHttpProxy(proxyUri, profile), endpoint, Credentials(proxyUri),
                profile.Headers.DefaultHeaders.FirstOrDefault(static h => string.Equals(h.Key, "User-Agent", StringComparison.OrdinalIgnoreCase)).Value),
            "socks4" => new Socks4Transport(direct, endpoint, Credentials(proxyUri)?.UserName),
            "socks4a" => new Socks4Transport(direct, endpoint, Credentials(proxyUri)?.UserName, proxyResolvesHostNames: true),
            "socks5" or "socks5h" => new Socks5Transport(direct, endpoint, Credentials(proxyUri)),
            _ => throw Unsupported(proxyUri),
        };
    }

    /// <summary>For an <c>http://</c> target behind an HTTP proxy: where to connect and the preemptive Proxy-Authorization, if any.
    /// Null when the request should go direct or through a tunnel.</summary>
    public ForwardProxy? ForwardProxyFor(Uri target, ClientProfile profile)
    {
        if (!string.Equals(target.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || proxy is null || proxy.IsBypassed(target) || proxy.GetProxy(target) is not { } proxyUri || proxyUri == target
            || proxyUri.Scheme.ToLowerInvariant() is not ("http" or "https"))
        {
            return null;
        }

        var credentials = Credentials(proxyUri);
        var authorization = credentials is null
            ? null
            : "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{credentials.UserName}:{credentials.Password}"));
        return new ForwardProxy(ToHttpProxy(proxyUri, profile), new DnsEndPoint(proxyUri.IdnHost, proxyUri.Port), authorization);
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
                throw Unsupported(proxyUri);
        }
    }

    private static NotSupportedException Unsupported(Uri proxyUri) =>
        new($"Proxy scheme '{proxyUri.Scheme}' is not supported; use http, https, socks4, socks4a or socks5.");

    private ITransport ToHttpProxy(Uri proxyUri, ClientProfile profile) =>
        string.Equals(proxyUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            ? new TlsTransport(direct, tlsConnectionFactory, profile.Tls)
            : direct;

    private NetworkCredential? Credentials(Uri proxyUri)
    {
        if (!string.IsNullOrEmpty(proxyUri.UserInfo))
        {
            var parts = proxyUri.UserInfo.Split(':', 2);
            return new NetworkCredential(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty);
        }

        return proxy!.Credentials?.GetCredential(proxyUri, "Basic");
    }
}

/// <summary>An HTTP proxy that receives absolute-form requests directly (no CONNECT).</summary>
internal sealed record ForwardProxy(ITransport Transport, DnsEndPoint Endpoint, string? Authorization);
