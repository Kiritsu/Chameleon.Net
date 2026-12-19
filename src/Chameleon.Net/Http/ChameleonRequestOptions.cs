using System.Net;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http;

/// <summary>Per-request settings, set through <see cref="HttpRequestMessage.Options"/>.</summary>
public static class ChameleonRequestOptions
{
    /// <summary>Selects the header order when the profile distinguishes request kinds (browsers). Defaults to <see cref="RequestKind.Fetch"/>.
    /// <code>request.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate);</code></summary>
    public static HttpRequestOptionsKey<RequestKind> Kind { get; } = new("Chameleon.Net.RequestKind");

    /// <summary>The proxy for this request and its redirects, instead of <see cref="ChameleonOptions.Proxy"/>, with the same schemes and credentials.
    /// A <c>new WebProxy()</c> without an address sends the request directly. Connections and TLS sessions are only reused between
    /// requests that go through the same proxy with the same credentials.
    /// <code>request.Options.Set(ChameleonRequestOptions.Proxy, new WebProxy("socks5://user:pass@host:1080"));</code></summary>
    public static HttpRequestOptionsKey<IWebProxy> Proxy { get; } = new("Chameleon.Net.Proxy");
}
