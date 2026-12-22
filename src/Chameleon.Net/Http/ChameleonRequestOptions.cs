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

    /// <summary>The profile for this request and its redirects, instead of one chosen by <see cref="ChameleonOptions.ProfileSelector"/>. With
    /// <see cref="Proxy"/> and <see cref="Cookies"/>, one handler can serve many identities. Connections and TLS sessions are only reused
    /// between requests that ask for the same profile, never shared with another one's.
    /// <para>Cookies don't separate connections: identities with the same profile and proxy share them, as two tabs of one browser would. To
    /// keep them apart, give each its own copy of the profile, e.g. <c>profile with { Identity = profile.Identity with { Name = "alice" } }</c>.</para>
    /// <code>request.Options.Set(ChameleonRequestOptions.Profile, BuiltInProfiles.FirefoxWindows);</code></summary>
    public static HttpRequestOptionsKey<ClientProfile> Profile { get; } = new("Chameleon.Net.Profile");

    /// <summary>The cookies for this request and its redirects, instead of <see cref="ChameleonOptions.Cookies"/>: sent from this container
    /// and stored in it. A new, empty <see cref="CookieContainer"/> sends none.
    /// <code>request.Options.Set(ChameleonRequestOptions.Cookies, identity.Cookies);</code></summary>
    public static HttpRequestOptionsKey<CookieContainer> Cookies { get; } = new("Chameleon.Net.Cookies");

    /// <summary>The page the request comes from, an absolute http or https URI: the one whose script calls fetch(), or whose link or form
    /// starts a <see cref="RequestKind.Navigate"/>. Browser profiles derive <c>Sec-Fetch-Site</c>, <c>Origin</c> and <c>Referer</c> from it as
    /// the browser would, again for every redirect; other profiles ignore it, and a header set on the request always wins. A fetch() counts as
    /// <c>cors</c> unless the request sets <c>Sec-Fetch-Mode: no-cors</c>. Without it a navigation is one typed into the address bar, and a
    /// fetch() claims to be same-origin.
    /// <para>Whether another host is the same site takes the Public Suffix List: see <see cref="ChameleonOptions.PublicSuffixRules"/>.</para>
    /// <code>request.Options.Set(ChameleonRequestOptions.Initiator, new Uri("https://www.example.com/cart"));</code></summary>
    public static HttpRequestOptionsKey<Uri> Initiator { get; } = new("Chameleon.Net.Initiator");

    /// <summary>Whether a click or a key press started the navigation, which <c>Sec-Fetch-User: ?1</c> tells. True by default; set it to false
    /// for navigations made by script (<c>location.href = ...</c>) or by a meta refresh. Only matters to browsers that send that header.</summary>
    public static HttpRequestOptionsKey<bool> UserActivated { get; } = new("Chameleon.Net.UserActivated");
}
