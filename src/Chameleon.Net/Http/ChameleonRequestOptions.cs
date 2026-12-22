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
}
