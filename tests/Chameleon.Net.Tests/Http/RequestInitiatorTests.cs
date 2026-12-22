using System.Net;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;

namespace Chameleon.Net.Tests.Http;

/// <summary>Sec-Fetch-Site, Origin and Referer as Edge 159 and Firefox 162 sent them for the same requests, redirect by redirect.</summary>
public sealed class RequestInitiatorTests
{
    private const string Page = "https://a.example.com/dir/page?q=1#frag";
    private const string Same = "https://a.example.com/x";
    private const string Sibling = "https://b.example.com/x";
    private const string Other = "https://other.org/x";
    private const string Third = "https://third.net/x";
    private const string FullReferrer = "https://a.example.com/dir/page?q=1";
    private const string PageOrigin = "https://a.example.com";
    private const string OriginReferrer = "https://a.example.com/";

    private static readonly ClientProfile Chrome = BuiltInProfiles.Chrome159Windows;
    private static readonly ClientProfile Firefox = BuiltInProfiles.Firefox162Windows;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("GET", null, Same, "same-origin", null, FullReferrer)]
    [InlineData("HEAD", null, Same, "same-origin", null, FullReferrer)]
    [InlineData("POST", null, Same, "same-origin", PageOrigin, FullReferrer)]
    [InlineData("GET", null, Sibling, "same-site", PageOrigin, OriginReferrer)]
    [InlineData("GET", null, Other, "cross-site", PageOrigin, OriginReferrer)]
    [InlineData("HEAD", null, Other, "cross-site", PageOrigin, OriginReferrer)]
    [InlineData("POST", null, Other, "cross-site", PageOrigin, OriginReferrer)]
    [InlineData("GET", "no-cors", Same, "same-origin", null, FullReferrer)]
    [InlineData("GET", "no-cors", Other, "cross-site", null, OriginReferrer)]
    [InlineData("POST", "no-cors", Other, "cross-site", PageOrigin, OriginReferrer)]
    public void Fetch(string method, string? mode, string target, string site, string? origin, string referrer)
    {
        foreach (var profile in new[] { Chrome, Firefox, BuiltInProfiles.Safari27MacOS, BuiltInProfiles.Edge153Windows, BuiltInProfiles.Brave159Linux })
        {
            var sent = Send(profile, RequestKind.Fetch, method, Page, [target], mode: mode);

            Assert.Equal(site, sent["Sec-Fetch-Site"]);
            Assert.Equal(origin, sent.GetValueOrDefault("Origin"));
            Assert.Equal(referrer, sent["Referer"]);
            Assert.False(sent.ContainsKey("Sec-Fetch-User"));
        }
    }

    [Theory]
    [InlineData("GET", new[] { Same, Other }, "cross-site", PageOrigin)]
    [InlineData("GET", new[] { Other, Same }, "cross-site", "null")]
    [InlineData("GET", new[] { Other, Third }, "cross-site", "null")]
    [InlineData("GET", new[] { Other, Other }, "cross-site", PageOrigin)]
    [InlineData("GET", new[] { Sibling, Same }, "same-site", "null")]
    [InlineData("GET", new[] { Sibling, Sibling }, "same-site", PageOrigin)]
    [InlineData("GET", new[] { Same, Sibling }, "same-site", PageOrigin)]
    [InlineData("GET", new[] { Same, Other, Same }, "cross-site", "null")]
    [InlineData("POST", new[] { Same, Other }, "cross-site", PageOrigin)]
    [InlineData("POST", new[] { Other, Same }, "cross-site", "null")]
    [InlineData("POST", new[] { Same, Other, Same }, "cross-site", "null")]
    public void RedirectedFetch(string method, string[] chain, string site, string origin)
    {
        foreach (var profile in new[] { Chrome, Firefox })
        {
            var sent = Send(profile, RequestKind.Fetch, method, Page, chain);

            Assert.Equal(site, sent["Sec-Fetch-Site"]);
            Assert.Equal(origin, sent["Origin"]);
            Assert.Equal(OriginReferrer, sent["Referer"]);
        }
    }

    [Theory]
    [InlineData("GET", new[] { Same }, "same-origin", null, null, FullReferrer)]
    [InlineData("GET", new[] { Sibling }, "same-site", null, null, OriginReferrer)]
    [InlineData("GET", new[] { Other }, "cross-site", null, null, OriginReferrer)]
    [InlineData("GET", new[] { Other, Same }, "cross-site", null, null, OriginReferrer)]
    [InlineData("GET", new[] { Sibling, Same }, "same-site", null, null, OriginReferrer)]
    [InlineData("POST", new[] { Same }, "same-origin", PageOrigin, PageOrigin, FullReferrer)]
    [InlineData("POST", new[] { Other }, "cross-site", PageOrigin, PageOrigin, OriginReferrer)]
    [InlineData("POST", new[] { Same, Same }, "same-origin", PageOrigin, PageOrigin, FullReferrer)]
    [InlineData("POST", new[] { Same, Other }, "cross-site", "null", PageOrigin, OriginReferrer)]
    [InlineData("POST", new[] { Other, Same }, "cross-site", "null", "null", OriginReferrer)]
    [InlineData("POST", new[] { Sibling, Other }, "cross-site", "null", "null", OriginReferrer)]
    public void Navigation(string method, string[] chain, string site, string? chromeOrigin, string? firefoxOrigin, string referrer)
    {
        foreach (var (profile, origin) in new[] { (Chrome, chromeOrigin), (Firefox, firefoxOrigin) })
        {
            var sent = Send(profile, RequestKind.Navigate, method, Page, chain);

            Assert.Equal(site, sent["Sec-Fetch-Site"]);
            Assert.Equal("?1", sent["Sec-Fetch-User"]);
            Assert.Equal(origin, sent.GetValueOrDefault("Origin"));
            Assert.Equal(referrer, sent["Referer"]);
        }
    }

    [Fact]
    public void ScriptedNavigationHasNoUserActivation()
    {
        Assert.False(Send(Chrome, RequestKind.Navigate, "GET", Page, [Other], userActivated: false).ContainsKey("Sec-Fetch-User"));
        Assert.False(Send(Firefox, RequestKind.Navigate, "GET", null, [Other], userActivated: false).ContainsKey("Sec-Fetch-User"));
    }

    [Fact]
    public void InsecurePagesAndTargets()
    {
        const string insecurePage = "http://a.example.com/p";

        // Sites include the scheme.
        var upgraded = Send(Chrome, RequestKind.Fetch, "GET", insecurePage, [Same]);
        Assert.Equal("cross-site", upgraded["Sec-Fetch-Site"]);
        Assert.Equal("http://a.example.com", upgraded["Origin"]);
        Assert.Equal("http://a.example.com/", upgraded["Referer"]);

        var insecure = Send(Chrome, RequestKind.Fetch, "GET", insecurePage, ["http://a.example.com/x"]);
        Assert.DoesNotContain(insecure.Keys, static name => name.StartsWith("Sec-Fetch-", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(insecurePage, insecure["Referer"]);

        // A downgrade says nothing about the page, even once back on https.
        var downgraded = Send(Firefox, RequestKind.Navigate, "POST", Page, ["http://other.org/x"]);
        Assert.Equal("null", downgraded["Origin"]);
        Assert.False(downgraded.ContainsKey("Referer"));
        Assert.False(Send(Firefox, RequestKind.Navigate, "GET", Page, ["http://other.org/x", Other]).ContainsKey("Referer"));
    }

    [Fact]
    public void ReferrerHasNoCredentialsAndIsCutWhenTooLong()
    {
        Assert.Equal("https://a.example.com:8443/p", Send(Chrome, RequestKind.Fetch, "GET", "https://user:pass@a.example.com:8443/p#f", ["https://a.example.com:8443/x"])["Referer"]);
        Assert.Equal(OriginReferrer, Send(Chrome, RequestKind.Fetch, "GET", Page[..^5] + new string('x', 5000), [Same])["Referer"]);
    }

    [Fact]
    public void CallerHeadersWin()
    {
        var sent = Send(Chrome, RequestKind.Fetch, "POST", Page, [Other], configure: static request =>
        {
            request.Headers.Add("Origin", "https://mine.example");
            request.Headers.Referrer = new Uri("https://mine.example/page");
            request.Headers.Add("sec-fetch-site", "same-site");
        });

        Assert.Equal("https://mine.example", sent["Origin"]);
        Assert.Equal("https://mine.example/page", sent["Referer"]);
        Assert.Equal("same-site", sent["Sec-Fetch-Site"]);
    }

    [Fact]
    public void FormPostOrderMatchesTheBrowsers()
    {
        Assert.Equal(
            ["Host", "Connection", "Content-Length", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "Content-Type",
                "User-Agent", "Origin", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
                "Accept-Language", "Cookie"],
            Names(Chrome));
        string[] firefox =
        [
            "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Content-Type", "Content-Length", "Origin", "Connection", "Referer",
            "Cookie", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Priority",
        ];
        Assert.Equal(firefox, Names(Firefox));
        Assert.Equal(firefox, Names(BuiltInProfiles.Firefox156Windows));

        static IEnumerable<string> Names(ClientProfile profile) => Send(profile, RequestKind.Navigate, "POST", Page, [Same], cookie: "a=1").Keys;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ProfilesWithoutFetchMetadataIgnoreTheInitiator(bool http2)
    {
        ClientProfile[] profiles =
        [
            BuiltInProfiles.OkHttp4Android13, BuiltInProfiles.Curl8_21Windows, BuiltInProfiles.Go1_27Linux, BuiltInProfiles.NodeFetch26Linux,
            BuiltInProfiles.PythonRequests2_34Linux, BuiltInProfiles.DotNet11Windows, BuiltInProfiles.Wget1_25Linux,
        ];
        foreach (var profile in profiles)
        {
            Assert.Equal(
                Send(profile, RequestKind.Fetch, "POST", null, [Other], http2: http2),
                Send(profile, RequestKind.Fetch, "POST", Page, [Other], http2: http2, userActivated: false, clientHints: new ClientHintMemory()));
        }
    }

    [Theory]
    [InlineData("https://www.example.com", "https://example.com:8443", true)]
    [InlineData("https://www.example.com", "http://www.example.com", false)]
    [InlineData("https://a.example.co.uk", "https://b.example.co.uk", true)]
    [InlineData("https://one.co.uk", "https://two.co.uk", false)]
    [InlineData("https://one.github.io", "https://two.github.io", false)]
    [InlineData("https://github.io", "https://two.github.io", false)]
    [InlineData("https://a.b.ck", "https://c.b.ck", false)]
    [InlineData("https://a.www.ck", "https://www.ck", true)]
    [InlineData("https://127.0.0.1:1", "https://127.0.0.1:2", true)]
    [InlineData("https://10.0.0.1", "https://10.1.0.1", false)]
    [InlineData("https://localhost:1", "https://localhost:2", true)]
    [InlineData("https://intranet", "https://extranet", false)]
    [InlineData("https://example.com.", "https://www.example.com", true)]
    public void SameSite(string a, string b, bool expected)
    {
        Assert.Equal(expected, PublicSuffixes.Default.SameSite(new Uri(a), new Uri(b)));
        Assert.Equal(expected, PublicSuffixes.Default.SameSite(new Uri(b), new Uri(a)));
    }

    [Fact]
    public void PublicSuffixRulesTakeTheListsFormat()
    {
        var suffixes = new PublicSuffixes(["// comment", "", "com", "hosting.example.com // trailing", "*.wild", "!not.wild", "\u516C\u53F8.cn"]);

        Assert.Equal("a.hosting.example.com", suffixes.RegistrableDomain(new Uri("https://x.a.hosting.example.com")));
        Assert.Null(suffixes.RegistrableDomain(new Uri("https://hosting.example.com")));
        Assert.Equal("a.b.wild", suffixes.RegistrableDomain(new Uri("https://x.a.b.wild")));
        Assert.Equal("not.wild", suffixes.RegistrableDomain(new Uri("https://x.not.wild")));
        Assert.Equal("a.xn--55qx5d.cn", suffixes.RegistrableDomain(new Uri("https://x.a.\u516C\u53F8.cn")));
        Assert.Equal("co.uk", suffixes.RegistrableDomain(new Uri("https://one.co.uk")));
    }

    [Fact]
    public async Task HandlerRecomputesOnRedirects()
    {
        // 127.0.0.1 and localhost are secure origins of two different sites.
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("done"));
        await using var server = new LoopbackHttpServer(request => Reply.Status("302 Found", string.Empty,
            request.Path == "/start" ? $"Location: http://localhost:{PortOf(request)}/hop" : $"Location: {target.Url("/end")}"));
        using var client = new HttpClient(new ChameleonHttpMessageHandler(Chrome));
        using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/start"));
        request.Options.Set(ChameleonRequestOptions.Initiator, server.Url("/page"));

        (await client.SendAsync(request, CancellationToken)).Dispose();

        var origin = $"http://127.0.0.1:{server.Port}";
        ServerRequest[] sent = [.. server.Requests, .. target.Requests];
        Assert.Equal(["same-origin", "cross-site", "cross-site"], sent.Select(static r => r.Header("Sec-Fetch-Site")));
        Assert.Equal([null, origin, "null"], sent.Select(static r => r.Header("Origin")));
        Assert.Equal([origin + "/page", origin + "/", origin + "/"], sent.Select(static r => r.Header("Referer")));

        static string PortOf(ServerRequest request) => request.Header("Host")!.Split(':')[1];
    }

    [Fact]
    public async Task HandlerUsesThePublicSuffixRulesAndForgetsAnEarlierInitiator()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        using var client = new HttpMessageInvoker(new ChameleonHttpMessageHandler(Chrome, new ChameleonOptions { PublicSuffixRules = ["com"] }));
        using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
        request.Options.Set(ChameleonRequestOptions.Initiator, new Uri("https://example.com/"));
        (await client.SendAsync(request, CancellationToken)).Dispose();
        ((IDictionary<string, object?>)request.Options).Remove(ChameleonRequestOptions.Initiator.Key);
        (await client.SendAsync(request, CancellationToken)).Dispose();

        Assert.Equal(["cross-site", "same-origin"], server.Requests.Select(static r => r.Header("Sec-Fetch-Site")));
        Assert.Null(server.Requests[1].Header("Referer"));

        request.Options.Set(ChameleonRequestOptions.Initiator, new Uri("about:blank"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SendAsync(request, CancellationToken));
    }

    /// <summary>The headers of the last request of a chain of redirects that keep the method.</summary>
    internal static Dictionary<string, string> Send(
        ClientProfile profile, RequestKind kind, string method, string? initiator, string[] chain, string? mode = null, bool userActivated = true,
        bool http2 = false, string? cookie = null, ClientHintMemory? clientHints = null, Action<HttpRequestMessage>? configure = null)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), chain[0]);
        if (method == "POST")
        {
            request.Content = new StringContent("a=1", Encoding.UTF8, "application/x-www-form-urlencoded");
        }

        if (mode is not null)
        {
            request.Headers.Add("Sec-Fetch-Mode", mode);
        }

        if (initiator is not null)
        {
            request.Options.Set(ChameleonRequestOptions.Initiator, new Uri(initiator));
        }

        if (!userActivated)
        {
            request.Options.Set(ChameleonRequestOptions.UserActivated, false);
        }

        configure?.Invoke(request);
        var context = BrowserRequestContext.Attach(request, kind, PublicSuffixes.Default, clientHints);
        foreach (var target in chain.Skip(1).Select(static url => new Uri(url)))
        {
            context?.Redirect(request.RequestUri!, target);
            request.RequestUri = target;
        }

        return new Dictionary<string, string>(RequestHeaderBuilder.Build(request, profile, kind, cookie, http2).Headers, StringComparer.OrdinalIgnoreCase);
    }
}
