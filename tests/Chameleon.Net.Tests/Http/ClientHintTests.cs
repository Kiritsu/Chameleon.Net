using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;

namespace Chameleon.Net.Tests.Http;

/// <summary>Accept-CH against loopback http:// servers: browsers count those as secure.</summary>
public sealed class ClientHintTests
{
    private static readonly ClientProfile Chrome = BuiltInProfiles.Chrome159Windows;

    private static readonly string[] NavigationWithHints =
    [
        "Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-full-version", "sec-ch-ua-arch", "sec-ch-ua-platform", "sec-ch-ua-model",
        "sec-ch-ua-bitness", "sec-ch-ua-wow64", "sec-ch-ua-full-version-list", "sec-ch-ua-form-factors", "Upgrade-Insecure-Requests", "User-Agent",
        "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Accept-Encoding", "Accept-Language",
    ];

    private const string AcceptAll = "Accept-CH: Sec-CH-UA-Full-Version-List, Sec-CH-UA-Full-Version, Sec-CH-UA-Platform-Version, Sec-CH-UA-Arch, "
        + "Sec-CH-UA-Bitness, Sec-CH-UA-Model, sec-ch-ua-wow64, Sec-CH-UA-Form-Factors, Sec-CH-UA, DPR";

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task HintsAreSentOnceAskedFor()
    {
        await using var server = new LoopbackHttpServer(static request => request.Path == "/first" ? Reply.Ok("", AcceptAll) : Reply.Ok(""));
        using var client = Client(Chrome);

        await SendAsync(client, server.Url("/first"), RequestKind.Navigate);
        await SendAsync(client, server.Url("/second"), RequestKind.Navigate);
        await SendAsync(client, server.Url("/fetch"), RequestKind.Fetch);

        Assert.DoesNotContain("sec-ch-ua-arch", server.Requests[0].HeaderNames);
        // No platform version: the profile has no value for it. No DPR: profiles never do.
        Assert.Equal(NavigationWithHints, server.Requests[1].HeaderNames);
        Assert.Equal("\"Google Chrome\";v=\"159.0.8154.59\", \"Not/A)Brand\";v=\"8.0.0.0\", \"Chromium\";v=\"159.0.8154.59\"", server.Requests[1].Header("sec-ch-ua-full-version-list"));
        Assert.Equal("\"x86\"", server.Requests[1].Header("sec-ch-ua-arch"));
        Assert.Equal(
            ["Host", "Connection", "sec-ch-ua-full-version-list", "sec-ch-ua-platform", "sec-ch-ua", "sec-ch-ua-bitness", "sec-ch-ua-model", "sec-ch-ua-mobile",
                "sec-ch-ua-form-factors", "sec-ch-ua-wow64", "sec-ch-ua-arch", "sec-ch-ua-full-version", "User-Agent", "Accept", "Sec-Fetch-Site",
                "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Accept-Encoding", "Accept-Language"],
            server.Requests[2].HeaderNames);
    }

    [Theory]
    [InlineData("Accept-CH: sec-ch-ua-model", "sec-ch-ua-model")]
    [InlineData("Accept-CH: ", null)]
    [InlineData("Accept-CH: foo", null)]
    [InlineData("X-Nothing: 1", "sec-ch-ua-arch")]
    public async Task ALaterAcceptChReplacesTheFirst(string header, string? expected)
    {
        await using var server = new LoopbackHttpServer(request => request.Path switch
        {
            "/first" => Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch"),
            "/second" => Reply.Ok("", header),
            _ => Reply.Ok(""),
        });
        using var client = Client(Chrome);

        foreach (var path in new[] { "/first", "/second", "/third" })
        {
            await SendAsync(client, server.Url(path), RequestKind.Navigate);
        }

        var hints = server.Requests[2].HeaderNames.Where(static name => name.StartsWith("sec-ch-", StringComparison.Ordinal))
            .Except(["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"]);
        Assert.Equal(expected is null ? [] : [expected], hints);
    }

    [Fact]
    public async Task OnlyNavigationsTeachAndOnlyWhenEnabled()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch"));
        using var client = Client(Chrome);
        await SendAsync(client, server.Url("/"), RequestKind.Fetch);
        await SendAsync(client, server.Url("/"), RequestKind.Navigate);
        using var disabled = new HttpClient(new ChameleonHttpMessageHandler(Chrome));
        await SendAsync(disabled, server.Url("/"), RequestKind.Navigate);
        await SendAsync(disabled, server.Url("/"), RequestKind.Navigate);
        using var firefox = Client(BuiltInProfiles.Firefox162Windows);
        await SendAsync(firefox, server.Url("/"), RequestKind.Navigate);
        await SendAsync(firefox, server.Url("/"), RequestKind.Navigate);

        Assert.All(server.Requests, static request => Assert.Null(request.Header("sec-ch-ua-arch")));
    }

    [Fact]
    public async Task HintsStayOnThePagesOrigin()
    {
        await using var other = new LoopbackHttpServer(static request => request.Path == "/back" ? Reply.Status("302 Found", "", "Location: " + request.Header("X-Back")) : Reply.Ok(""));
        await using var server = new LoopbackHttpServer(request => request.Path == "/away"
            ? Reply.Status("302 Found", "", $"Location: {other.Url("/back")}")
            : Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch"));
        using var client = Client(Chrome);
        await SendAsync(client, server.Url("/page"), RequestKind.Navigate);

        // From another site's page.
        await SendAsync(client, server.Url("/fetch"), RequestKind.Fetch, other.Url("/page"));
        Assert.Null(server.Requests[^1].Header("sec-ch-ua-arch"));

        // Lost on the way out, and not back on return.
        await SendAsync(client, server.Url("/away"), RequestKind.Fetch, server.Url("/page"), ("X-Back", server.Url("/returned").ToString()));
        Assert.Equal(["/away", "/returned"], server.Requests.TakeLast(2).Select(static r => r.Path));
        Assert.Equal(["\"x86\"", null], server.Requests.TakeLast(2).Select(static r => r.Header("sec-ch-ua-arch")));
        Assert.Null(Assert.Single(other.Requests).Header("sec-ch-ua-arch"));

        // A navigation may come from anywhere.
        await SendAsync(client, server.Url("/link"), RequestKind.Navigate, other.Url("/page"));
        Assert.Equal("\"x86\"", server.Requests[^1].Header("sec-ch-ua-arch"));
    }

    [Fact]
    public async Task CriticalChRepeatsTheNavigationOnce()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch, Sec-CH-UA-Platform-Version", "Critical-CH: Sec-CH-UA-Arch, Sec-CH-UA-Platform-Version"));
        using var client = Client(Chrome);

        // The platform version, which the profile lacks, doesn't cause more.
        await SendAsync(client, server.Url("/"), RequestKind.Navigate);
        Assert.Equal([null, "\"x86\""], server.Requests.Select(static r => r.Header("sec-ch-ua-arch")));
        await SendAsync(client, server.Url("/"), RequestKind.Navigate);
        Assert.Equal(3, server.Requests.Count);
    }

    /// <summary>One handler can be several browsers, and none knows what another was asked for.</summary>
    [Fact]
    public async Task HintsAreRememberedForTheRequestsOwnProfile()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch"));
        using var client = Client(BuiltInProfiles.Firefox162Windows);
        var other = Chrome with { Identity = Chrome.Identity with { Name = "other" } };

        foreach (var profile in new[] { Chrome, other, Chrome })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
            request.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate);
            request.Options.Set(ChameleonRequestOptions.Profile, profile);
            (await client.SendAsync(request, CancellationToken)).Dispose();
        }

        Assert.Equal([null, null, "\"x86\""], server.Requests.Select(static r => r.Header("sec-ch-ua-arch")));
    }

    [Fact]
    public async Task CriticalChDoesNotRepeatAFormPost()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("", "Accept-CH: Sec-CH-UA-Arch", "Critical-CH: Sec-CH-UA-Arch"));
        using var client = Client(Chrome);
        using var request = new HttpRequestMessage(HttpMethod.Post, server.Url("/")) { Content = new StringContent("a=1") };
        request.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate);

        (await client.SendAsync(request, CancellationToken)).Dispose();

        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task TheProfilesHintsAndTheCallersWin()
    {
        var profile = Chrome with
        {
            Headers = Chrome.Headers with { ClientHints = new Dictionary<string, string> { ["Sec-CH-UA-Platform-Version"] = "\"19.0.0\"", ["Sec-CH-UA-Arch"] = "\"x86\"" } },
        };
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("", AcceptAll));
        using var client = Client(profile);

        await SendAsync(client, server.Url("/"), RequestKind.Navigate);
        await SendAsync(client, server.Url("/"), RequestKind.Navigate, null, ("Sec-CH-UA-Arch", "\"arm\""));

        var sent = server.Requests[1];
        Assert.Equal("\"19.0.0\"", sent.Header("sec-ch-ua-platform-version"));
        Assert.Equal("\"arm\"", sent.Header("sec-ch-ua-arch"));
        Assert.Single(sent.HeaderNames, static name => name.Equals("sec-ch-ua-arch", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>One line per fetch() of Edge 159, for every combination of the eight hints: the method and the headers from the hints on, in
    /// the order sent. The rest of the order comes from the profiles.</summary>
    [Fact]
    public void FetchOrderMatchesEdge()
    {
        string[] order = [.. BuiltInProfiles.Edge159Windows.Headers.HeaderOrder.Select(static name => name.ToLowerInvariant())];
        string[] captures = [.. File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Http", "Captures", "edge-159-windows.fetch-hint-orders.txt"))];
        var missed = 0;
        foreach (var captured in captures.Select(static line => line.Split('\t')[1].Split(' ')))
        {
            var actual = BrowserHeaderOrder.WithFetchHints(order, captured).Select(static name => name.ToLowerInvariant()).Where(captured.Contains);
            missed += actual.SequenceEqual(captured) ? 0 : 1;
        }

        Assert.Equal(512, captures.Length);
        // Slot collisions the model gets wrong; see BrowserHeaderOrder.WithFetchHints.
        Assert.Equal(23, missed);
    }

    [Fact]
    public void ChromeProfilesHintsAgreeWithTheirBrands()
    {
        var profiles = typeof(BuiltInProfiles).GetProperties()
            .Where(static property => property.PropertyType == typeof(ClientProfile))
            .Select(static property => (ClientProfile)property.GetValue(null)!)
            .ToList();
        foreach (var profile in profiles)
        {
            Assert.Equal(profile.Identity.ClientFamily == "Chrome", profile.Headers.ClientHints is not null);
            if (profile.Headers.ClientHints is { } hints)
            {
                var version = hints["sec-ch-ua-full-version"].Trim('"');
                Assert.StartsWith(profile.Identity.Version + ".", version);
                Assert.Equal(
                    profile.Headers.DefaultHeaders["sec-ch-ua"],
                    hints["sec-ch-ua-full-version-list"].Replace(version, profile.Identity.Version, StringComparison.Ordinal).Replace(".0.0.0", "", StringComparison.Ordinal));
            }
        }
    }

    private static HttpClient Client(ClientProfile profile) => new(new ChameleonHttpMessageHandler(profile, new ChameleonOptions { RememberClientHints = true }));

    private static async Task SendAsync(HttpClient client, Uri uri, RequestKind kind, Uri? initiator = null, (string Name, string Value)? header = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Options.Set(ChameleonRequestOptions.Kind, kind);
        if (initiator is not null)
        {
            request.Options.Set(ChameleonRequestOptions.Initiator, initiator);
        }

        if (header is { } extra)
        {
            request.Headers.Add(extra.Name, extra.Value);
        }

        using var response = await client.SendAsync(request, CancellationToken);
    }
}
