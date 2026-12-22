using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Tests.Http;

/// <summary>One handler, several identities: <see cref="ChameleonRequestOptions.Profile"/> and <see cref="ChameleonRequestOptions.Cookies"/>.</summary>
public sealed class RequestIdentityTests
{
    private static readonly ClientProfile OkHttp = BuiltInProfiles.OkHttp4Android13;
    private static readonly ClientProfile Firefox = BuiltInProfiles.Firefox162Windows;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task EachProfileHasItsOwnConnections()
    {
        await using var server = new LoopbackHttpServer(static request => Reply.Ok(request.Header("User-Agent")!));
        using var client = Client(OkHttp);

        var agents = new List<string>();
        foreach (var profile in (ClientProfile?[])[null, Firefox, null, Firefox, OkHttp])
        {
            agents.Add(await GetAsync(client, server.Url("/"), profile));
        }

        Assert.Equal(["okhttp", "Mozilla", "okhttp", "Mozilla", "okhttp"], agents.Select(static agent => agent.Split('/')[0]));
        // Asking for the handler's only profile changes nothing.
        Assert.Equal([0, 1, 0, 1, 0], server.Requests.Select(static r => r.Connection));
    }

    /// <summary>Copies with another identity look the same on the wire, but aren't the same client.</summary>
    [Fact]
    public async Task Http2ConnectionsAreNotSharedAcrossProfiles()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static (HttpContext context) => context.Connection.Id), certificate: certificate);
        using var client = Client(Firefox);
        var alice = Named("alice");

        var connections = await Task.WhenAll(((ClientProfile?[])[null, alice, Named("bob"), alice, null, Named("alice")]).Select(profile => GetAsync(client, server.Url("/"), profile)));

        Assert.Equal(3, connections.Distinct().Count());
        Assert.Equal(connections[0], connections[4]);
        Assert.Equal(connections[1], connections[3]);
        Assert.Equal(connections[1], connections[5]);
        Assert.Equal(3, server.ConnectionCount);
    }

    [Fact]
    public async Task TlsSessionsAreNotSharedAcrossProfiles()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "ok"), certificate: certificate);
        var logs = new CapturingLoggerProvider();
        using var loggerFactory = LoggerFactory.Create(builder => builder.AddProvider(logs).SetMinimumLevel(LogLevel.Debug));
        var options = new ChameleonOptions { CertificateValidator = new TrustAnyCertificate(), TlsSessionCache = new TlsSessionCache(), LoggerFactory = loggerFactory };

        // Same TlsProfile instance in both; a handler each, so that every request connects.
        foreach (var name in (string[])["alice", "bob", "alice"])
        {
            using var client = new HttpClient(new ChameleonHttpMessageHandler(OkHttp, options));
            await GetAsync(client, server.Url("/"), OkHttp with { Identity = OkHttp.Identity with { Name = name } });
        }

        Assert.Equal(["False", "False", "True"], logs.Messages.Where(static m => m.StartsWith("Connected to", StringComparison.Ordinal)).Select(static m => m.Split(' ')[^1]));
    }

    [Fact]
    public async Task TheSelectorIsOnlyAskedForRequestsWithoutAProfile()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        var selector = new CountingSelector(OkHttp);
        using var client = new HttpClient(new ChameleonHttpMessageHandler(new ChameleonOptions { ProfileSelector = selector }));

        await GetAsync(client, server.Url("/"), Firefox);
        Assert.Equal(0, selector.Asked);

        await GetAsync(client, server.Url("/"), null);
        await GetAsync(client, server.Url("/"), null);
        Assert.Equal(1, selector.Asked);
    }

    [Fact]
    public async Task RedirectsKeepTheProfileAndTheCookies()
    {
        await using var other = new LoopbackHttpServer(static request => Reply.Ok($"{request.Header("User-Agent")!.Split('/')[0]} {request.Header("Cookie")}"));
        await using var server = new LoopbackHttpServer(_ => Reply.Status("302 Found", string.Empty, $"Location: {other.Url("/")}", "Set-Cookie: session=alice; Path=/"));
        var configured = new CookieContainer();
        var own = new CookieContainer();
        using var client = Client(OkHttp, configured);

        // Cookies ignore ports, so the other server gets the cookie too.
        Assert.Equal("Mozilla session=alice", await GetAsync(client, server.Url("/"), Firefox, own));

        Assert.Equal(1, own.Count);
        Assert.Equal(0, configured.Count);
    }

    [Fact]
    public async Task TheRequestsCookiesReplaceTheConfiguredOnes()
    {
        await using var server = new LoopbackHttpServer(static request => Reply.Ok(request.Header("Cookie") ?? "none"));
        var configured = Jar(server, "configured");
        var own = Jar(server, "own");
        using var client = Client(OkHttp, configured);

        Assert.Equal("id=configured", await GetAsync(client, server.Url("/"), null));
        Assert.Equal("id=own", await GetAsync(client, server.Url("/"), null, own));
        Assert.Equal("none", await GetAsync(client, server.Url("/"), null, new CookieContainer()));
    }

    private static ClientProfile Named(string name) => Firefox with { Identity = Firefox.Identity with { Name = name } };

    private static CookieContainer Jar(LoopbackHttpServer server, string id)
    {
        var jar = new CookieContainer();
        jar.Add(server.Url("/"), new Cookie("id", id));
        return jar;
    }

    private static HttpClient Client(ClientProfile profile, CookieContainer? cookies = null) =>
        new(new ChameleonHttpMessageHandler(profile, new ChameleonOptions { CertificateValidator = new TrustAnyCertificate(), Cookies = cookies }));

    private static async Task<string> GetAsync(HttpClient client, Uri uri, ClientProfile? profile, CookieContainer? cookies = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        if (profile is not null)
        {
            request.Options.Set(ChameleonRequestOptions.Profile, profile);
        }

        if (cookies is not null)
        {
            request.Options.Set(ChameleonRequestOptions.Cookies, cookies);
        }

        using var response = await client.SendAsync(request, CancellationToken);
        return await response.Content.ReadAsStringAsync(CancellationToken);
    }

    private sealed class CountingSelector(ClientProfile profile) : IProfileSelector
    {
        public int Asked { get; private set; }

        public ClientProfile SelectForConnection(Origin origin)
        {
            Asked++;
            return profile;
        }
    }
}
