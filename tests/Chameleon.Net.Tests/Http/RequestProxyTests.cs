using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Microsoft.AspNetCore.Builder;

namespace Chameleon.Net.Tests.Http;

/// <summary>Proxies that change from one request to the next: <see cref="ChameleonRequestOptions.Proxy"/> and rotating <see cref="IWebProxy"/>s.</summary>
public sealed class RequestProxyTests
{
    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task TheRequestsProxyReplacesTheConfiguredOne()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var configured = new LoopbackProxy(ProxyKind.Socks5);
        await using var own = new LoopbackProxy(ProxyKind.Socks5);
        using var client = Client(new FixedProxy(configured.Uri()));

        await GetAsync(client, target.Url("/configured"));
        await GetAsync(client, target.Url("/own"), new FixedProxy(own.Uri()));
        await GetAsync(client, target.Url("/direct"), new WebProxy());

        Assert.Single(configured.Handshakes);
        Assert.Single(own.Handshakes);
        Assert.Equal([0, 1, 2], target.Requests.Select(static r => r.Connection));
    }

    /// <summary>The connection is found again by proxy address and credentials, so callers may create a new <see cref="IWebProxy"/> per request.</summary>
    [Fact]
    public async Task ConnectionsAreReusedPerProxyAndCredentials()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        using var client = Client();

        foreach (var session in (string[])["a", "b", "a", "b", "a"])
        {
            await GetAsync(client, target.Url("/"), new FixedProxy(proxy.Uri(session)));
        }

        Assert.Equal(2, proxy.Handshakes.Count);
        Assert.Equal([0, 1, 0, 1, 0], target.Requests.Select(static r => r.Connection));
    }

    /// <summary>HTTP/2 shares one connection per origin: it must not carry a request meant for another proxy.</summary>
    [Fact]
    public async Task Http2ConnectionsAreNotSharedAcrossProxies()
    {
        await using var target = await KestrelHttp2Server.StartAsync(static app =>
            app.MapGet("/", static (Microsoft.AspNetCore.Http.HttpContext context) => context.Connection.Id));
        await using var first = new LoopbackProxy(ProxyKind.HttpConnect);
        await using var second = new LoopbackProxy(ProxyKind.HttpConnect);
        using var client = Client();

        var throughFirst = await GetAsync(client, target.Url("/"), new FixedProxy(first.Uri()), http2: true);
        var throughSecond = await GetAsync(client, target.Url("/"), new FixedProxy(second.Uri()), http2: true);
        var firstAgain = await GetAsync(client, target.Url("/"), new FixedProxy(first.Uri()), http2: true);
        var direct = await GetAsync(client, target.Url("/"), http2: true);

        Assert.Equal(throughFirst, firstAgain);
        Assert.Equal(3, new[] { throughFirst, throughSecond, direct }.Distinct().Count());
        Assert.Single(first.Handshakes);
        Assert.Single(second.Handshakes);
    }

    [Fact]
    public async Task ForwardedRequestsCarryTheCredentialsOfTheirOwnProxy()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect);
        using var client = Client();

        await GetAsync(client, target.Url("/"), new FixedProxy(proxy.Uri("a:1")));
        await GetAsync(client, target.Url("/"), new FixedProxy(proxy.Uri("b:2")));

        Assert.Equal(["Proxy-Authorization: Basic YTox", "Proxy-Authorization: Basic Yjoy"], proxy.Handshakes.Select(static head => head.Split("\r\n")[^1]));
    }

    [Fact]
    public async Task ARotatingWebProxyIsFollowedDespitePooledConnections()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var first = new LoopbackProxy(ProxyKind.Socks5);
        await using var second = new LoopbackProxy(ProxyKind.Socks5);
        var rotating = new RotatingProxy(first.Uri(), second.Uri());
        using var client = Client(rotating);

        for (var i = 0; i < 4; i++)
        {
            await GetAsync(client, target.Url("/"));
        }

        Assert.Equal(4, rotating.Asked);
        Assert.Single(first.Handshakes);
        Assert.Single(second.Handshakes);
        Assert.Equal([0, 1, 0, 1], target.Requests.Select(static r => r.Connection));
    }

    [Fact]
    public async Task RedirectsStayOnTheRequestsProxy()
    {
        await using var other = new LoopbackHttpServer(static _ => Reply.Ok("redirected"));
        await using var target = new LoopbackHttpServer(_ => Reply.Status("302 Found", string.Empty, $"Location: {other.Url("/")}"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5);
        using var client = Client();

        Assert.Equal("redirected", await GetAsync(client, target.Url("/"), new FixedProxy(proxy.Uri())));

        Assert.Equal([$"target=127.0.0.1:{target.Port}", $"target=127.0.0.1:{other.Port}"], proxy.Handshakes.Select(static h => h.Split(' ')[^1]));
    }

    /// <summary>A replay after a stale pooled connection must not move the request to another proxy.</summary>
    [Fact]
    public async Task ReplaysStayOnTheSameProxy()
    {
        await using var target = new LoopbackHttpServer(static request => request.Path == "/first"
            ? Reply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", close: true)
            : Reply.Ok("ok"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5);
        await using var unused = new LoopbackProxy(ProxyKind.Socks5);
        var rotating = new RotatingProxy(proxy.Uri(), proxy.Uri(), unused.Uri());
        using var client = Client(rotating);

        await GetAsync(client, target.Url("/first"));
        await GetAsync(client, target.Url("/second"));

        Assert.Equal(2, rotating.Asked);
        Assert.Equal(2, proxy.Handshakes.Count);
        Assert.Empty(unused.Handshakes);
    }

    [Theory]
    [InlineData("ftp://proxy.example:21")]
    [InlineData("socks4://user:secret@proxy.example")]
    public async Task UnsupportedProxiesAreRejected(string proxy)
    {
        using var client = Client();

        var exception = await Assert.ThrowsAsync<NotSupportedException>(() => GetAsync(client, new Uri("http://target.example/"), new WebProxy(proxy)));

        Assert.DoesNotContain("secret", exception.Message, StringComparison.Ordinal);
    }

    private static HttpClient Client(IWebProxy? proxy = null) =>
        new(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { Proxy = proxy }));

    private static async Task<string> GetAsync(HttpClient client, Uri uri, IWebProxy? proxy = null, bool http2 = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        if (http2)
        {
            request.Version = HttpVersion.Version20;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        }

        if (proxy is not null)
        {
            request.Options.Set(ChameleonRequestOptions.Proxy, proxy);
        }

        using var response = await client.SendAsync(request, CancellationToken);
        return await response.Content.ReadAsStringAsync(CancellationToken);
    }

    /// <summary>Hands out its proxies in turn, one per question.</summary>
    private sealed class RotatingProxy(params Uri[] proxies) : IWebProxy
    {
        public int Asked { get; private set; }

        public ICredentials? Credentials { get; set; }

        public Uri GetProxy(Uri destination) => proxies[Asked++ % proxies.Length];

        public bool IsBypassed(Uri host) => false;
    }
}
