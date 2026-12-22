using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Chameleon.Net.Http;
using Chameleon.Net.Http.Http3;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace Chameleon.Net.Tests.Http3;

/// <summary>When the handler uses HTTP/3, and when it must not.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class Http3HandlerTests
{
    private static readonly ClientProfile Profile = BuiltInProfiles.Chrome154Windows with { Http3 = Http3TestProfile.Http3() };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task MovesToHttp3OnceAnnounced()
    {
        await using var server = await StartAsync();
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });

        Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        Assert.Equal("HTTP/3", await ProtocolAsync(client, server));
        Assert.Equal("HTTP/3", await ProtocolAsync(client, server));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task StaysOnTcpUnlessEnabledWithAProfileThatHasIt(bool enabled, bool section)
    {
        await using var server = await StartAsync();
        using var client = Client(new ChameleonOptions { EnableHttp3 = enabled }, section ? Profile : BuiltInProfiles.Chrome154Windows);

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        }
    }

    /// <summary>Without the option, the version a request asks for keeps being ignored.</summary>
    [Fact]
    public async Task IgnoresTheRequestedVersionWhenOff()
    {
        await using var server = await StartAsync();
        using var client = Client(new ChameleonOptions());

        using var response = await client.SendAsync(Exact(server.Url("/")), Cancellation);

        Assert.Equal(HttpVersion.Version20, response.Version);
    }

    [Fact]
    public async Task GoesStraightToHttp3WhenRequired()
    {
        await using var server = await StartAsync(HttpProtocols.Http3);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });

        using var response = await client.SendAsync(Exact(server.Url("/")), Cancellation);

        Assert.Equal("HTTP/3", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task FailsWhenRequiredWithoutASection()
    {
        await using var server = await StartAsync();
        using var client = Client(new ChameleonOptions { EnableHttp3 = true }, BuiltInProfiles.Chrome154Windows);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Exact(server.Url("/")), Cancellation));

        Assert.Equal(HttpRequestError.VersionNegotiationError, error.HttpRequestError);
    }

    /// <summary>Nothing may go around the proxy, not even one datagram to an address it announced.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NeverGoesAroundAProxy(bool perRequest)
    {
        using var udp = SilentSocket();
        await using var server = await StartAsync(HttpProtocols.Http1AndHttp2, udp);
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect);
        var webProxy = new FixedProxy(proxy.Uri());
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, Proxy = perRequest ? null : webProxy });

        for (var i = 0; i < 3; i++)
        {
            using var response = await client.SendAsync(Request(server.Url("/")), Cancellation);
            Assert.Equal("HTTP/2", await response.Content.ReadAsStringAsync(Cancellation));
        }

        var exact = Request(server.Url("/"));
        (exact.Version, exact.VersionPolicy) = (HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact);
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(exact, Cancellation));

        Assert.Equal(HttpRequestError.VersionNegotiationError, error.HttpRequestError);
        await Task.Delay(100, Cancellation);
        Assert.Equal(0, udp.Available);

        HttpRequestMessage Request(Uri uri)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, uri);
            if (perRequest)
            {
                request.Options.Set(ChameleonRequestOptions.Proxy, webProxy);
            }

            return request;
        }
    }

    /// <summary>What was learned directly stays unused through a proxy, and what a proxied response says isn't learned.</summary>
    [Fact]
    public async Task KeepsProxiedRequestsApart()
    {
        using var udp = SilentSocket();
        await using var server = await StartAsync(HttpProtocols.Http1AndHttp2, udp);
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });
        var proxied = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
        proxied.Options.Set(ChameleonRequestOptions.Proxy, new FixedProxy(proxy.Uri()));
        using (await client.SendAsync(proxied, Cancellation))
        {
        }

        Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        Assert.Equal(0, udp.Available);

        proxied = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
        proxied.Options.Set(ChameleonRequestOptions.Proxy, new FixedProxy(proxy.Uri()));
        using (await client.SendAsync(proxied, Cancellation))
        {
        }

        Assert.Equal(0, udp.Available);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FallsBackQuicklyWhereUdpIsBlocked(bool silent)
    {
        var udp = SilentSocket();
        await using var server = await StartAsync(HttpProtocols.Http1AndHttp2, udp);
        if (!silent)
        {
            udp.Dispose();
        }

        using (udp)
        using (var handler = new ChameleonHttpMessageHandler(Profile, Options(new ChameleonOptions { EnableHttp3 = true, ConnectTimeout = TimeSpan.FromSeconds(1) })))
        using (var client = new HttpClient(handler))
        {
            Assert.Equal("HTTP/2", await ProtocolAsync(client, server));

            var watch = Stopwatch.StartNew();
            Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(3));
            Assert.True(!silent || udp.Available > 0);

            // Once the handshake timed out too, nobody waits for HTTP/3 any more.
            var origin = new Origin("https", "127.0.0.1", server.EndPoint.Port);
            while (handler.Http3!.AltSvc.Knows(origin))
            {
                await Task.Delay(20, Cancellation);
            }

            Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        }
    }

    [Fact]
    public async Task ReportsAnUnreachableServerWhenRequired()
    {
        using var udp = SilentSocket();
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, ConnectTimeout = TimeSpan.FromMilliseconds(300) });

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Exact(new Uri($"https://{udp.LocalEndPoint}/")), Cancellation));

        Assert.Equal(HttpRequestError.ConnectionError, error.HttpRequestError);
        Assert.IsType<TimeoutException>(error.InnerException);
    }

    [Fact]
    public async Task ChecksTheCertificate()
    {
        await using var server = await StartAsync();
        using var client = new HttpClient(new ChameleonHttpMessageHandler(Profile, new ChameleonOptions { EnableHttp3 = true }));

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Exact(server.Url("/")), Cancellation));

        Assert.Equal(HttpRequestError.SecureConnectionError, error.HttpRequestError);
    }

    /// <summary>The path dies under a connection in use: the request moves to TCP, and so do later ones.</summary>
    [Fact]
    public async Task LeavesAPathThatDies()
    {
        var port = 0;
        await using var server = await KestrelHttp3Server.StartAsync(app => app.Run(context =>
        {
            context.Response.Headers.AltSvc = $"h3=\":{Volatile.Read(ref port)}\"";
            return context.Response.WriteAsync(context.Request.Protocol);
        }), altSvc: false);
        using var relay = new UdpRelay(server.EndPoint);
        Volatile.Write(ref port, relay.EndPoint.Port);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });
        Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        Assert.Equal("HTTP/3", await ProtocolAsync(client, server));

        relay.Blackhole = true;

        Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        var watch = Stopwatch.StartNew();
        Assert.Equal("HTTP/2", await ProtocolAsync(client, server));
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task SharesOneAttempt()
    {
        await using var server = await StartAsync();
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });
        await ProtocolAsync(client, server);

        var protocols = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => ProtocolAsync(client, server)));

        Assert.All(protocols, static protocol => Assert.Equal("HTTP/3", protocol));
    }

    /// <summary>Redirects, cookies and decompression sit above the connection: they work as with the other versions.</summary>
    [Fact]
    public async Task KeepsTheHandlersFeatures()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app =>
        {
            app.MapGet("/start", static context =>
            {
                context.Response.Cookies.Append("a", "1");
                context.Response.Redirect("/end");
                return Task.CompletedTask;
            });
            app.MapGet("/end", static context => context.Response.WriteAsync($"{context.Request.Protocol} {context.Request.Headers.Cookie}"));
        });
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, Cookies = new CookieContainer() });

        using var response = await client.SendAsync(Exact(server.Url("/start")), Cancellation);

        Assert.Equal("HTTP/3 a=1", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task SynchronousSendWorks()
    {
        await using var server = await StartAsync(HttpProtocols.Http3);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true });

        using var response = await Task.Run(() => client.Send(Exact(server.Url("/")), Cancellation), Cancellation);

        Assert.Equal(HttpVersion.Version30, response.Version);
    }

    /// <summary>What one profile learned or opened is not another's, even when they send the same bytes.</summary>
    [Fact]
    public async Task FollowsTheRequestsProfile()
    {
        await using var server = await StartAsync(respond: static context => $"{context.Request.Protocol} {context.Connection.RemotePort}");
        using var client = Client(new ChameleonOptions { EnableHttp3 = true }, BuiltInProfiles.Chrome154Windows);
        var other = Profile with { Identity = Profile.Identity with { Name = "other" } };

        Assert.StartsWith("HTTP/2", await GetAsync(null));
        Assert.StartsWith("HTTP/2", await GetAsync(Profile));
        var first = await GetAsync(Profile);
        Assert.StartsWith("HTTP/3", first);
        Assert.StartsWith("HTTP/2", await GetAsync(null));
        Assert.StartsWith("HTTP/2", await GetAsync(other));
        var second = await GetAsync(other);
        Assert.StartsWith("HTTP/3", second);
        Assert.NotEqual(first, second);
        Assert.Equal(first, await GetAsync(Profile));

        async Task<string> GetAsync(ClientProfile? profile)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
            if (profile is not null)
            {
                request.Options.Set(ChameleonRequestOptions.Profile, profile);
            }

            using var response = await client.SendAsync(request, Cancellation);
            return await response.Content.ReadAsStringAsync(Cancellation);
        }
    }

    /// <summary>Another address, or a lookup the caller's resolver doesn't see, would give the client away.</summary>
    [Fact]
    public async Task UsesTheConfiguredResolverAndLocalAddress()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS only has 127.0.0.1.");
        await using var server = await StartAsync(HttpProtocols.Http3, respond: static context => $"{context.Request.Protocol} {context.Connection.RemoteIpAddress}");
        var resolver = new FakeResolver(IPAddress.IPv6Loopback, IPAddress.Loopback);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, DnsResolver = resolver, LocalAddress = IPAddress.Parse("127.0.0.2") });

        using var response = await client.SendAsync(Exact(new Uri($"https://h3.test:{server.EndPoint.Port}/")), Cancellation);

        Assert.Equal("HTTP/3 127.0.0.2", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(["h3.test"], resolver.Lookups);
    }

    /// <summary>The cache is shared: a session resumed under another certificate would keep the first one's identity.</summary>
    [Fact]
    public async Task PresentsTheClientCertificate()
    {
        await using var server = await KestrelHttp3Server.StartAsync(
            static app => app.Run(static async context => await context.Response.WriteAsync((await context.Connection.GetClientCertificateAsync())?.Subject ?? "none")),
            HttpProtocols.Http3,
            configureTls: static tls =>
            {
                tls.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
                tls.ClientCertificateValidation = static (_, _, _) => true;
            });
        using var authority = new TestAuthority();
        using var alice = authority.Issue("CN=alice", TestAuthority.ClientAuthentication);
        using var bob = authority.Issue("CN=bob", TestAuthority.ClientAuthentication);
        var cache = new TlsSessionCache();
        var validator = new TrustAnyCertificate();

        foreach (var (certificate, expected) in new[] { (alice, "CN=alice"), (bob, "CN=bob"), (null, "none"), (alice, "CN=alice") })
        {
            var options = new ChameleonOptions { EnableHttp3 = true, TlsSessionCache = cache, CertificateValidator = validator };
            if (certificate is not null)
            {
                options.ClientCertificates = [certificate];
            }

            using var client = new HttpClient(new ChameleonHttpMessageHandler(Profile, options));
            using var response = await client.SendAsync(Exact(server.Url("/")), Cancellation);
            Assert.Equal(expected, await response.Content.ReadAsStringAsync(Cancellation));
        }
    }

    /// <summary>HTTP/3 would send the name in clear that TCP encrypts.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LeavesHostsWithEchToTcp(bool lookupFails)
    {
        using var udp = SilentSocket();
        await using var server = await StartAsync(HttpProtocols.Http1AndHttp2, udp);
        var uri = new Uri($"https://h3.test:{server.EndPoint.Port}/");
        var ech = new SwitchableEchConfig(new EchKey("public.test").ConfigList);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, DnsResolver = new FakeResolver(IPAddress.Loopback), EchConfigProvider = ech });

        Assert.Equal("HTTP/2", await client.GetStringAsync(uri, Cancellation));
        ech.Fails = lookupFails;
        // On the connection that is open, whatever became of HTTP/3.
        Assert.Equal("HTTP/2", await client.GetStringAsync(uri, Cancellation));
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Exact(uri), Cancellation));

        Assert.IsType<EncryptedClientHelloException>(error.InnerException);
        await Task.Delay(100, Cancellation);
        Assert.Equal(0, udp.Available);
    }

    [Fact]
    public async Task UsesHttp3ForHostsWithoutEch()
    {
        await using var server = await StartAsync(HttpProtocols.Http3);
        var ech = new FixedEchConfig([]);
        using var client = Client(new ChameleonOptions { EnableHttp3 = true, DnsResolver = new FakeResolver(IPAddress.Loopback), EchConfigProvider = ech });

        Assert.Equal("HTTP/3", await (await client.SendAsync(Exact(new Uri($"https://h3.test:{server.EndPoint.Port}/")), Cancellation)).Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(1, ech.Lookups);
    }

    private static Task<KestrelHttp3Server> StartAsync(HttpProtocols protocols = HttpProtocols.Http1AndHttp2AndHttp3, Socket? announced = null, Func<HttpContext, string>? respond = null)
    {
        var port = (announced?.LocalEndPoint as IPEndPoint)?.Port;
        return KestrelHttp3Server.StartAsync(app => app.Run(context =>
        {
            if (port is not null)
            {
                context.Response.Headers.AltSvc = $"h3=\":{port}\"";
            }

            return context.Response.WriteAsync(respond?.Invoke(context) ?? context.Request.Protocol);
        }), protocols);
    }

    private static Socket SilentSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private static HttpRequestMessage Exact(Uri uri) => new(HttpMethod.Get, uri)
    {
        Version = HttpVersion.Version30,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    private static ChameleonOptions Options(ChameleonOptions options)
    {
        options.CertificateValidator = new TrustAnyCertificate();
        return options;
    }

    private static HttpClient Client(ChameleonOptions options, ClientProfile? profile = null) =>
        new(new ChameleonHttpMessageHandler(profile ?? Profile, Options(options)));

    private static Task<string> ProtocolAsync(HttpClient client, KestrelHttp3Server server) => client.GetStringAsync(server.Url("/"), Cancellation);

    private sealed class SwitchableEchConfig(byte[] configList) : IEchConfigProvider
    {
        public bool Fails { get; set; }

        public ValueTask<ReadOnlyMemory<byte>> GetConfigListAsync(string host, int port, CancellationToken cancellationToken = default) =>
            Fails ? throw new IOException("No answer.") : ValueTask.FromResult<ReadOnlyMemory<byte>>(configList);
    }
}
