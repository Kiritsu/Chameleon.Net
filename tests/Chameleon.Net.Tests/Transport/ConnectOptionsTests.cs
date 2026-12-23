using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Transport;
using Chameleon.Net.WebSockets;

namespace Chameleon.Net.Tests.Transport;

/// <summary><see cref="ChameleonOptions.DnsResolver"/>, <see cref="ChameleonOptions.LocalAddress"/> and
/// <see cref="ChameleonOptions.TcpFingerprintApplicator"/>, through the handler and the WebSocket connector.</summary>
public sealed class ConnectOptionsTests
{
    private static readonly TransportProfile Fingerprint = new(null, 42, null, null);
    private static readonly ClientProfile Profile = BuiltInProfiles.OkHttp4Android13 with { Transport = Fingerprint };

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task TheHandlerUsesTheResolverAndTheApplicator()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        var resolver = new FakeResolver(IPAddress.Loopback);
        var applicator = new RecordingApplicator();
        using var client = Client(Profile, new ChameleonOptions { DnsResolver = resolver, LocalAddress = IPAddress.Loopback, TcpFingerprintApplicator = applicator });

        Assert.Equal("ok", await client.GetStringAsync(new Uri($"http://target.invalid:{server.Port}/"), CancellationToken));

        Assert.Equal(["target.invalid"], resolver.Lookups);
        AssertApplied(applicator);
    }

    [Fact]
    public async Task TheConnectorUsesTheResolverAndTheApplicator()
    {
        await using var server = new LoopbackWebSocketServer();
        var resolver = new FakeResolver(IPAddress.Loopback);
        var applicator = new RecordingApplicator();
        var connector = new ChameleonWebSocketConnector(
            new ChameleonOptions { DnsResolver = resolver, LocalAddress = IPAddress.Loopback, TcpFingerprintApplicator = applicator });

        using var webSocket = await connector.ConnectAsync(new UriBuilder(server.Uri) { Host = "target.invalid" }.Uri, Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("hello", CancellationToken);

        Assert.Equal("hello", await webSocket.ReceiveTextAsync(CancellationToken));
        Assert.Equal(["target.invalid"], resolver.Lookups);
        AssertApplied(applicator);
    }

    /// <summary>The proxy's name is ours to resolve; the target's is the proxy's, except with plain SOCKS4.</summary>
    [Theory]
    [InlineData("http", new[] { "proxy.invalid" })]
    [InlineData("socks5", new[] { "proxy.invalid" })]
    [InlineData("socks4a", new[] { "proxy.invalid" })]
    [InlineData("socks4", new[] { "target.invalid", "proxy.invalid" })]
    public async Task ConnectionsToAProxyUseThemToo(string scheme, string[] lookups)
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("via proxy"));
        await using var proxy = new LoopbackProxy(scheme switch { "http" => ProxyKind.HttpConnect, "socks5" => ProxyKind.Socks5, _ => ProxyKind.Socks4 });
        var resolver = new FakeResolver(IPAddress.Loopback);
        var applicator = new RecordingApplicator();
        using var client = Client(Profile, new ChameleonOptions
        {
            Proxy = new FixedProxy(new Uri($"{scheme}://proxy.invalid:{proxy.Port}")),
            DnsResolver = resolver,
            TcpFingerprintApplicator = applicator,
        });
        // The proxy resolves the target with the machine's own DNS, so only plain SOCKS4 can be given a made-up name.
        var target = scheme == "socks4" ? "target.invalid" : "localhost";

        Assert.Equal("via proxy", await client.GetStringAsync(new Uri($"http://{target}:{server.Port}/"), CancellationToken));

        Assert.Equal(lookups, resolver.Lookups);
        Assert.Single(proxy.Handshakes);
        AssertApplied(applicator);
    }

    [Fact]
    public async Task ProfilesWithoutATransportPartAreLeftAlone()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        var applicator = new RecordingApplicator();
        using var client = Client(Profile with { Transport = null }, new ChameleonOptions { TcpFingerprintApplicator = applicator });

        Assert.Equal("ok", await client.GetStringAsync(server.Url("/"), CancellationToken));

        Assert.Empty(applicator.Calls);
    }

    [Fact]
    public async Task AFailedLookupIsAConnectionError()
    {
        using var client = Client(Profile, new ChameleonOptions { DnsResolver = new FakeResolver() });

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(new Uri("http://target.invalid/"), CancellationToken));

        Assert.Equal(HttpRequestError.ConnectionError, exception.HttpRequestError);
    }

    private static HttpClient Client(ClientProfile profile, ChameleonOptions options) => new(new ChameleonHttpMessageHandler(profile, options));

    private static void AssertApplied(RecordingApplicator applicator)
    {
        var (_, profile, connected) = Assert.Single(applicator.Calls);
        Assert.Same(Fingerprint, profile);
        Assert.False(connected);
    }
}
