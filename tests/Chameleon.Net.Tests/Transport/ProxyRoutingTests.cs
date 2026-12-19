using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;

namespace Chameleon.Net.Tests.Transport;

public sealed class ProxyRoutingTests
{
    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    /// <summary><see cref="Uri"/> reports port -1 for the socks schemes when none is given.</summary>
    [Theory]
    [InlineData("socks4://proxy.example", 1080)]
    [InlineData("socks4a://proxy.example", 1080)]
    [InlineData("socks5://proxy.example", 1080)]
    [InlineData("socks5h://proxy.example", 1080)]
    [InlineData("socks5://proxy.example:9050", 9050)]
    public async Task SocksProxiesWithoutAPortUse1080(string proxyUri, int expectedPort)
    {
        var toProxy = new RefusingTransport();
        var routing = new ProxyRouting(toProxy, new FixedProxy(new Uri(proxyUri)), new BouncyCastleTlsConnectionFactory());

        var transport = routing.TransportThrough(routing.Resolve(new Uri("https://127.0.0.1/"), null), BuiltInProfiles.OkHttp4Android13);
        await Assert.ThrowsAsync<SocketException>(() => transport.ConnectAsync(new DnsEndPoint("127.0.0.1", 443), CancellationToken));

        Assert.Equal(new DnsEndPoint("proxy.example", expectedPort), toProxy.Contacted);
    }

    /// <summary>The ClientHello a proxy sees is the profile's, narrowed to http/1.1: the requests to the proxy can't be HTTP/2.</summary>
    [Theory]
    [InlineData("https://proxy.example", 443)]
    [InlineData("HTTPS://proxy.example:8443", 8443)]
    public async Task HttpsProxiesGetTheProfilesClientHelloWithHttp11Only(string proxyUri, int expectedPort)
    {
        var tls = new RecordingTlsConnectionFactory();
        var profile = BuiltInProfiles.Chromium152Windows;
        var routing = new ProxyRouting(new RefusingTransport(), new FixedProxy(new Uri(proxyUri)), tls);

        var tunnel = routing.TransportThrough(routing.Resolve(new Uri("https://target.example/"), null), profile);
        await Assert.ThrowsAsync<SocketException>(() => tunnel.ConnectAsync(new DnsEndPoint("target.example", 443), CancellationToken));
        var forward = routing.ForwardProxyFor(routing.Resolve(new Uri("http://target.example/"), null), profile);
        Assert.NotNull(forward);
        await Assert.ThrowsAsync<SocketException>(() => forward.Transport.ConnectAsync(forward.Endpoint, CancellationToken));

        Assert.Equal(2, tls.Requests.Count);
        Assert.All(tls.Requests, request =>
        {
            Assert.Equal(("proxy.example", expectedPort), (request.Host, request.Port));
            Assert.Equal(profile.Tls.CipherSuites, request.Profile.CipherSuites);
            Assert.Equal(["http/1.1"], Assert.Single(request.Profile.Extensions.OfType<AlpnExtension>()).Protocols);
        });
    }

    /// <summary>What decides whether connections and TLS sessions are shared: the proxy itself, not the object that named it.</summary>
    [Fact]
    public void ProxiesAreTheSameWhenAddressAndCredentialsAre()
    {
        var target = new Uri("https://target.example/");
        var routing = new ProxyRouting(new RefusingTransport(), null, new RecordingTlsConnectionFactory());
        ProxyServer? Resolve(string uri, NetworkCredential? credentials = null) => routing.Resolve(target, new WebProxy(uri) { Credentials = credentials });

        var proxy = Resolve("http://user:p%40ss@proxy.example:8080");

        Assert.Equal(proxy, Resolve("HTTP://user:p%40ss@PROXY.example:8080"));
        Assert.Equal(proxy, Resolve("http://proxy.example:8080", new NetworkCredential("user", "p@ss")));
        Assert.NotEqual(proxy, Resolve("http://other:p%40ss@proxy.example:8080"));
        Assert.NotEqual(proxy, Resolve("http://user:other@proxy.example:8080"));
        Assert.NotEqual(proxy, Resolve("http://proxy.example:8080"));
        Assert.NotEqual(proxy, Resolve("http://user:p%40ss@proxy.example:8081"));
        Assert.NotEqual(proxy, Resolve("https://user:p%40ss@proxy.example:8080"));
        Assert.Equal("http://proxy.example:8080", proxy?.ToString());
    }

    private sealed class RecordingTlsConnectionFactory : ITlsConnectionFactory
    {
        public List<(string Host, int Port, TlsProfile Profile)> Requests { get; } = [];

        public Task<TlsConnection> ConnectAsync(ITransport transport, string host, int port, TlsProfile profile, CancellationToken cancellationToken = default)
        {
            Requests.Add((host, port, profile));
            throw new SocketException((int)SocketError.ConnectionRefused);
        }
    }

    private sealed class RefusingTransport : ITransport
    {
        public DnsEndPoint? Contacted { get; private set; }

        public Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default)
        {
            Contacted = endpoint;
            throw new SocketException((int)SocketError.ConnectionRefused);
        }
    }
}
