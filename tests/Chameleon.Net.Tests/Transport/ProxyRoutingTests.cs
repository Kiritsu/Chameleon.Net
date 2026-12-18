using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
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
        var routing = new ProxyRouting(toProxy, new FixedProxy(new Uri(proxyUri)));

        var transport = routing.For(new Uri("https://127.0.0.1/"), BuiltInProfiles.OkHttp4Android13);
        await Assert.ThrowsAsync<SocketException>(() => transport.ConnectAsync(new DnsEndPoint("127.0.0.1", 443), CancellationToken));

        Assert.Equal(new DnsEndPoint("proxy.example", expectedPort), toProxy.Contacted);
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
