using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Transport;

namespace Chameleon.Net.Tests.Transport;

/// <summary>The SOCKS4 and SOCKS4a byte exchange, against a scripted proxy.</summary>
public sealed class Socks4TransportTests
{
    private static readonly DnsEndPoint Proxy = new("proxy.example", 1080);
    private static readonly byte[] Granted = [0, 0x5A, 0, 0, 0, 0, 0, 0];

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RequestCarriesThePortAddressAndUserId()
    {
        var proxy = new ScriptedProxy(Granted);

        await using var stream = await new Socks4Transport(proxy, Proxy, "alice").ConnectAsync(new DnsEndPoint("10.1.2.3", 443), CancellationToken);

        Assert.Equal(Proxy, proxy.Contacted);
        byte[] expected = [4, 1, 0x01, 0xBB, 10, 1, 2, 3, .. "alice"u8.ToArray(), 0];
        Assert.Equal(expected, proxy.Written);
        Assert.False(proxy.Disposed);
    }

    [Fact]
    public async Task PlainSocks4SendsTheFirstIPv4AddressOfTheHost()
    {
        var proxy = new ScriptedProxy(Granted);
        string? lookedUp = null;
        var transport = new Socks4Transport(proxy, Proxy, null, proxyResolvesHostNames: false, (host, _) =>
        {
            lookedUp = host;
            return Task.FromResult<IPAddress[]>([IPAddress.IPv6Loopback, IPAddress.Parse("192.0.2.7"), IPAddress.Parse("192.0.2.8")]);
        });

        await using var stream = await transport.ConnectAsync(new DnsEndPoint("example.com", 80), CancellationToken);

        Assert.Equal("example.com", lookedUp);
        byte[] expected = [4, 1, 0, 80, 192, 0, 2, 7, 0];
        Assert.Equal(expected, proxy.Written);
    }

    [Fact]
    public async Task Socks4aSendsTheHostNameForTheProxyToResolve()
    {
        var proxy = new ScriptedProxy(Granted);
        var transport = new Socks4Transport(proxy, Proxy, "alice", proxyResolvesHostNames: true, NoLookup);

        await using var stream = await transport.ConnectAsync(new DnsEndPoint("example.com", 443), CancellationToken);

        byte[] expected = [4, 1, 0x01, 0xBB, 0, 0, 0, 1, .. "alice"u8.ToArray(), 0, .. "example.com"u8.ToArray(), 0];
        Assert.Equal(expected, proxy.Written);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AddressLiteralsAreSentAsAddresses(bool socks4a)
    {
        var proxy = new ScriptedProxy(Granted);
        var transport = new Socks4Transport(proxy, Proxy, null, socks4a, NoLookup);

        await using var stream = await transport.ConnectAsync(new DnsEndPoint("::ffff:10.1.2.3", 80), CancellationToken);

        byte[] expected = [4, 1, 0, 80, 10, 1, 2, 3, 0];
        Assert.Equal(expected, proxy.Written);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IPv6TargetsAreRejectedWithoutContactingTheProxy(bool socks4a)
    {
        var proxy = new ScriptedProxy(Granted);
        var transport = new Socks4Transport(proxy, Proxy, null, socks4a, NoLookup);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => transport.ConnectAsync(new DnsEndPoint("::1", 443), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Contains("IPv4 addresses only", exception.Message, StringComparison.Ordinal);
        Assert.Null(proxy.Contacted);
    }

    [Fact]
    public async Task HostWithoutAnIPv4AddressIsAProxyTunnelError()
    {
        var proxy = new ScriptedProxy(Granted);
        var transport = new Socks4Transport(proxy, Proxy, null, proxyResolvesHostNames: false, static (_, _) => Task.FromResult<IPAddress[]>([IPAddress.IPv6Loopback]));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => transport.ConnectAsync(new DnsEndPoint("example.com", 443), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Contains("no IPv4 address", exception.Message, StringComparison.Ordinal);
        Assert.Null(proxy.Contacted);
    }

    /// <summary>Left for the connection pool to report as it does for a direct connection.</summary>
    [Fact]
    public async Task LookupFailuresPassThroughWithoutContactingTheProxy()
    {
        var proxy = new ScriptedProxy(Granted);
        var transport = new Socks4Transport(proxy, Proxy, null, proxyResolvesHostNames: false,
            static (_, _) => throw new SocketException((int)SocketError.HostNotFound));

        var exception = await Assert.ThrowsAsync<SocketException>(() => transport.ConnectAsync(new DnsEndPoint("example.com", 443), CancellationToken));

        Assert.Equal(SocketError.HostNotFound, exception.SocketErrorCode);
        Assert.Null(proxy.Contacted);
    }

    /// <summary>The protocol says 0; some proxies echo the request's version.</summary>
    [Fact]
    public async Task ReplyVersionFourIsAccepted()
    {
        var proxy = new ScriptedProxy([4, 0x5A, 0, 0, 0, 0, 0, 0]);

        await using var stream = await new Socks4Transport(proxy, Proxy).ConnectAsync(new DnsEndPoint("10.1.2.3", 443), CancellationToken);

        Assert.False(proxy.Disposed);
    }

    [Theory]
    [InlineData((byte)0x5B, "request rejected or failed")]
    [InlineData((byte)0x5C, "could not reach the client's identd")]
    [InlineData((byte)0x5D, "identd reported a different user ID")]
    public async Task RefusalsAreProxyTunnelErrors(byte status, string reason)
    {
        var proxy = new ScriptedProxy([0, status, 0, 0, 0, 0, 0, 0]);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            new Socks4Transport(proxy, Proxy).ConnectAsync(new DnsEndPoint("10.1.2.3", 443), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Equal($"The SOCKS4 proxy proxy.example:1080 refused to connect to 10.1.2.3:443: {reason}.", exception.Message);
        Assert.True(proxy.Disposed);
    }

    [Fact]
    public async Task MalformedReplyIsAProxyTunnelError()
    {
        var proxy = new ScriptedProxy([5, 0x5A, 0, 0, 0, 0, 0, 0]);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            new Socks4Transport(proxy, Proxy, null, proxyResolvesHostNames: true).ConnectAsync(new DnsEndPoint("10.1.2.3", 443), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Equal("The SOCKS4a proxy proxy.example:1080 sent a malformed reply.", exception.Message);
        Assert.True(proxy.Disposed);
    }

    [Fact]
    public async Task ProxyClosingMidReplyIsAProxyTunnelError()
    {
        var proxy = new ScriptedProxy([0, 0x5A, 0]);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            new Socks4Transport(proxy, Proxy).ConnectAsync(new DnsEndPoint("10.1.2.3", 443), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.IsAssignableFrom<IOException>(exception.InnerException);
        Assert.True(proxy.Disposed);
    }

    [Fact]
    public void UserIdsAreLimitedTo255BytesWithoutNul()
    {
        var proxy = new ScriptedProxy(Granted);

        Assert.Throws<ArgumentException>(() => new Socks4Transport(proxy, Proxy, new string('a', 256)));
        Assert.Throws<ArgumentException>(() => new Socks4Transport(proxy, Proxy, "a\0b"));
        _ = new Socks4Transport(proxy, Proxy, new string('a', 255));
    }

    private static Task<IPAddress[]> NoLookup(string host, CancellationToken cancellationToken) =>
        throw new InvalidOperationException($"{host} should not be looked up locally.");

    /// <summary>Plays back the proxy's reply and records what the client wrote.</summary>
    private sealed class ScriptedProxy(byte[] reply) : ITransport
    {
        private readonly List<byte> _written = [];

        public DnsEndPoint? Contacted { get; private set; }

        public byte[] Written => [.. _written];

        public bool Disposed { get; private set; }

        public Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default)
        {
            Contacted = endpoint;
            return Task.FromResult<Stream>(new ScriptedStream(reply, _written, () => Disposed = true));
        }
    }

    private sealed class ScriptedStream(byte[] reply, List<byte> written, Action disposed) : Stream
    {
        private readonly MemoryStream _reply = new(reply);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => _reply.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => written.AddRange(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _reply.Dispose();
                disposed();
            }

            base.Dispose(disposing);
        }
    }
}
