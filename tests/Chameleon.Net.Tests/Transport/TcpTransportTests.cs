using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Transport;

namespace Chameleon.Net.Tests.Transport;

public sealed class TcpTransportTests
{
    private static readonly TransportProfile Fingerprint = new(null, 42, null, null);

    /// <summary>TEST-NET-1: either nothing answers or, without a network, connecting fails at once. The tests hold both ways.</summary>
    private static readonly IPAddress Dead = IPAddress.Parse("192.0.2.1");

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public void AddressFamiliesAlternateStartingWithTheResolversFirst()
    {
        IPAddress[] resolved = [.. "2001:db8::1 2001:db8::2 2001:db8::3 192.0.2.1 ::ffff:192.0.2.1 192.0.2.2".Split(' ').Select(IPAddress.Parse)];

        Assert.Equal(["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2", "2001:db8::3"], TcpTransport.Interleave(resolved).Select(static a => a.ToString()));
        Assert.Equal("192.0.2.2", TcpTransport.Interleave(Enumerable.Reverse(resolved))[0].ToString());
    }

    [Fact]
    public async Task ADeadAddressOnlyCostsItsHeadStart()
    {
        using var listener = Listen(IPAddress.Loopback);
        var applicator = new RecordingApplicator();
        var transport = new TcpTransport(new FakeResolver(Dead, IPAddress.Loopback)).WithFingerprint(applicator, Fingerprint);

        await using (await transport.ConnectAsync(Target(listener), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken))
        {
            Assert.Equal(2, applicator.Calls.Count);
            await AssertOpenAsync(applicator, 1);
        }

        await AssertOpenAsync(applicator, 0);
    }

    /// <summary>The head start never ends here: only the failure can start the second attempt.</summary>
    [Fact]
    public async Task AFailedAttemptStartsTheNextOneRightAway()
    {
        using var listener = Listen(IPAddress.Loopback);
        var transport = new TcpTransport(new FakeResolver(IPAddress.IPv6Loopback, IPAddress.Loopback)) { AttemptDelay = Timeout.InfiniteTimeSpan };

        await using var stream = await transport.ConnectAsync(Target(listener), CancellationToken).WaitAsync(TimeSpan.FromSeconds(20), CancellationToken);

        Assert.True(stream.CanWrite);
    }

    /// <summary>A fast first address leaves the others alone.</summary>
    [Fact]
    public async Task OneAttemptIsEnoughWhenItSucceeds()
    {
        using var listener = Listen(IPAddress.Loopback);
        var applicator = new RecordingApplicator();
        var transport = new TcpTransport(new FakeResolver(IPAddress.Loopback, Dead)) { AttemptDelay = Timeout.InfiniteTimeSpan }.WithFingerprint(applicator, Fingerprint);

        await using var stream = await transport.ConnectAsync(Target(listener), CancellationToken);

        Assert.Single(applicator.Calls);
    }

    /// <summary>Every address answers and nobody waits, so several attempts connect: all but the winner have to be closed.</summary>
    [Fact]
    public async Task LosersThatConnectedAreClosed()
    {
        using var listener = Listen(IPAddress.Any);
        var addresses = Enumerable.Range(1, 8).Select(static i => new IPAddress([127, 0, 0, (byte)i])).ToArray();
        for (var round = 0; round < 20; round++)
        {
            var applicator = new RecordingApplicator();
            var transport = new TcpTransport(new FakeResolver(addresses)) { AttemptDelay = TimeSpan.Zero }.WithFingerprint(applicator, Fingerprint);

            await using var stream = await transport.ConnectAsync(Target(listener), CancellationToken);

            await AssertOpenAsync(applicator, 1);
        }
    }

    [Fact]
    public async Task WhenEveryAddressFailsTheErrorNamesEachOne()
    {
        int port;
        using (var listener = Listen(IPAddress.Loopback))
        {
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        var applicator = new RecordingApplicator();
        var transport = new TcpTransport(new FakeResolver(IPAddress.IPv6Loopback, IPAddress.Loopback)).WithFingerprint(applicator, Fingerprint);

        var exception = await Assert.ThrowsAsync<SocketException>(() => transport.ConnectAsync(new DnsEndPoint("target.invalid", port), CancellationToken));

        Assert.Contains($"target.invalid:{port}", exception.Message, StringComparison.Ordinal);
        Assert.Contains("::1: ", exception.Message, StringComparison.Ordinal);
        Assert.Contains("127.0.0.1: ConnectionRefused", exception.Message, StringComparison.Ordinal);
        await AssertOpenAsync(applicator, 0);
    }

    [Fact]
    public async Task CancellationClosesTheAttemptsUnderWay()
    {
        using var listener = Listen(IPAddress.Loopback);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
        var applicator = new RecordingApplicator(cancellation.Cancel);
        var transport = new TcpTransport(new FakeResolver(IPAddress.Loopback)).WithFingerprint(applicator, Fingerprint);

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transport.ConnectAsync(Target(listener), cancellation.Token));

        Assert.Equal(cancellation.Token, exception.CancellationToken);
        Assert.Single(applicator.Calls);
        await AssertOpenAsync(applicator, 0);
    }

    [Fact]
    public async Task CancellationDoesNotWaitForAResolverThatIgnoresIt()
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new TcpTransport(new HangingResolver()).ConnectAsync(new DnsEndPoint("target.invalid", 443), cancellation.Token)
                .WaitAsync(TimeSpan.FromSeconds(10), CancellationToken));
    }

    [Fact]
    public async Task AThrowingApplicatorIsNotMistakenForADeadAddress()
    {
        var applicator = new RecordingApplicator(static () => throw new InvalidOperationException("broken"));
        var transport = new TcpTransport(new FakeResolver(IPAddress.Loopback, IPAddress.IPv6Loopback)).WithFingerprint(applicator, Fingerprint);

        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.ConnectAsync(new DnsEndPoint("target.invalid", 443), CancellationToken));

        Assert.Single(applicator.Calls);
        await AssertOpenAsync(applicator, 0);
    }

    [Fact]
    public async Task AHostWithoutAddressesIsNotFound()
    {
        var exception = await Assert.ThrowsAsync<SocketException>(() =>
            new TcpTransport(new FakeResolver()).ConnectAsync(new DnsEndPoint("target.invalid", 443), CancellationToken));

        Assert.Equal(SocketError.HostNotFound, exception.SocketErrorCode);
        Assert.Contains("target.invalid", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AddressLiteralsAreNotLookedUp()
    {
        using var listener = Listen(IPAddress.Loopback);
        var resolver = new FakeResolver();

        await using var stream = await new TcpTransport(resolver).ConnectAsync(new DnsEndPoint("127.0.0.1", Target(listener).Port), CancellationToken);

        Assert.Empty(resolver.Lookups);
    }

    [Fact]
    public async Task ConnectsFromTheLocalAddress()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS only configures 127.0.0.1 on its loopback interface.");
        using var listener = Listen(IPAddress.Loopback);
        var local = IPAddress.Parse("127.0.0.2");
        // The IPv6 address can't be reached from an IPv4 one and is left out.
        var transport = new TcpTransport(new FakeResolver(IPAddress.IPv6Loopback, IPAddress.Loopback), local) { AttemptDelay = Timeout.InfiniteTimeSpan };

        await using var stream = await transport.ConnectAsync(Target(listener), CancellationToken);
        using var accepted = await listener.AcceptSocketAsync(CancellationToken);

        Assert.Equal(local, ((IPEndPoint)accepted.RemoteEndPoint!).Address);
    }

    [Fact]
    public async Task ALocalAddressOfTheWrongFamilyIsExplained()
    {
        var transport = new TcpTransport(new FakeResolver(IPAddress.Loopback), IPAddress.IPv6Loopback);

        var exception = await Assert.ThrowsAsync<SocketException>(() => transport.ConnectAsync(new DnsEndPoint("target.invalid", 443), CancellationToken));

        Assert.Equal(SocketError.AddressFamilyNotSupported, exception.SocketErrorCode);
        Assert.Contains("to reach from ::1", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(AddressFamily.InterNetwork)]
    [InlineData(AddressFamily.InterNetworkV6)]
    public void TheTtlApplicatorSetsTheTtlOfBothFamilies(AddressFamily family)
    {
        Assert.SkipUnless(family == AddressFamily.InterNetwork || Socket.OSSupportsIPv6, "No IPv6 on this machine.");
        using var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
        var original = socket.Ttl;

        new TtlFingerprintApplicator().Apply(socket, new TransportProfile(65535, null, 1460, null));
        Assert.Equal(original, socket.Ttl);

        new TtlFingerprintApplicator().Apply(socket, Fingerprint);
        Assert.Equal(42, socket.Ttl);
    }

    private static TcpListener Listen(IPAddress address)
    {
        var listener = new TcpListener(address, 0);
        listener.Start();
        return listener;
    }

    private static DnsEndPoint Target(TcpListener listener) => new("target.invalid", ((IPEndPoint)listener.LocalEndpoint).Port);

    /// <summary>Losers are closed in the background, a moment after the winner is returned.</summary>
    private static async Task AssertOpenAsync(RecordingApplicator applicator, int expected)
    {
        int Open() => applicator.Calls.Count(static call => !call.Socket.SafeHandle.IsClosed);

        for (var waited = 0; Open() != expected && waited < 5000; waited += 10)
        {
            await Task.Delay(10, CancellationToken);
        }

        Assert.Equal(expected, Open());
    }

    private sealed class HangingResolver : IDnsResolver
    {
        public Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken = default) =>
            new TaskCompletionSource<IReadOnlyList<IPAddress>>().Task;
    }
}
