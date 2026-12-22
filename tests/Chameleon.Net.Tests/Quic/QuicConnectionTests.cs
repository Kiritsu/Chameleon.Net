using System.Net;
using System.Net.Quic;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Org.BouncyCastle.Security;
using QuicConnection = Chameleon.Net.Quic.QuicConnection;
using QuicConnectionOptions = Chameleon.Net.Quic.QuicConnectionOptions;
using QuicStream = Chameleon.Net.Quic.QuicStream;

namespace Chameleon.Net.Tests.Quic;

/// <summary>The QUIC client against MsQuic, straight or through a relay that misbehaves.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class QuicConnectionTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(1)]
    [InlineData(100_000)]
    [InlineData(20_000_000)]
    public async Task EchoesThroughFlowControl(int size)
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint);

        await EchoAsync(connection, size);

        Assert.Equal(MsQuicEchoServer.Protocol, connection.ApplicationProtocol);
    }

    [Theory]
    [InlineData(0x001D, 0x001D)]
    [InlineData(0x0017, 0x0017)]
    [InlineData(HybridKeyAgreement.X25519MLKEM768, HybridKeyAgreement.X25519MLKEM768)]
    public async Task HandshakesWithEveryLayout(int group, int share)
    {
        await using var server = await StartAsync();
        var tls = Http3TestProfile.Tls(groups: [(ushort)group, 0x001D], keyShares: share == 0x001D ? [0x001D] : [(ushort)share, 0x001D], alpn: MsQuicEchoServer.Protocol);
        foreach (var layout in Enum.GetValues<QuicCryptoLayout>())
        {
            using var connection = await ConnectAsync(server.EndPoint, Http3TestProfile.Quic(sourceConnectionIdLength: 8, crypto: layout), tls);
            await EchoAsync(connection, 5000);
        }
    }

    /// <summary>The server insists on a group without a key share: a second ClientHello over the same Initial packet space.</summary>
    [Fact]
    public async Task FollowsAHelloRetryRequest()
    {
        await using var server = await StartAsync();
        var tls = Http3TestProfile.Tls(groups: [0x11EB, 0x0017], keyShares: [0x11EB], alpn: MsQuicEchoServer.Protocol);

        using var connection = await ConnectAsync(server.EndPoint, tls: tls);

        await EchoAsync(connection, 5000);
    }

    [Theory]
    [InlineData((ushort)0x1301)]
    [InlineData((ushort)0x1302)]
    [InlineData((ushort)0x1303)]
    public async Task SpeaksEveryCipherSuite(ushort suite)
    {
        await using var server = await StartAsync();
        try
        {
            using var connection = await ConnectAsync(server.EndPoint, tls: Http3TestProfile.Tls(cipherSuites: [suite], alpn: MsQuicEchoServer.Protocol));
            await EchoAsync(connection, 300_000);
        }
        catch (QuicConnectionException exception) when (suite == 0x1303 && exception is { ByPeer: true, Code: >= QuicErrorCode.CryptoError })
        {
            Assert.Skip("Schannel offers no ChaCha20-Poly1305 here.");
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task SurvivesLossReorderingAndDuplicates(int seed)
    {
        await using var server = await StartAsync();
        using var relay = new UdpRelay(server.EndPoint, loss: 0.05, reorder: 0.05, duplicate: 0.02, seed);
        using var connection = await ConnectAsync(relay.EndPoint);

        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => EchoAsync(connection, 400_000)));

        Assert.True(connection.PacketsLost > 0);
    }

    /// <summary>Losing nearly half of everything mostly exercises the handshake's own timers.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task HandshakesOverATerriblePath(int seed)
    {
        await using var server = await StartAsync();
        using var relay = new UdpRelay(server.EndPoint, loss: 0.3, reorder: 0.1, duplicate: 0.1, seed);
        using var connection = await ConnectAsync(relay.EndPoint);

        await EchoAsync(connection, 20_000);
    }

    [Fact]
    public async Task UpdatesKeys()
    {
        await using var server = await StartAsync();
        using var relay = new UdpRelay(server.EndPoint, loss: 0.01, reorder: 0.03);
        using var connection = await ConnectAsync(relay.EndPoint, configure: static options => options with { KeyUpdateAfter = 200 });

        await EchoAsync(connection, 4_000_000);

        Assert.True(connection.KeyUpdates >= 2, $"{connection.KeyUpdates} updates");
    }

    [Fact]
    public async Task WaitsForAFreeStream()
    {
        await using var server = await StartAsync(streams: 2);
        using var connection = await ConnectAsync(server.EndPoint);

        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => EchoAsync(connection, 3000)));
    }

    /// <summary>Unread responses fill the connection's window; a reader of another stream still gets its data.</summary>
    [Fact]
    public async Task UnreadStreamsDontStarveOthers()
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint, Http3TestProfile.Quic(streamWindow: 150_000, connectionWindow: 200_000));
        var unread = await connection.OpenBidirectionalStreamAsync(Cancellation);
        await unread.WriteAsync(new byte[140_000], finish: true, Cancellation);

        await EchoAsync(connection, 500_000);

        var total = 0;
        var buffer = new byte[10_000];
        for (int read; (read = await unread.ReadAsync(buffer, Cancellation)) > 0;)
        {
            total += read;
        }

        Assert.Equal(140_000, total);
    }

    [Fact]
    public async Task ResetsAreConfinedToTheirStream()
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint);
        for (var i = 0; i < 150; i++)
        {
            var stream = await connection.OpenBidirectionalStreamAsync(Cancellation);
            await stream.WriteAsync(new byte[5000], finish: false, Cancellation);
            stream.Reset(5);
            stream.StopReceiving(5);
            await Assert.ThrowsAsync<QuicStreamException>(async () => await stream.WriteAsync(new byte[1], finish: false, Cancellation));
        }

        await EchoAsync(connection, 100_000);
    }

    [Fact]
    public async Task ResumesASession()
    {
        await using var server = await StartAsync();
        var ticket = new TaskCompletionSource<SessionTicket>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var first = await ConnectAsync(server.EndPoint, configure: options => options with { OnTicket = received => ticket.TrySetResult(received) }))
        {
            Assert.False(first.SessionResumed);
            await EchoAsync(first, 100);
            if (await Task.WhenAny(ticket.Task, Task.Delay(3000, Cancellation)) != ticket.Task)
            {
                Assert.Skip("The server's TLS library sends no tickets here.");
            }
        }

        var resumption = await ticket.Task;
        using var second = await ConnectAsync(server.EndPoint, configure: options => options with { Resumption = resumption });

        await EchoAsync(second, 5000);
    }

    [Fact]
    public async Task ReportsTheServersClose()
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint);
        await EchoAsync(connection, 100);
        var stream = await connection.OpenBidirectionalStreamAsync(Cancellation);

        await server.LastConnection!.CloseAsync(0x123, Cancellation);

        var error = await Assert.ThrowsAsync<QuicConnectionException>(async () => await stream.ReadAsync(new byte[10], Cancellation));
        Assert.Equal((0x123L, true, true), (error.Code, error.IsApplicationError, error.ByPeer));
        await connection.Closed.WaitAsync(Cancellation);
    }

    [Fact]
    public async Task TellsTheServerItCloses()
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint);
        await EchoAsync(connection, 100);

        connection.Close(0x42);

        Assert.Equal(0x42, await server.ClientCloseCode.WaitAsync(Cancellation));
    }

    [Fact]
    public async Task AnUntrustedCertificateFailsTheHandshake()
    {
        await using var server = await StartAsync();

        var error = await Assert.ThrowsAsync<QuicConnectionException>(
            () => ConnectAsync(server.EndPoint, configure: static options => options with { CertificateValidator = new SystemCertificateValidator() }));

        Assert.Equal(QuicErrorCode.CryptoError + 42, error.Code);
    }

    [Fact]
    public async Task AClosedPortFailsQuickly()
    {
        using var unused = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        unused.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var endpoint = (IPEndPoint)unused.LocalEndPoint!;
        unused.Close();

        await Assert.ThrowsAsync<QuicConnectionException>(() => ConnectAsync(endpoint));
    }

    [Fact]
    public async Task IdleConnectionsTimeOut()
    {
        await using var server = await StartAsync();
        using var connection = await ConnectAsync(server.EndPoint, Http3TestProfile.Quic(idleTimeout: 700));

        var reason = await connection.Closed.WaitAsync(TimeSpan.FromSeconds(10), Cancellation);

        Assert.Contains("timed out", reason.Message, StringComparison.Ordinal);
    }

    /// <summary>A listener that sends every client a Retry first, by the RFC's own construction, then lets MsQuic answer. MsQuic can't
    /// validate a token it didn't issue, so only the client's half is checked: the second Initial.</summary>
    [Fact]
    public async Task AnswersARetryWithItsToken()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var connecting = ConnectAsync((IPEndPoint)server.Client.LocalEndPoint!);
        var first = await server.ReceiveAsync(Cancellation);
        var (destination, source, token) = Ids(first.Buffer);
        Assert.Empty(token);
        Assert.Equal(1250, first.Buffer.Length);

        byte[] retry = [0xF0, 0, 0, 0, 1, (byte)source.Length, .. source, 4, 9, 8, 7, 6, .. "a token"u8, .. new byte[16]];
        var forged = retry.ToArray();
        QuicRetryIntegrity.ComputeTag(destination, retry.AsSpan(0, retry.Length - 16), retry.AsSpan(retry.Length - 16));
        await server.SendAsync(forged, first.RemoteEndPoint, Cancellation);
        await server.SendAsync(retry, first.RemoteEndPoint, Cancellation);

        byte[] second;
        do
        {
            second = (await server.ReceiveAsync(Cancellation)).Buffer;
        }
        while (Ids(second).Token.Length == 0);

        Assert.Equal([9, 8, 7, 6], Ids(second).Destination);
        Assert.Equal("a token"u8.ToArray(), Ids(second).Token);
        Assert.Equal(1250, second.Length);
        Assert.True(OpenInitial(second, [9, 8, 7, 6]).Number > 0);
        Assert.False(connecting.IsCompleted);
    }

    /// <summary>As Edge 159 did when a server stayed silent: packets 1 and 2, then every 300, 600, 1200 ms one of them again, laid out
    /// anew, a packet number left out before each.</summary>
    [Fact]
    public async Task RepeatsAnUnansweredClientHelloLikeChromium()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var edge = BuiltInProfiles.Edge159Windows.Http3!;
        var connecting = ConnectAsync((IPEndPoint)server.Client.LocalEndPoint!, edge.Quic, edge.Tls);

        var packets = new List<(long Number, List<(long Start, long End)> Crypto, byte[] Payload)>();
        var times = new List<TimeSpan>();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        byte[]? destination = null;
        while (packets.Count < 5)
        {
            var datagram = (await server.ReceiveAsync(Cancellation)).Buffer;
            times.Add(clock.Elapsed);
            Assert.Equal(1250, datagram.Length);
            destination ??= Ids(datagram).Destination;
            var (number, payload) = OpenInitial(datagram, destination);
            packets.Add((number, CryptoRanges(payload), payload));
        }

        Assert.Equal([1, 2, 4, 6, 8], packets.Select(static p => p.Number));
        Assert.Equal(2, packets[0].Crypto.Count);
        Assert.Equal(packets[0].Crypto, packets[2].Crypto);
        Assert.Equal(packets[1].Crypto, packets[3].Crypto);
        Assert.Equal(packets[0].Crypto, packets[4].Crypto);
        Assert.NotEqual(packets[0].Payload, packets[2].Payload);

        // Late is the machine's fault, early would be ours.
        Assert.InRange((times[2] - times[1]).TotalMilliseconds, 250, 900);
        Assert.True(times[3] - times[2] > TimeSpan.FromMilliseconds(500));
        Assert.True(times[4] - times[3] > TimeSpan.FromMilliseconds(1000));
        Assert.False(connecting.IsCompleted);
    }

    private static (long Number, byte[] Payload) OpenInitial(byte[] datagram, byte[] destinationConnectionId)
    {
        Assert.True(QuicPacketHeader.TryParse(datagram, 0, out var header));
        var (client, _) = QuicKeyDerivation.InitialSecrets(destinationConnectionId);
        using var headerKey = new QuicHeaderKey(QuicCipherSuite.Aes128GcmSha256, client);
        using var key = new QuicPacketKey(QuicCipherSuite.Aes128GcmSha256, client);
        var length = header.PacketNumberOffset + headerKey.Unprotect(datagram, header.PacketNumberOffset);
        var number = QuicPacketHeader.ReadPacketNumber(datagram.AsSpan(header.PacketNumberOffset..length));
        var payload = new byte[header.Length - length - QuicPacketKey.TagLength];
        Assert.True(key.TryOpen(number, datagram.AsSpan(0, length), datagram.AsSpan(length..header.Length), payload));
        return (number, payload);
    }

    /// <summary>What the CRYPTO frames among PING and PADDING cover, joined where they touch.</summary>
    private static List<(long Start, long End)> CryptoRanges(byte[] payload)
    {
        var frames = new List<(long Start, long End)>();
        var reader = new QuicReader(payload);
        while (reader.Remaining > 0)
        {
            var type = reader.ReadByte();
            if (type == 0x06)
            {
                var offset = reader.ReadVarInt();
                frames.Add((offset, offset + reader.ReadBytes(reader.ReadVarInt()).Length));
            }
            else
            {
                Assert.InRange(type, 0, 1);
            }
        }

        var ranges = new List<(long Start, long End)>();
        foreach (var (start, end) in frames.Order())
        {
            if (ranges.Count > 0 && ranges[^1].End == start)
            {
                ranges[^1] = (ranges[^1].Start, end);
            }
            else
            {
                ranges.Add((start, end));
            }
        }

        return ranges;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task VersionNegotiationEndsTheAttemptOnlyWithoutVersion1(bool offersVersion1)
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var connecting = ConnectAsync((IPEndPoint)server.Client.LocalEndPoint!);
        var first = await server.ReceiveAsync(Cancellation);
        var (destination, source, _) = Ids(first.Buffer);

        byte[] negotiation =
        [
            0x80, 0, 0, 0, 0, (byte)source.Length, .. source, (byte)destination.Length, .. destination,
            0x0A, 0x1A, 0x2A, 0x3A, 0, 0, 0, offersVersion1 ? (byte)1 : (byte)9,
        ];
        await server.SendAsync(negotiation, first.RemoteEndPoint, Cancellation);

        if (offersVersion1)
        {
            await Task.Delay(200, Cancellation);
            Assert.False(connecting.IsCompleted);
        }
        else
        {
            var error = await Assert.ThrowsAsync<QuicConnectionException>(() => connecting);
            Assert.Contains("version 1", error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ADeadPathIsNoticedBeforeTheIdleTimeout()
    {
        await using var server = await StartAsync();
        using var relay = new UdpRelay(server.EndPoint);
        using var connection = await ConnectAsync(relay.EndPoint, configure: static options => options with { BlackholeDelay = TimeSpan.FromSeconds(1) });
        await EchoAsync(connection, 1000);
        relay.Blackhole = true;

        var stream = await connection.OpenBidirectionalStreamAsync(Cancellation);
        await stream.WriteAsync(new byte[10], finish: true, Cancellation);

        var error = await Assert.ThrowsAsync<QuicConnectionException>(async () => await stream.ReadAsync(new byte[10], Cancellation));
        Assert.Contains("stopped answering", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Noise on the path, and altered copies of real packets, change nothing.</summary>
    [Fact]
    public async Task IgnoresForgedPackets()
    {
        await using var server = await StartAsync();
        using var relay = new UdpRelay(server.EndPoint);
        var random = new Random(3);
        relay.Filter = (fromClient, datagram) =>
        {
            if (!fromClient)
            {
                var altered = datagram.ToArray();
                altered[random.Next(altered.Length)] ^= (byte)random.Next(1, 256);
                relay.SendToClient(altered);
                var noise = new byte[random.Next(1, 1200)];
                random.NextBytes(noise);
                relay.SendToClient(noise);
                relay.SendToClient(datagram[..random.Next(1, datagram.Length)]);
            }

            return datagram;
        };
        using var connection = await ConnectAsync(relay.EndPoint);

        await EchoAsync(connection, 500_000);
    }

    private static async Task<MsQuicEchoServer> StartAsync(int streams = 100)
    {
        Assert.SkipUnless(QuicListener.IsSupported, "MsQuic isn't available.");
        return await MsQuicEchoServer.StartAsync(streams: streams);
    }

    private static Task<QuicConnection> ConnectAsync(
        IPEndPoint endpoint, QuicProfile? quic = null, TlsProfile? tls = null, Func<QuicConnectionOptions, QuicConnectionOptions>? configure = null)
    {
        var random = new SecureRandom();
        var options = new QuicConnectionOptions(
            "127.0.0.1",
            tls ?? Http3TestProfile.Tls(alpn: MsQuicEchoServer.Protocol),
            quic ?? Http3TestProfile.Quic(),
            new ClientHelloEncoder(random).ForConnection(),
            new TrustAnyCertificate(),
            random);
        return QuicConnection.ConnectAsync(endpoint, configure?.Invoke(options) ?? options, Cancellation);
    }

    private static async Task EchoAsync(QuicConnection connection, int size)
    {
        var data = RandomNumberGenerator.GetBytes(size);
        var stream = await connection.OpenBidirectionalStreamAsync(Cancellation);
        var writing = WriteAsync(stream, data);
        var echoed = new MemoryStream();
        var buffer = new byte[32 * 1024];
        for (int read; (read = await stream.ReadAsync(buffer, Cancellation)) > 0;)
        {
            echoed.Write(buffer, 0, read);
        }

        await writing;
        Assert.True(data.AsSpan().SequenceEqual(echoed.ToArray()));
    }

    private static async Task WriteAsync(QuicStream stream, byte[] data)
    {
        for (var offset = 0; offset < data.Length; offset += 50_000)
        {
            var count = Math.Min(50_000, data.Length - offset);
            await stream.WriteAsync(data.AsMemory(offset, count), finish: offset + count == data.Length, Cancellation);
        }
    }

    private static (byte[] Destination, byte[] Source, byte[] Token) Ids(byte[] datagram)
    {
        Assert.True(QuicPacketHeader.TryParse(datagram, 0, out var header));
        Assert.Equal(QuicPacketType.Initial, header.Type);
        return (header.Destination.ToArray(), header.Source.ToArray(), header.Token.ToArray());
    }
}
