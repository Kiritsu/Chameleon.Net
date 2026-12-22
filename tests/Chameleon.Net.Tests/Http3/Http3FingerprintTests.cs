using System.Buffers.Binary;
using System.Net;
using System.Runtime.Versioning;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Http.Http3;
using Chameleon.Net.Http.Http3.Qpack;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Chameleon.Net.Tests.Http3;

/// <summary>What a built-in profile's HTTP/3 looks like on the wire, against what was captured from the browser.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class Http3FingerprintTests
{
    private static readonly ClientProfile Edge = BuiltInProfiles.Edge159Windows;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task EdgeSendsItsFirstPackets()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.Run(static context => context.Response.WriteAsync("ok")));
        for (var round = 0; round < 10; round++)
        {
            using var relay = new UdpRelay(server.EndPoint);
            using var client = Client();
            using var response = await client.SendAsync(Request(relay.EndPoint), Cancellation);

            var first = relay.Seen.Where(static seen => seen.FromClient).Take(2).Select(static seen => seen.Datagram).ToArray();
            Assert.All(first, static datagram => Assert.Equal(1250, datagram.Length));
            var (number1, numberLength1, connectionId, sourceLength, frames1) = Open(first[0]);
            var (number2, numberLength2, _, _, frames2) = Open(first[1]);
            Assert.Equal((1, 1, 2, 2), (number1, numberLength1, number2, numberLength2));
            Assert.Equal((8, 0), (connectionId.Length, sourceLength));

            var hello = new byte[frames1.Concat(frames2).Max(static frame => frame.Offset + frame.Data.Length)];
            foreach (var (offset, data) in frames1.Concat(frames2))
            {
                data.CopyTo(hello, offset);
            }

            // The first packet has the start, at most 86 bytes of it, and the end; the second everything between.
            Assert.Equal(hello.Length, frames1.Concat(frames2).Sum(static frame => frame.Data.Length));
            Assert.Equal(hello.Length, BinaryPrimitives.ReadInt32BigEndian(hello) - 0x01000000 + 4);
            var middle = frames2.Min(static frame => frame.Offset);
            Assert.InRange(middle, 55, 86);
            Assert.InRange(frames1.Sum(static frame => frame.Data.Length) - frames2.Sum(static frame => frame.Data.Length), -7, 0);
            AssertHello(hello);
        }
    }

    [Fact]
    public async Task EdgeOpensHttp3()
    {
        var received = new TaskCompletionSource<(byte[] Control, byte[] Request)>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = await ScriptedHttp3Server.StartAsync(async connection =>
        {
            await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            var control = await connection.AcceptInboundStreamAsync();
            Assert.Equal(2, control.Id);
            var request = await connection.AcceptInboundStreamAsync();
            using var requestBytes = new MemoryStream();
            await request.CopyToAsync(requestBytes);
            var buffer = new byte[1000];
            var length = 0;
            while (!Encoding.ASCII.GetString(buffer, 0, length).EndsWith("u=0, i", StringComparison.Ordinal))
            {
                length += await control.ReadAsync(buffer.AsMemory(length));
            }

            received.TrySetResult((buffer[..length], requestBytes.ToArray()));
            await request.WriteAsync(Http3Frame.Create(Http3FrameType.Headers, QpackEncoder.Encode([new(":status", "200")])), completeWrites: true);
        });
        using var client = Client();
        using var message = Request(server.EndPoint);
        message.Headers.Add("Cookie", "a=1; bb=2");
        message.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate);
        using var response = await client.SendAsync(message, Cancellation);

        var (controlBytes, request) = await received.Task.WaitAsync(Cancellation);
        var reader = new QuicReader(controlBytes);
        Assert.Equal(0, reader.ReadVarInt());
        Assert.Equal(Http3FrameType.Settings, reader.ReadVarInt());
        var settings = new QuicReader(reader.ReadBytes(reader.ReadVarInt()));
        Assert.Equal("01800100000680040000074064" + "3301", Convert.ToHexString(settings.ReadBytes(15)));
        Assert.Equal(0x21 % 0x1F, settings.ReadVarInt() % 0x1F);
        Assert.InRange(settings.ReadVarInt(), 0, uint.MaxValue);
        Assert.True(settings.IsEmpty);
        Assert.Equal(0x21 % 0x1F, reader.ReadVarInt() % 0x1F);
        var grease = reader.ReadVarInt();
        Assert.InRange(grease, 0, 3);
        reader.ReadBytes(grease);
        Assert.Equal("800F07000700" + Convert.ToHexString("u=0, i"u8), Convert.ToHexString(reader.ReadToEnd()));

        reader = new QuicReader(request);
        Assert.Equal(Http3FrameType.Headers, reader.ReadVarInt());
        var section = reader.ReadBytes(reader.ReadVarInt()).ToArray();
        Assert.True(reader.IsEmpty);
        var headers = await new QpackDecoder(0, 0, static _ => { }).DecodeAsync(0, section, Cancellation);
        Assert.Equal(
            [
                ":method", ":authority", ":scheme", ":path", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent",
                "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language", "cookie", "cookie", "priority",
            ],
            headers.Select(static header => header.Key));
    }

    /// <summary>Its packet numbering and layouts must survive loss too.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task EdgeSurvivesALossyPath(int seed)
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.Run(static context => context.Request.Body.CopyToAsync(context.Response.Body)));
        using var relay = new UdpRelay(server.EndPoint, loss: 0.05, reorder: 0.05, duplicate: 0.02, seed);
        using var client = Client();
        var body = new byte[300_000];
        new Random(seed).NextBytes(body);

        for (var i = 0; i < 3; i++)
        {
            using var message = Request(relay.EndPoint);
            message.Method = HttpMethod.Post;
            message.Content = new ByteArrayContent(body);
            using var response = await client.SendAsync(message, Cancellation);
            Assert.Equal(body, await response.Content.ReadAsByteArrayAsync(Cancellation));
        }
    }

    private static HttpClient Client() =>
        new(new ChameleonHttpMessageHandler(Edge, new ChameleonOptions { EnableHttp3 = true, CertificateValidator = new TrustAnyCertificate() }));

    private static HttpRequestMessage Request(IPEndPoint endpoint) => new(HttpMethod.Get, $"https://{endpoint}/")
    {
        Version = HttpVersion.Version30,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    private static (long Number, int NumberLength, byte[] ConnectionId, int SourceLength, List<(int Offset, byte[] Data)> Frames) Open(byte[] datagram)
    {
        Assert.True(QuicPacketHeader.TryParse(datagram, 0, out var header));
        Assert.Equal(QuicPacketType.Initial, header.Type);
        using var keys = QuicLevelKeys.Initial(header.Destination);
        var connectionId = header.Destination.ToArray();
        var sourceLength = header.Source.Length;
        var length = header.Length;
        var numberOffset = header.PacketNumberOffset;
        var numberLength = keys.SendHeader.Unprotect(datagram, numberOffset);
        var start = numberOffset + numberLength;
        var number = QuicPacketHeader.ReadPacketNumber(datagram.AsSpan(numberOffset, numberLength));
        var payload = new byte[length - start - QuicPacketKey.TagLength];
        Assert.True(keys.Send.TryOpen(number, datagram.AsSpan(0, start), datagram.AsSpan(start, length - start), payload));

        var frames = new List<(int, byte[])>();
        var reader = new QuicReader(payload);
        while (!reader.IsEmpty)
        {
            var type = reader.ReadVarInt();
            if (type == 0x06)
            {
                var offset = (int)reader.ReadVarInt();
                frames.Add((offset, reader.ReadBytes(reader.ReadVarInt()).ToArray()));
            }
            else
            {
                Assert.InRange(type, 0, 1);
            }
        }

        return (number, numberLength, connectionId, sourceLength, frames);
    }

    private static void AssertHello(byte[] hello)
    {
        // No session ID, the three TLS 1.3 suites, no compression.
        Assert.Equal("000006130113021303" + "0100", Convert.ToHexString(hello.AsSpan(38, 11)));
        var extensions = new Dictionary<int, byte[]>();
        for (var position = 51; position < hello.Length;)
        {
            var length = BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(position + 2));
            extensions.Add(BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(position)), hello.AsSpan(position + 4, length).ToArray());
            position += 4 + length;
        }

        Assert.Equal([10, 13, 16, 27, 43, 45, 51, 57, 17613, 65037], extensions.Keys.Where(static type => type != 0).Order());
        Assert.Equal("000811EC001D00170018", Convert.ToHexString(extensions[10]));
        Assert.Equal("0012040308040401050308050501080606010201", Convert.ToHexString(extensions[13]));
        Assert.Equal("0003026833", Convert.ToHexString(extensions[16]));
        Assert.Equal("020002", Convert.ToHexString(extensions[27]));
        Assert.Equal("020304", Convert.ToHexString(extensions[43]));
        Assert.Equal("0101", Convert.ToHexString(extensions[45]));
        Assert.Equal(1258, extensions[51].Length);
        Assert.Equal("0003026833", Convert.ToHexString(extensions[17613]));
        Assert.True(extensions[65037].Length is 186 or 218 or 250 or 282);

        var reader = new QuicReader(extensions[57]);
        var parameters = new Dictionary<long, string>();
        while (!reader.IsEmpty)
        {
            var id = reader.ReadVarInt();
            parameters.Add(id, Convert.ToHexString(reader.ReadBytes(reader.ReadVarInt())));
        }

        Assert.Matches("^00000001(00000001.A.A.A.A|.A.A.A.A00000001)$", parameters[0x11]);
        parameters.Remove(0x11);
        var grease = Assert.Single(parameters, static parameter => parameter.Key > 0x3128 && parameter.Key % 31 == 27);
        parameters.Remove(grease.Key);
        Assert.Equal(
            new SortedDictionary<long, string>
            {
                [0x01] = "80007530", [0x03] = "45C0", [0x04] = "80F00000", [0x05] = "80600000", [0x06] = "80600000", [0x07] = "80600000",
                [0x08] = "4064", [0x09] = "4067", [0x0F] = "", [0x20] = "80010000", [0x3128] = "4F524947",
            },
            new SortedDictionary<long, string>(parameters));
    }
}
