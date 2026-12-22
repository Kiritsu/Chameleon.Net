using Chameleon.Net.Http.Http3;
using Chameleon.Net.Http.Http3.Qpack;

namespace Chameleon.Net.Tests.Http3;

public sealed class QpackTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private readonly List<byte[]> _instructions = [];

    /// <summary>RFC 9204 Appendix B, all of it on one table.</summary>
    [Fact]
    public async Task DecodesTheRfcExamples()
    {
        var decoder = Decoder();
        Assert.Equal([new(":path", "/index.html")], await DecodeAsync(decoder, 0, "0000510b2f696e6465782e68746d6c"));
        Assert.Empty(_instructions);

        Feed(decoder, "3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
        Assert.Equal([new(":authority", "www.example.com"), new(":path", "/sample/path")], await DecodeAsync(decoder, 4, "03811011"));
        Assert.Equal(["02", "84"], Instructions());

        Feed(decoder, "4a637573746f6d2d6b65790c637573746f6d2d76616c7565");
        Feed(decoder, "02");
        Assert.Equal(
            [new(":authority", "www.example.com"), new(":path", "/"), new("custom-key", "custom-value")],
            await DecodeAsync(decoder, 8, "050080c181"));
        Assert.Equal(["01", "01", "88"], Instructions());

        // Evicts the first entry; the example's table then holds "custom-value2" last.
        Feed(decoder, "810d637573746f6d2d76616c756532");
        Assert.Equal([new("custom-key", "custom-value2")], await DecodeAsync(decoder, 12, "060080"));
        decoder.CancelStream(8);
        Assert.Equal(["01", "8c", "48"], Instructions());
    }

    [Fact]
    public async Task WaitsForInserts()
    {
        var decoder = Decoder();
        var waiting = DecodeAsync(decoder, 4, "03811011");
        await Task.Delay(20, Cancellation);
        Assert.False(waiting.IsCompleted);

        // One byte at a time: instructions end wherever packets do.
        foreach (var octet in Convert.FromHexString("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"))
        {
            decoder.OnEncoderStream([octet]);
        }

        Assert.Equal([new(":authority", "www.example.com"), new(":path", "/sample/path")], await waiting);
        Assert.Equal(["01", "01", "84"], Instructions());
    }

    [Fact]
    public async Task LimitsBlockedStreams()
    {
        var decoder = Decoder(blocked: 1);
        var waiting = DecodeAsync(decoder, 0, "03811011");

        await AssertFailsAsync(decoder, "03811011");

        decoder.Fail(new IOException("Closed."));
        await Assert.ThrowsAsync<IOException>(() => waiting);
    }

    [Theory]
    [InlineData("")]
    [InlineData("00")]
    [InlineData("0000ff")] // Truncated integer.
    [InlineData("0000ff80808080808080")] // Oversized integer.
    [InlineData("0000ff24")] // Static index 99.
    [InlineData("0000510b2f69")] // Truncated string.
    [InlineData("000080")] // Dynamic reference with a Required Insert Count of 0.
    [InlineData("000010")] // Post-base too.
    [InlineData("ff7f00")] // Insert count out of range.
    public Task RefusesInvalidSections(string section) => AssertFailsAsync(Decoder(), section);

    [Fact]
    public async Task RefusesANegativeBase()
    {
        var decoder = Decoder();
        Feed(decoder, "3fbd01436162630164");

        await AssertFailsAsync(decoder, "028280");
    }

    [Theory]
    [InlineData("3fe21f")] // Capacity above what was advertised.
    [InlineData("c00161")] // An entry in a table of no capacity.
    [InlineData("3fbd018000")] // A name from an empty table.
    [InlineData("3fbd0100")] // A duplicate from one.
    [InlineData("3fbd01ff2400")] // Static index 99.
    [InlineData("5fffffffff7f")] // A name of gigabytes.
    public void RefusesInvalidInstructions(string instructions)
    {
        var error = Assert.Throws<QpackException>(() => Feed(Decoder(capacity: 4096), instructions));
        Assert.Equal(Http3ErrorCode.QpackEncoderStreamError, error.Code);
    }

    [Fact]
    public async Task DecodesWhatItEncodes()
    {
        KeyValuePair<string, string>[] headers =
        [
            new(":method", "GET"), new(":authority", "example.com"), new(":scheme", "https"), new(":path", "/a?b=c"),
            new("user-agent", "Mozilla/5.0 (X11; Linux x86_64)"), new("x-custom", "\u00e9\u00ff"), new("accept", "*/*"), new("empty", ""),
            new("long", new string('~', 5000)),
        ];

        Assert.Equal(headers, await Decoder(capacity: 0).DecodeAsync(0, QpackEncoder.Encode(headers), Cancellation));
        Assert.Empty(_instructions);
    }

    [Fact]
    public async Task NeverLeaksOtherExceptions()
    {
        var random = new Random(11);
        for (var i = 0; i < 20_000; i++)
        {
            var noise = new byte[random.Next(0, 40)];
            random.NextBytes(noise);
            var decoder = Decoder(blocked: 0);
            try
            {
                decoder.OnEncoderStream(noise);
            }
            catch (QpackException)
            {
            }

            try
            {
                await decoder.DecodeAsync(0, noise, Cancellation);
            }
            catch (QpackException)
            {
            }
        }
    }

    private QpackDecoder Decoder(int capacity = 220, int blocked = 10) => new(capacity, blocked, _instructions.Add);

    private static void Feed(QpackDecoder decoder, string hex) => decoder.OnEncoderStream(Convert.FromHexString(hex));

    private static Task<List<KeyValuePair<string, string>>> DecodeAsync(QpackDecoder decoder, long stream, string hex) =>
        decoder.DecodeAsync(stream, Convert.FromHexString(hex), Cancellation).AsTask();

    private static async Task AssertFailsAsync(QpackDecoder decoder, string hex)
    {
        var error = await Assert.ThrowsAsync<QpackException>(() => DecodeAsync(decoder, 0, hex));
        Assert.Equal(Http3ErrorCode.QpackDecompressionFailed, error.Code);
    }

    private string[] Instructions()
    {
        var sent = _instructions.Select(Convert.ToHexStringLower).ToArray();
        _instructions.Clear();
        return sent;
    }
}
