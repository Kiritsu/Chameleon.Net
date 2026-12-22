using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;

namespace Chameleon.Net.Tests.Quic;

public sealed class QuicBufferTests
{
    /// <summary>Against a plain set of integers.</summary>
    [Fact]
    public void RangeSetBehavesLikeASet()
    {
        var random = new Random(7);
        for (var round = 0; round < 200; round++)
        {
            var ranges = new QuicRangeSet();
            var model = new HashSet<long>();
            for (var step = 0; step < 60; step++)
            {
                var start = random.Next(100);
                var end = start + random.Next(20);
                var remove = random.Next(3) == 0;
                for (var i = start; i < end; i++)
                {
                    _ = remove ? model.Remove(i) : model.Add(i);
                }

                if (remove)
                {
                    ranges.Remove(start, end);
                }
                else
                {
                    ranges.Add(start, end);
                }

                Assert.Equal(model.Order(), Enumerable.Range(0, 130).Select(static i => (long)i).Where(ranges.Contains));
                for (var i = 1; i < ranges.Count; i++)
                {
                    Assert.True(ranges[i - 1].End < ranges[i].Start);
                }
            }
        }
    }

    /// <summary>A lossy channel between the two buffers: whatever is lost, duplicated or late, the bytes come out right.</summary>
    [Fact]
    public void BuffersSurviveLossAndReordering()
    {
        var random = new Random(11);
        for (var round = 0; round < 50; round++)
        {
            var data = new byte[random.Next(1, 200_000)];
            random.NextBytes(data);
            var send = new QuicSendBuffer();
            var receive = new QuicReceiveBuffer();
            var inFlight = new List<(long Offset, int Length, bool Fin, byte[] Data)>();
            var output = new MemoryStream();
            var buffer = new byte[5000];
            var written = 0;
            var finished = false;
            while (!send.IsAcknowledged)
            {
                if (written < data.Length)
                {
                    var count = Math.Min(data.Length - written, random.Next(1, 20_000));
                    send.Append(data.AsSpan(written, count));
                    written += count;
                }
                else
                {
                    send.Finish();
                }

                while (inFlight.Count < 30 && send.TryTake(random.Next(1, 1300), long.MaxValue, out var offset, out var length, out var fin))
                {
                    var copy = new byte[length];
                    send.CopyTo(offset, copy);
                    inFlight.Add((offset, length, fin, copy));
                }

                var index = random.Next(inFlight.Count);
                var packet = inFlight[index];
                if (random.Next(5) > 0)
                {
                    receive.Write(packet.Offset, packet.Data);
                    finished |= packet.Fin;
                    if (random.Next(5) > 0)
                    {
                        inFlight.RemoveAt(index);
                        send.OnAcknowledged(packet.Offset, packet.Length, packet.Fin);
                    }
                }
                else
                {
                    inFlight.RemoveAt(index);
                    send.OnLost(packet.Offset, packet.Length, packet.Fin);
                }

                output.Write(buffer, 0, receive.Read(buffer));
            }

            for (int read; (read = receive.Read(buffer)) > 0;)
            {
                output.Write(buffer, 0, read);
            }

            Assert.True(finished);
            Assert.Equal(data, output.ToArray());
            Assert.Equal(0, send.Buffered);
        }
    }

    [Fact]
    public void ReceiveBufferRefusesTooManyGaps()
    {
        var receive = new QuicReceiveBuffer();
        var error = Assert.Throws<QuicTransportException>(() =>
        {
            for (var offset = 1; offset < 20_000; offset += 2)
            {
                receive.Write(offset, [1]);
            }
        });
        Assert.Equal(QuicErrorCode.InternalError, error.Code);
    }

    [Theory]
    [InlineData(QuicCryptoLayout.InOrder)]
    [InlineData(QuicCryptoLayout.ChromiumChaos)]
    public void InitialLayoutsCarryEveryByteOnceAndFillThePacket(QuicCryptoLayout layout)
    {
        for (var round = 0; round < 2000; round++)
        {
            var length = 1 + (round % 1100);
            var items = QuicInitialLayout.Arrange(layout, [(700, length)], 1200);

            var covered = 700L;
            foreach (var item in items.Where(static i => i.Kind == QuicLayoutKind.Crypto).OrderBy(static i => i.Offset))
            {
                Assert.Equal(covered, item.Offset);
                Assert.True(item.Length > 0);
                covered += item.Length;
            }

            Assert.Equal(700 + length, covered);
            Assert.Equal(1200, items.Sum(static item => item.Kind switch
            {
                QuicLayoutKind.Crypto => QuicInitialLayout.CryptoOverhead(item.Offset, item.Length) + item.Length,
                QuicLayoutKind.Ping => 1,
                _ => item.Length,
            }));
        }
    }

    [Theory]
    [InlineData("0101", "truncated")]
    [InlineData("030244af", "max_udp_payload_size below 1200")]
    [InlineData("0a0115", "ack_delay_exponent over 20")]
    [InlineData("0e0101", "active_connection_id_limit below 2")]
    [InlineData("040101040101", "repeated")]
    [InlineData("0c0100", "a flag with a value")]
    [InlineData("0201ff", "a short reset token")]
    public void MalformedTransportParametersAreRefused(string extension, string reason)
    {
        var error = Assert.Throws<QuicTransportException>(() => QuicPeerParameters.Parse(Convert.FromHexString(extension)));
        Assert.True(error.Code == QuicErrorCode.TransportParameterError, reason);
    }
}
