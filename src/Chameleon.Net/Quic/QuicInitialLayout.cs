using System.Security.Cryptography;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Quic;

internal enum QuicLayoutKind
{
    Crypto,
    Ping,
    Padding,
}

/// <param name="Offset">Of CRYPTO data in its stream.</param>
/// <param name="Length">Of CRYPTO data, or of the padding.</param>
internal readonly record struct QuicLayoutItem(QuicLayoutKind Kind, long Offset, int Length);

/// <summary>Lays out one Initial packet's payload the way the profile's client does.</summary>
internal static class QuicInitialLayout
{
    /// <summary>Type, offset, length.</summary>
    public static int CryptoOverhead(long offset, int length) => 1 + QuicVarInt.Length(offset) + QuicVarInt.Length(length);

    /// <summary><c>QuicPacketCreator::MultiPacketChaosProtect</c> (quiche/quic/core/quic_packet_creator.cc): how much of the ClientHello's
    /// start and of its end the first packet carries, so that no single packet has all of the extensions' start.</summary>
    /// <returns>Null when it fits one packet, or the first has no room to speak of.</returns>
    public static (int First, int Last)? SplitAcrossPackets(int length, int payloadLength)
    {
        var overhead = CryptoOverhead(length - 1, length);
        if (length <= payloadLength - (2 * overhead) || payloadLength < 4 * overhead)
        {
            return null;
        }

        // Even shares, the first packet's second frame header counted in.
        var perPacket = payloadLength - overhead;
        var packets = (length + overhead + perPacket - 1) / perPacket;
        var inFirst = ((length + overhead + packets - 1) / packets) - overhead;
        var first = 55 + RandomNumberGenerator.GetInt32(32);
        return inFirst > first ? (first, inFirst - first) : null;
    }

    /// <param name="payloadLength">What the items must fill exactly; at least the plain CRYPTO frames' size.</param>
    public static List<QuicLayoutItem> Arrange(QuicCryptoLayout layout, IEnumerable<(long Offset, int Length)> pieces, int payloadLength)
    {
        var items = pieces.Select(static piece => new QuicLayoutItem(QuicLayoutKind.Crypto, piece.Offset, piece.Length)).ToList();
        var padding = payloadLength - items.Sum(static item => CryptoOverhead(item.Offset, item.Length) + item.Length);
        if (padding <= 0)
        {
            return items;
        }

        if (layout == QuicCryptoLayout.ChromiumChaos)
        {
            return Chaos(items, padding);
        }

        items.Add(new(QuicLayoutKind.Padding, 0, padding));
        return items;
    }

    /// <summary><c>QuicChaosProtector::BuildDataPacket</c> (quiche/quic/core/quic_chaos_protector.cc): split the CRYPTO frame 2 to 10
    /// times at random, add 2 to 10 PINGs, spread the padding between them, then shuffle.</summary>
    private static List<QuicLayoutItem> Chaos(List<QuicLayoutItem> items, int padding)
    {
        var maximumOverhead = CryptoOverhead(items.Max(static item => item.Offset + item.Length), items.Max(static item => item.Length));
        for (var splits = RandomNumberGenerator.GetInt32(2, 11); splits > 0 && padding >= maximumOverhead; splits--)
        {
            var index = RandomNumberGenerator.GetInt32(items.Count);
            var whole = items[index];
            if (whole.Length <= 1)
            {
                continue;
            }

            var kept = whole with { Length = RandomNumberGenerator.GetInt32(1, whole.Length) };
            var moved = new QuicLayoutItem(QuicLayoutKind.Crypto, whole.Offset + kept.Length, whole.Length - kept.Length);
            items[index] = kept;
            items.Add(moved);
            padding -= CryptoOverhead(moved.Offset, moved.Length) + CryptoOverhead(kept.Offset, kept.Length) - CryptoOverhead(whole.Offset, whole.Length);
        }

        var pings = Math.Min(RandomNumberGenerator.GetInt32(2, 11), padding);
        items.AddRange(Enumerable.Repeat(new QuicLayoutItem(QuicLayoutKind.Ping, 0, 0), pings));
        padding -= pings;

        var spread = new List<QuicLayoutItem>(items.Count * 2);
        foreach (var item in items)
        {
            var before = RandomNumberGenerator.GetInt32(padding + 1);
            if (before > 0)
            {
                spread.Add(new(QuicLayoutKind.Padding, 0, before));
                padding -= before;
            }

            spread.Add(item);
        }

        if (padding > 0)
        {
            spread.Add(new(QuicLayoutKind.Padding, 0, padding));
        }

        for (var i = spread.Count - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (spread[i], spread[j]) = (spread[j], spread[i]);
        }

        return spread;
    }
}
