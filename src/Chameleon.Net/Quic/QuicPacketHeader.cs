using System.Buffers.Binary;

namespace Chameleon.Net.Quic;

internal enum QuicEncryptionLevel
{
    Initial,
    Handshake,
    Application,
}

internal enum QuicPacketType
{
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    VersionNegotiation,
    OneRtt,

    /// <summary>A long header of a version this client doesn't speak.</summary>
    Unknown,
}

/// <summary>The unprotected part of a packet's header, as offsets into the datagram.</summary>
internal readonly ref struct QuicPacketHeader
{
    public const uint Version1 = 1;

    /// <summary>RFC 9000 §17.2.</summary>
    public const int MaxConnectionIdLength = 20;

    public const byte FixedBit = 0x40;

    private QuicPacketHeader(
        QuicPacketType type, ReadOnlySpan<byte> destination, ReadOnlySpan<byte> source, ReadOnlySpan<byte> token, int packetNumberOffset, int length)
    {
        Type = type;
        Destination = destination;
        Source = source;
        Token = token;
        PacketNumberOffset = packetNumberOffset;
        Length = length;
    }

    public QuicPacketType Type { get; }

    public ReadOnlySpan<byte> Destination { get; }

    public ReadOnlySpan<byte> Source { get; }

    /// <summary>An Initial's token, or a Retry's.</summary>
    public ReadOnlySpan<byte> Token { get; }

    public int PacketNumberOffset { get; }

    /// <summary>The whole packet's; another may follow it in the datagram.</summary>
    public int Length { get; }

    /// <param name="datagram">What is left of a datagram, starting at a packet.</param>
    /// <param name="shortDestinationLength">Length of the connection IDs this side gave out: short headers don't tell.</param>
    /// <returns>False when it isn't a packet; the rest of the datagram is then ignored.</returns>
    public static bool TryParse(ReadOnlySpan<byte> datagram, int shortDestinationLength, out QuicPacketHeader header)
    {
        header = default;
        if (datagram.IsEmpty)
        {
            return false;
        }

        if ((datagram[0] & 0x80) == 0)
        {
            if (datagram.Length < 1 + shortDestinationLength)
            {
                return false;
            }

            header = new(QuicPacketType.OneRtt, datagram.Slice(1, shortDestinationLength), [], [], 1 + shortDestinationLength, datagram.Length);
            return true;
        }

        // Version-independent (RFC 8999): version and both connection IDs.
        if (datagram.Length < 7)
        {
            return false;
        }

        var version = BinaryPrimitives.ReadUInt32BigEndian(datagram[1..]);
        var offset = 5;
        if (!TryReadConnectionId(datagram, ref offset, out var destination) || !TryReadConnectionId(datagram, ref offset, out var source))
        {
            return false;
        }

        if (version != Version1)
        {
            header = new(version == 0 ? QuicPacketType.VersionNegotiation : QuicPacketType.Unknown, destination, source, [], offset, datagram.Length);
            return true;
        }

        if (destination.Length > MaxConnectionIdLength || source.Length > MaxConnectionIdLength)
        {
            return false;
        }

        var type = ((datagram[0] >> 4) & 0x03) switch
        {
            0 => QuicPacketType.Initial,
            1 => QuicPacketType.ZeroRtt,
            2 => QuicPacketType.Handshake,
            _ => QuicPacketType.Retry,
        };

        ReadOnlySpan<byte> token = [];
        if (type == QuicPacketType.Retry)
        {
            if (datagram.Length < offset + QuicPacketKey.TagLength)
            {
                return false;
            }

            header = new(type, destination, source, datagram[offset..^QuicPacketKey.TagLength], datagram.Length, datagram.Length);
            return true;
        }

        if (type == QuicPacketType.Initial)
        {
            if (!QuicVarInt.TryRead(datagram[offset..], out var tokenLength, out var tokenLengthSize)
                || tokenLength > datagram.Length - offset - tokenLengthSize)
            {
                return false;
            }

            token = datagram.Slice(offset + tokenLengthSize, (int)tokenLength);
            offset += tokenLengthSize + (int)tokenLength;
        }

        if (!QuicVarInt.TryRead(datagram[offset..], out var length, out var lengthSize) || length > datagram.Length - offset - lengthSize)
        {
            return false;
        }

        offset += lengthSize;
        header = new(type, destination, source, token, offset, offset + (int)length);
        return true;
    }

    /// <summary>RFC 9000 appendix A.3: the full packet number closest to the one expected.</summary>
    public static long DecodePacketNumber(long largestReceived, long truncated, int length)
    {
        var expected = largestReceived + 1;
        var window = 1L << (length * 8);
        var candidate = (expected & ~(window - 1)) | truncated;
        if (candidate <= expected - (window / 2) && candidate < QuicVarInt.MaxValue + 1 - window)
        {
            return candidate + window;
        }

        return candidate > expected + (window / 2) && candidate >= window ? candidate - window : candidate;
    }

    /// <summary>RFC 9000 appendix A.2: bytes that identify the packet number whatever arrived since the last acknowledgement.</summary>
    public static int PacketNumberLength(long packetNumber, long largestAcknowledged)
    {
        var range = 2 * (packetNumber - largestAcknowledged);
        return range switch
        {
            <= 1 << 8 => 1,
            <= 1 << 16 => 2,
            <= 1 << 24 => 3,
            _ => 4,
        };
    }

    public static long ReadPacketNumber(ReadOnlySpan<byte> source)
    {
        var value = 0L;
        foreach (var octet in source)
        {
            value = (value << 8) | octet;
        }

        return value;
    }

    private static bool TryReadConnectionId(ReadOnlySpan<byte> datagram, scoped ref int offset, out ReadOnlySpan<byte> connectionId)
    {
        connectionId = [];
        if (offset >= datagram.Length || datagram[offset] > datagram.Length - offset - 1)
        {
            return false;
        }

        connectionId = datagram.Slice(offset + 1, datagram[offset]);
        offset += 1 + connectionId.Length;
        return true;
    }
}
