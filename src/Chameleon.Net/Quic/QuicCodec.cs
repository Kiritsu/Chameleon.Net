using System.Buffers.Binary;

namespace Chameleon.Net.Quic;

/// <summary>RFC 9000 §16 variable-length integers: 62 bits, so they always fit a <see cref="long"/>.</summary>
internal static class QuicVarInt
{
    public const long MaxValue = (1L << 62) - 1;

    public static int Length(long value) => value switch
    {
        < 0 or > MaxValue => throw new ArgumentOutOfRangeException(nameof(value), value, "Not a 62-bit integer."),
        < 1 << 6 => 1,
        < 1 << 14 => 2,
        < 1 << 30 => 4,
        _ => 8,
    };

    public static int Write(Span<byte> destination, long value)
    {
        var length = Length(value);
        switch (length)
        {
            case 1:
                destination[0] = (byte)value;
                break;
            case 2:
                BinaryPrimitives.WriteUInt16BigEndian(destination, (ushort)(value | 0x4000));
                break;
            case 4:
                BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)value | 0x8000_0000);
                break;
            default:
                BinaryPrimitives.WriteUInt64BigEndian(destination, (ulong)value | 0xC000_0000_0000_0000);
                break;
        }

        return length;
    }

    public static void Write(List<byte> destination, long value)
    {
        Span<byte> buffer = stackalloc byte[8];
        destination.AddRange(buffer[..Write(buffer, value)]);
    }

    /// <returns>False when <paramref name="source"/> ends inside the integer.</returns>
    public static bool TryRead(ReadOnlySpan<byte> source, out long value, out int length)
    {
        value = 0;
        length = 0;
        if (source.IsEmpty)
        {
            return false;
        }

        length = 1 << (source[0] >> 6);
        if (source.Length < length)
        {
            return false;
        }

        value = source[0] & 0x3F;
        for (var i = 1; i < length; i++)
        {
            value = (value << 8) | source[i];
        }

        return true;
    }
}

/// <summary>Bounds-checked reads; running past the end is a connection error.</summary>
internal ref struct QuicReader(ReadOnlySpan<byte> source, long errorCode = QuicErrorCode.FrameEncodingError)
{
    private readonly ReadOnlySpan<byte> _source = source;

    public int Position { get; private set; }

    public readonly int Remaining => _source.Length - Position;

    public readonly bool IsEmpty => Remaining == 0;

    public byte ReadByte() => ReadBytes(1)[0];

    public uint ReadUInt32() => BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(4));

    public long ReadVarInt()
    {
        if (!QuicVarInt.TryRead(_source[Position..], out var value, out var length))
        {
            throw Truncated();
        }

        Position += length;
        return value;
    }

    public ReadOnlySpan<byte> ReadBytes(long count)
    {
        if (count < 0 || count > Remaining)
        {
            throw Truncated();
        }

        var bytes = _source.Slice(Position, (int)count);
        Position += (int)count;
        return bytes;
    }

    public ReadOnlySpan<byte> ReadToEnd() => ReadBytes(Remaining);

    private readonly QuicTransportException Truncated() => new(errorCode, "Truncated field.");
}

/// <summary>Writes into a buffer the caller sized.</summary>
internal ref struct QuicWriter(Span<byte> destination)
{
    private readonly Span<byte> _destination = destination;

    public int Position { get; private set; }

    public readonly int Remaining => _destination.Length - Position;

    public void WriteByte(byte value) => _destination[Position++] = value;

    public void WriteUInt32(uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(_destination[Position..], value);
        Position += 4;
    }

    public void WriteVarInt(long value) => Position += QuicVarInt.Write(_destination[Position..], value);

    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        value.CopyTo(_destination[Position..]);
        Position += value.Length;
    }

    /// <summary>Zeros, which as frames are PADDING.</summary>
    public void WriteZeros(int count)
    {
        _destination.Slice(Position, count).Clear();
        Position += count;
    }

    /// <summary>Space for the caller to fill in.</summary>
    public Span<byte> Take(int count)
    {
        var span = _destination.Slice(Position, count);
        Position += count;
        return span;
    }
}
