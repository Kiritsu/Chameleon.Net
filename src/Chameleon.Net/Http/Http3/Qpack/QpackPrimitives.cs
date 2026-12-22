using System.Text;
using Chameleon.Net.Http.Http2.Hpack;

namespace Chameleon.Net.Http.Http3.Qpack;

/// <summary>A malformed field section or instruction. Always a connection error.</summary>
/// <param name="code">Which stream it came on decides (RFC 9204 §6).</param>
internal sealed class QpackException(long code, string message) : Exception(message)
{
    public long Code => code;
}

/// <summary>HPACK's prefixed integers and strings (RFC 9204 §4.1), readable from a stream that may stop anywhere.</summary>
internal static class QpackPrimitives
{
    /// <returns>False when <paramref name="source"/> ends inside the integer; <paramref name="offset"/> is then meaningless.</returns>
    /// <exception cref="OverflowException">Larger than <see cref="int.MaxValue"/>, which nothing here can legitimately be.</exception>
    public static bool TryReadInteger(ReadOnlySpan<byte> source, ref int offset, int prefixBits, out int value)
    {
        value = 0;
        if (offset >= source.Length)
        {
            return false;
        }

        var max = (1 << prefixBits) - 1;
        value = source[offset++] & max;
        if (value < max)
        {
            return true;
        }

        for (var shift = 0; offset < source.Length; shift += 7)
        {
            var octet = source[offset++];
            if (shift > 28)
            {
                throw new OverflowException("Oversized integer.");
            }

            value = checked((int)(value + ((long)(octet & 0x7F) << shift)));
            if ((octet & 0x80) == 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <param name="prefixBits">Of the length; the Huffman flag is the bit above.</param>
    /// <param name="maxLength">Of the encoded string: refused before it is waited for.</param>
    public static bool TryReadString(ReadOnlySpan<byte> source, ref int offset, int prefixBits, int maxLength, out string value)
    {
        value = string.Empty;
        if (offset >= source.Length)
        {
            return false;
        }

        var huffman = (source[offset] & (1 << prefixBits)) != 0;
        if (!TryReadInteger(source, ref offset, prefixBits, out var length))
        {
            return false;
        }

        if (length > maxLength)
        {
            throw new OverflowException("Oversized string.");
        }

        if (length > source.Length - offset)
        {
            return false;
        }

        var raw = source.Slice(offset, length);
        offset += length;
        value = Encoding.Latin1.GetString(huffman ? Huffman.Decode(raw) : raw);
        return true;
    }

    public static void WriteString(List<byte> destination, string value, int prefixBits, byte flags)
    {
        var raw = Encoding.Latin1.GetBytes(value);
        var length = Huffman.EncodedLength(raw);
        if (length >= raw.Length)
        {
            HpackInteger.Write(destination, raw.Length, prefixBits, flags);
            destination.AddRange(raw);
            return;
        }

        HpackInteger.Write(destination, length, prefixBits, (byte)(flags | (1 << prefixBits)));
        var encoded = new byte[length];
        Huffman.Encode(raw, encoded);
        destination.AddRange(encoded);
    }
}
