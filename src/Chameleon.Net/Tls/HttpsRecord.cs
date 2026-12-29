using System.Buffers.Binary;
using System.Text;

namespace Chameleon.Net.Tls;

/// <summary>Just enough DNS (RFC 1035) to ask for a name's HTTPS record (RFC 9460) and take the ECH configuration out of the answer.</summary>
internal static class HttpsRecord
{
    private const ushort TypeCname = 5;
    private const ushort TypeSoa = 6;
    private const ushort TypeOpt = 41;
    private const ushort TypeHttps = 65;
    private const ushort ClassInternet = 1;
    private const int HeaderLength = 12;

    private const ushort KeyMandatory = 0;
    private const ushort KeyPort = 3;
    private const ushort KeyEch = 5;
    private const ushort LastKnownKey = 6;

    /// <summary>For an answer without any TTL to go by.</summary>
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(1);

    /// <summary>ID 0, as RFC 8484 recommends, and padded to 128 bytes (RFC 8467) so its length doesn't tell the name's.</summary>
    public static byte[] Query(string name)
    {
        using var question = new MemoryStream();
        foreach (var label in name.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is 0 or > 63)
            {
                throw new ArgumentException($"'{name}' is not a DNS name.", nameof(name));
            }

            question.WriteByte((byte)bytes.Length);
            question.Write(bytes);
        }

        question.Write([0, 0, (byte)TypeHttps, 0, (byte)ClassInternet]);

        // OPT record: root name, type, UDP size, extended flags, data length; then the padding option's code and length.
        const int optLength = 11 + 4;
        var length = HeaderLength + (int)question.Length + optLength;
        var padding = (128 - (length % 128)) % 128;
        return
        [
            0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1,
            .. question.ToArray(),
            0, 0, (byte)TypeOpt, 0x10, 0, 0, 0, 0, 0, (byte)((padding + 4) >> 8), (byte)(padding + 4),
            0, 12, (byte)(padding >> 8), (byte)padding, .. new byte[padding],
        ];
    }

    /// <returns>The ECHConfigList of the preferred record that describes the queried host and port themselves; empty when there is none.</returns>
    /// <exception cref="FormatException">The answer is malformed.</exception>
    /// <exception cref="EncryptedClientHelloException">The resolver couldn't answer.</exception>
    public static (byte[] ConfigList, TimeSpan Lifetime) ReadEchConfigList(ReadOnlySpan<byte> message, int port)
    {
        try
        {
            return Read(message, port);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            // Slicing or reading past the end.
            throw new FormatException("The DNS answer is malformed.", exception);
        }
    }

    private static (byte[] ConfigList, TimeSpan Lifetime) Read(ReadOnlySpan<byte> message, int port)
    {
        var flags = BinaryPrimitives.ReadUInt16BigEndian(message[2..]);
        var code = flags & 0x000F;
        if ((flags & 0x8000) == 0 || (flags & 0x0200) != 0)
        {
            throw new FormatException("The DNS message is not a complete answer.");
        }

        // NXDOMAIN is an answer too: names with addresses only in a local resolver look like that.
        if (code is not (0 or 3))
        {
            throw new EncryptedClientHelloException($"The resolver answered with DNS error {code}.");
        }

        var questions = BinaryPrimitives.ReadUInt16BigEndian(message[4..]);
        var answers = BinaryPrimitives.ReadUInt16BigEndian(message[6..]);
        var authorities = BinaryPrimitives.ReadUInt16BigEndian(message[8..]);
        var offset = HeaderLength;
        for (var i = 0; i < questions; i++)
        {
            ReadName(message, ref offset);
            offset += 4;
        }

        uint? lifetime = null;
        var preferred = (Priority: int.MaxValue, ConfigList: Array.Empty<byte>());
        for (var i = 0; i < answers + authorities; i++)
        {
            var owner = ReadName(message, ref offset);
            var type = BinaryPrimitives.ReadUInt16BigEndian(message[offset..]);
            var timeToLive = BinaryPrimitives.ReadUInt32BigEndian(message[(offset + 4)..]);
            var data = offset + 10;
            offset = data + BinaryPrimitives.ReadUInt16BigEndian(message[(offset + 8)..]);
            _ = message[..offset];
            if (type is TypeCname or TypeSoa or TypeHttps)
            {
                lifetime = Math.Min(lifetime ?? uint.MaxValue, timeToLive);
            }

            if (type == TypeHttps && i < answers && ReadRecord(message[..offset], data, owner, port) is { } record && record.Priority < preferred.Priority)
            {
                preferred = record;
            }
        }

        return (preferred.ConfigList, lifetime is { } seconds ? TimeSpan.FromSeconds(seconds) : DefaultLifetime);
    }

    /// <summary>Null for records that don't apply: aliases (priority 0, which Chrome ignores too), other hosts or ports, and those with a mandatory
    /// parameter unknown here.</summary>
    private static (int Priority, byte[] ConfigList)? ReadRecord(ReadOnlySpan<byte> message, int offset, string owner, int port)
    {
        var priority = BinaryPrimitives.ReadUInt16BigEndian(message[offset..]);
        offset += 2;
        var target = ReadName(message, ref offset);
        var usable = priority != 0 && (target.Length == 0 || string.Equals(target, owner, StringComparison.OrdinalIgnoreCase));

        byte[] configList = [];
        while (offset < message.Length)
        {
            var key = BinaryPrimitives.ReadUInt16BigEndian(message[offset..]);
            var value = message.Slice(offset + 4, BinaryPrimitives.ReadUInt16BigEndian(message[(offset + 2)..]));
            offset += 4 + value.Length;
            switch (key)
            {
                case KeyMandatory:
                    for (var i = 0; i < value.Length; i += 2)
                    {
                        usable &= BinaryPrimitives.ReadUInt16BigEndian(value[i..]) <= LastKnownKey;
                    }

                    break;
                case KeyPort:
                    usable &= BinaryPrimitives.ReadUInt16BigEndian(value) == port;
                    break;
                case KeyEch:
                    configList = value.ToArray();
                    break;
            }
        }

        return usable ? (priority, configList) : null;
    }

    /// <summary>Dotted, without the final dot; empty for the root.</summary>
    private static string ReadName(ReadOnlySpan<byte> message, ref int offset)
    {
        var name = new StringBuilder();
        var position = offset;
        var jumped = false;
        while (true)
        {
            var length = (int)message.Slice(position, 1)[0];
            if (length >= 0xC0)
            {
                // A compression pointer. Only ever backwards, so a hostile answer can't loop.
                var target = BinaryPrimitives.ReadUInt16BigEndian(message[position..]) & 0x3FFF;
                if (target >= position)
                {
                    throw new FormatException("The DNS answer is malformed.");
                }

                offset = jumped ? offset : position + 2;
                jumped = true;
                position = target;
                continue;
            }

            position++;
            if (length == 0)
            {
                offset = jumped ? offset : position;
                return name.ToString();
            }

            if (name.Length + length > 255)
            {
                throw new FormatException("The DNS answer is malformed.");
            }

            name.Append(name.Length > 0 ? "." : "").Append(Encoding.ASCII.GetString(message.Slice(position, length)));
            position += length;
        }
    }
}
