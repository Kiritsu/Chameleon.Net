using System.Buffers.Binary;
using System.Text;

namespace Chameleon.Net.Tls;

/// <summary>One usable entry of an ECHConfigList (RFC 9849 §4), with the HPKE cipher suite picked from it.</summary>
/// <param name="Raw">The whole ECHConfig, version and length included: HPKE's info covers it.</param>
internal sealed record EchConfig(byte[] Raw, byte ConfigId, byte[] PublicKey, ushort Aead, byte MaximumNameLength, string PublicName)
{
    /// <summary>Both the ECHConfig version and the extension type.</summary>
    public const ushort Version = 0xFE0D;

    /// <summary>The first config this client can use, as BoringSSL and NSS pick it; null when there is none (the RFC then wants GREASE ECH).</summary>
    /// <exception cref="FormatException">The list is malformed.</exception>
    public static EchConfig? Select(ReadOnlySpan<byte> list)
    {
        var configs = ReadVector16(ref list);
        if (configs.IsEmpty || !list.IsEmpty)
        {
            throw Malformed();
        }

        // Read to the end even once one is found: a list that is malformed further on is malformed.
        EchConfig? selected = null;
        while (!configs.IsEmpty)
        {
            var start = configs;
            var version = ReadUInt16(ref configs);
            var contents = ReadVector16(ref configs);
            if (version == Version)
            {
                var config = Parse(start[..^configs.Length], contents);
                selected ??= config;
            }
        }

        return selected;
    }

    private static EchConfig? Parse(ReadOnlySpan<byte> raw, ReadOnlySpan<byte> contents)
    {
        var configId = ReadByte(ref contents);
        var kem = ReadUInt16(ref contents);
        var publicKey = ReadVector16(ref contents);
        var suites = ReadVector16(ref contents);
        var maximumNameLength = ReadByte(ref contents);
        var publicName = Take(ref contents, ReadByte(ref contents));
        var extensions = ReadVector16(ref contents);
        if (publicKey.IsEmpty || suites.IsEmpty || suites.Length % 4 != 0 || publicName.IsEmpty || !contents.IsEmpty)
        {
            throw Malformed();
        }

        // No ECHConfig extension is defined yet; the high bit marks those a client must not ignore.
        var mandatoryExtension = false;
        while (!extensions.IsEmpty)
        {
            mandatoryExtension |= (ReadUInt16(ref extensions) & 0x8000) != 0;
            ReadVector16(ref extensions);
        }

        ushort? aead = null;
        while (aead is null && !suites.IsEmpty)
        {
            var kdf = ReadUInt16(ref suites);
            var candidate = ReadUInt16(ref suites);
            aead = kdf == HpkeSender.KdfHkdfSha256 && HpkeSender.SupportsAead(candidate) ? candidate : null;
        }

        return mandatoryExtension || kem != HpkeSender.KemX25519 || publicKey.Length != 32 || aead is null || !IsValidPublicName(publicName)
            ? null
            : new EchConfig(raw.ToArray(), configId, publicKey.ToArray(), aead.Value, maximumNameLength, Encoding.ASCII.GetString(publicName));
    }

    /// <summary>RFC 9849 §6.1.7: dot-separated LDH labels, the last of which can't be read as part of an IPv4 address.</summary>
    private static bool IsValidPublicName(ReadOnlySpan<byte> name)
    {
        var last = ReadOnlySpan<byte>.Empty;
        foreach (var range in name.Split((byte)'.'))
        {
            last = name[range];
            if (last.IsEmpty || last.Length > 63 || last[0] == '-' || last[^1] == '-')
            {
                return false;
            }

            foreach (var character in last)
            {
                if (!char.IsAsciiLetterOrDigit((char)character) && character != '-')
                {
                    return false;
                }
            }
        }

        var hexadecimal = last.Length >= 2 && last[0] == '0' && last[1] is (byte)'x' or (byte)'X';
        foreach (var character in hexadecimal ? last[2..] : last)
        {
            if (hexadecimal ? !char.IsAsciiHexDigit((char)character) : !char.IsAsciiDigit((char)character))
            {
                return true;
            }
        }

        return false;
    }

    private static byte ReadByte(ref ReadOnlySpan<byte> source) => Take(ref source, 1)[0];

    private static ushort ReadUInt16(ref ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt16BigEndian(Take(ref source, 2));

    private static ReadOnlySpan<byte> ReadVector16(ref ReadOnlySpan<byte> source) => Take(ref source, ReadUInt16(ref source));

    private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> source, int length)
    {
        if (source.Length < length)
        {
            throw Malformed();
        }

        var taken = source[..length];
        source = source[length..];
        return taken;
    }

    private static FormatException Malformed() => new("The ECHConfigList is malformed.");
}
