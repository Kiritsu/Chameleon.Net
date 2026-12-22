using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Chameleon.Net.Profiles;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;

namespace Chameleon.Net.Tls;

internal enum EchStatus
{
    Offered,
    Accepted,
    Rejected,
}

/// <summary>Real Encrypted ClientHello (RFC 9849) for one connection: builds ClientHelloInner from the profile's ClientHello, seals it into
/// the outer one, and finds out from the ServerHello which of the two the server answered.</summary>
/// <remarks>The outer hello is the profile's, with the public name as SNI and a real payload where GREASE ECH has a random one. The inner hello
/// is derived from it the way the emulated browser's TLS library does, which decides the payload's length, the one visible trace of it.</remarks>
internal sealed class EchHandshake
{
    private const int OuterExtensions = 0xFD00;
    private const int ConfirmationLength = 8;
    private const int RandomLength = 32;

    private readonly EchConfig _config;
    private readonly HpkeSender _hpke;
    private readonly SecureRandom _random;
    private readonly byte[] _innerRandom = new byte[RandomLength];

    /// <summary>BoringSSL (Chrome) and NSS (Firefox) build the inner hello differently; of the two only BoringSSL sends GREASE.</summary>
    private readonly bool _boringSsl;

    private byte[]? _outerExtension;
    private byte[] _firstInner = [];
    private byte[] _helloRetryRequest = [];

    public EchHandshake(EchConfig config, TlsProfile profile, SecureRandom random)
    {
        _config = config;
        _random = random;
        _boringSsl = profile.Grease != GreasePlacement.None;
        _hpke = HpkeSender.Setup(config.PublicKey, [.. "tls ech\0"u8, .. config.Raw], config.Aead, random);
        random.NextBytes(_innerRandom);
    }

    public EchStatus Status { get; private set; } = EchStatus.Offered;

    /// <summary>Whom a server that rejected ECH must authenticate as.</summary>
    public string PublicName => _config.PublicName;

    /// <summary>The latest ClientHelloInner, handshake header included: what the transcript covers once the server accepted.</summary>
    public byte[] Inner { get; private set; } = [];

    /// <summary>The ECHConfigList of a server that rejected ECH; null when it sent none.</summary>
    public byte[]? RetryConfigs { get; private set; }

    /// <summary>The rejecting server proved to be the public name and finished the handshake: only then may its answer be acted on.</summary>
    public bool RejectionAuthenticated { get; private set; }

    /// <param name="hello">BouncyCastle's ClientHello, with the real server name and, when resuming, the real ticket.</param>
    /// <param name="encode">Serialises a ClientHello in the profile's shape; called twice, with the same random choices.</param>
    /// <param name="writeBinder">Fills in the PSK binder at the end of ClientHelloInner.</param>
    /// <returns>ClientHelloOuter, handshake header included.</returns>
    public byte[] Encode(ClientHello hello, Func<ClientHello, ReadOnlyMemory<byte>> encode, Action<byte[]> writeBinder)
    {
        hello.Extensions.TryGetValue(ExtensionType.pre_shared_key, out var preSharedKey);
        var outer = OuterHello(hello, preSharedKey);
        if (Status == EchStatus.Rejected)
        {
            // Rejected by a HelloRetryRequest: go on as ClientHelloOuter, with the ECH extension of the first one.
            outer.Extensions[EchConfig.Version] = _outerExtension!;
            return encode(outer).ToArray();
        }

        var template = ParsedHello.Parse(encode(outer).Span);
        var (separate, compressed) = InnerExtensions(template, hello);
        var suites = _boringSsl ? Tls13Suites(template.CipherSuites) : template.CipherSuites;
        List<(int Type, byte[] Body)> last = preSharedKey is null ? [] : [(ExtensionType.pre_shared_key, preSharedKey)];

        var body = Hello(template, template.SessionId, suites, [.. separate, .. compressed, .. last]);
        byte[] inner = [(byte)HandshakeType.client_hello, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
        if (preSharedKey is not null)
        {
            writeBinder(inner);
            last = [(ExtensionType.pre_shared_key, inner[^preSharedKey.Length..])];
        }

        if (Status == EchStatus.Offered)
        {
            _firstInner = inner;
        }

        Inner = inner;

        byte[] references = [(byte)(compressed.Count * 2), .. compressed.SelectMany(static extension => new[] { (byte)(extension.Type >> 8), (byte)extension.Type })];
        var encoded = Pad(Hello(template, [], suites, [.. separate, (OuterExtensions, references), .. last]), hello);

        // The hello with a zeroed payload is the AEAD's associated data, minus its handshake header; the payload then takes the zeros' place.
        // The server keeps the HPKE context across a HelloRetryRequest, so the second hello carries no encapsulated key.
        var payloadLength = encoded.Length + HpkeSender.TagLength;
        outer.Extensions[EchConfig.Version] = OuterExtension(Status == EchStatus.Offered ? _hpke.EncapsulatedKey : [], new byte[payloadLength]);
        var message = encode(outer).ToArray();
        var offset = ParsedHello.Parse(message).ExtensionEnd(EchConfig.Version) - payloadLength;
        _hpke.Seal(message[4..], encoded).CopyTo(message, offset);
        _outerExtension = OuterExtension(_hpke.EncapsulatedKey, message.AsSpan(offset, payloadLength));
        return message;
    }

    /// <summary>Decides from a ServerHello or HelloRetryRequest whether the server used ClientHelloInner.</summary>
    /// <param name="message">As received, handshake header included.</param>
    public void ProcessServerHello(byte[] message, ServerHello serverHello)
    {
        if (Status == EchStatus.Rejected)
        {
            return;
        }

        var afterRetry = _helloRetryRequest.Length > 0;
        var confirmed = serverHello.IsHelloRetryRequest() ? ConfirmsRetry(message, serverHello) : Confirms(message, serverHello);
        if (afterRetry && !confirmed)
        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "The server accepted ECH in its HelloRetryRequest but not in its ServerHello.");
        }

        Status = confirmed ? EchStatus.Accepted : EchStatus.Rejected;
        if (serverHello.IsHelloRetryRequest())
        {
            _helloRetryRequest = message;
        }
    }

    /// <summary>Checks the ECH answer in EncryptedExtensions: retry configs, which only make sense from a server that rejected ECH.</summary>
    public void ProcessEncryptedExtensions(IDictionary<int, byte[]> extensions)
    {
        if (!extensions.TryGetValue(EchConfig.Version, out var retryConfigs))
        {
            return;
        }

        if (Status == EchStatus.Accepted)
        {
            throw new TlsFatalAlert(AlertDescription.unsupported_extension, "The server accepted ECH and sent retry configs.");
        }

        try
        {
            EchConfig.Select(retryConfigs);
        }
        catch (FormatException exception)
        {
            throw new TlsFatalAlert(AlertDescription.decode_error, exception);
        }

        RetryConfigs = retryConfigs;
    }

    public void AuthenticatedRejection() => RejectionAuthenticated = true;

    /// <summary>The same hello for the public name. Its random is BouncyCastle's: only TLS 1.2, which means rejection, derives keys from it.</summary>
    private ClientHello OuterHello(ClientHello hello, byte[]? preSharedKey)
    {
        var extensions = new Dictionary<int, byte[]>(hello.Extensions);
        TlsExtensionsUtilities.AddServerNameExtensionClient(extensions, [new ServerName(NameType.host_name, Encoding.ASCII.GetBytes(_config.PublicName))]);
        if (preSharedKey is not null)
        {
            // The ticket goes in the inner hello only. NSS sends random bytes of the same shape in the outer one, as the RFC recommends;
            // BoringSSL sends nothing.
            if (_boringSsl)
            {
                extensions.Remove(ExtensionType.pre_shared_key);
            }
            else
            {
                extensions[ExtensionType.pre_shared_key] = GreasePreSharedKey(preSharedKey);
            }
        }

        return new ClientHello(hello.Version, hello.Random, hello.SessionID, null, hello.CipherSuites, extensions, 0);
    }

    // One identity (length-prefixed, plus its age) and one binder: random contents, same lengths.
    private byte[] GreasePreSharedKey(byte[] preSharedKey)
    {
        var grease = new byte[preSharedKey.Length];
        _random.NextBytes(grease);
        var identityLength = BinaryPrimitives.ReadUInt16BigEndian(preSharedKey.AsSpan(2));
        var binders = 4 + identityLength + 4;
        preSharedKey.AsSpan(0, 4).CopyTo(grease);
        preSharedKey.AsSpan(binders, 3).CopyTo(grease.AsSpan(binders));
        return grease;
    }

    /// <summary>What differs from the outer hello, written in full, and what is the same, which the encoded form only refers to. Extensions that
    /// exist for TLS 1.2 are left out: the inner hello doesn't offer it. The two groups must be contiguous, hence not in the profile's order.</summary>
    private (List<(int Type, byte[] Body)> Separate, List<(int Type, byte[] Body)> Compressed) InnerExtensions(ParsedHello template, ClientHello hello)
    {
        var separate = new List<(int Type, byte[] Body)>();
        var compressed = new List<(int Type, byte[] Body)>();
        (int, byte[]) marker = (EchConfig.Version, [1]);
        if (!_boringSsl)
        {
            separate.Add(marker);
        }

        foreach (var (type, body) in template.Extensions)
        {
            switch (type)
            {
                case ExtensionType.ec_point_formats:
                case ExtensionType.extended_master_secret:
                case ExtensionType.session_ticket:
                case ExtensionType.renegotiation_info:
                case ExtensionType.padding:
                case ExtensionType.pre_shared_key:
                    break;
                case EchConfig.Version:
                    if (_boringSsl)
                    {
                        separate.Add(marker);
                    }

                    break;
                case ExtensionType.server_name:
                    separate.Add((type, hello.Extensions[type]));
                    break;
                case ExtensionType.supported_versions:
                    separate.Add((type, Tls13Versions(body)));
                    break;
                default:
                    compressed.Add((type, body));
                    break;
            }
        }

        return (separate, compressed);
    }

    /// <summary>RFC 9849 §6.1.3: hides the name's length up to the config's maximum, then rounds up to 32 bytes.</summary>
    private byte[] Pad(byte[] encoded, ClientHello hello)
    {
        // server_name: list length (2), type (1), name length (2), name.
        var nameLength = hello.Extensions[ExtensionType.server_name].Length - 5;
        var length = encoded.Length + Math.Max(0, _config.MaximumNameLength - nameLength);
        Array.Resize(ref encoded, (length + 31) / 32 * 32);
        return encoded;
    }

    private byte[] OuterExtension(ReadOnlySpan<byte> encapsulatedKey, ReadOnlySpan<byte> payload) =>
    [
        0,
        HpkeSender.KdfHkdfSha256 >> 8, HpkeSender.KdfHkdfSha256 & 0xFF,
        (byte)(_config.Aead >> 8), (byte)_config.Aead,
        _config.ConfigId,
        (byte)(encapsulatedKey.Length >> 8), (byte)encapsulatedKey.Length, .. encapsulatedKey,
        (byte)(payload.Length >> 8), (byte)payload.Length, .. payload,
    ];

    /// <summary>A ClientHello without its handshake header.</summary>
    private byte[] Hello(ParsedHello template, byte[] sessionId, byte[] cipherSuites, List<(int Type, byte[] Body)> extensions)
    {
        using var body = new MemoryStream();
        TlsUtilities.WriteUint16(template.Version, body);
        body.Write(_innerRandom);
        TlsUtilities.WriteOpaque8(sessionId, body);
        TlsUtilities.WriteOpaque16(cipherSuites, body);
        TlsUtilities.WriteOpaque8([0], body);

        using var block = new MemoryStream();
        foreach (var (type, extension) in extensions)
        {
            TlsUtilities.WriteUint16(type, block);
            TlsUtilities.WriteOpaque16(extension, block);
        }

        TlsUtilities.WriteOpaque16(block.ToArray(), body);
        return body.ToArray();
    }

    // The TLS 1.3 suites are 0x13xx.
    private static byte[] Tls13Suites(byte[] suites) => KeepUInt16(suites, static suite => suite >> 8 == 0x13 || IsGrease(suite));

    private static byte[] Tls13Versions(byte[] body)
    {
        var versions = KeepUInt16(body[1..], static version => version >= 0x0304);
        return [(byte)versions.Length, .. versions];
    }

    private static byte[] KeepUInt16(byte[] values, Func<ushort, bool> keep) =>
        [.. values.Chunk(2).Where(pair => keep(BinaryPrimitives.ReadUInt16BigEndian(pair))).SelectMany(static pair => pair)];

    private static bool IsGrease(ushort value) => (value & 0x0F0F) == 0x0A0A && value >> 8 == (value & 0xFF);

    private bool Confirms(byte[] message, ServerHello serverHello)
    {
        // Anything but TLS 1.3 is a rejection, whatever its random says.
        if (HashOf(serverHello) is not { } hash)
        {
            return false;
        }

        const int signal = 4 + 2 + RandomLength - ConfirmationLength;
        return Matches(hash, "ech accept confirmation", message, signal, _helloRetryRequest.Length > 0 ? [.. _helloRetryRequest, .. Inner] : []);
    }

    private bool ConfirmsRetry(byte[] message, ServerHello retryRequest)
    {
        if (retryRequest.Extensions is null || !retryRequest.Extensions.TryGetValue(EchConfig.Version, out var signal))
        {
            return false;
        }

        if (signal.Length != ConfirmationLength)
        {
            throw new TlsFatalAlert(AlertDescription.decode_error, "Malformed ECH confirmation in the HelloRetryRequest.");
        }

        return HashOf(retryRequest) is { } hash && Matches(hash, "hrr ech accept confirmation", message, RetrySignalOffset(message), between: null);
    }

    /// <summary>RFC 9849 §7.2: the signal is derived from the inner random and the transcript up to this message, with the signal itself zeroed.</summary>
    /// <param name="between">Messages between the first ClientHelloInner and this one; null when this one is a HelloRetryRequest. Empty when
    /// there was no HelloRetryRequest; otherwise the first ClientHello counts as its hash (RFC 8446 §4.4.1).</param>
    private bool Matches(HashAlgorithmName hash, string label, byte[] message, int signalOffset, byte[]? between)
    {
        using var transcript = IncrementalHash.CreateHash(hash);
        transcript.AppendData(_firstInner);
        if (between is not { Length: 0 })
        {
            var first = transcript.GetHashAndReset();
            transcript.AppendData([(byte)HandshakeType.message_hash, 0, 0, (byte)first.Length, .. first]);
            transcript.AppendData(between ?? []);
        }

        var zeroed = (byte[])message.Clone();
        zeroed.AsSpan(signalOffset, ConfirmationLength).Clear();
        transcript.AppendData(zeroed);
        var context = transcript.GetHashAndReset();

        var secret = HKDF.Extract(hash, _innerRandom, new byte[context.Length]);
        byte[] fullLabel = [.. "tls13 "u8, .. Encoding.ASCII.GetBytes(label)];
        var expected = HKDF.Expand(hash, secret, ConfirmationLength,
            [0, ConfirmationLength, (byte)fullLabel.Length, .. fullLabel, (byte)context.Length, .. context]);
        return CryptographicOperations.FixedTimeEquals(expected, message.AsSpan(signalOffset, ConfirmationLength));
    }

    private static HashAlgorithmName? HashOf(ServerHello serverHello)
    {
        if (serverHello.Extensions is null
            || !serverHello.Extensions.TryGetValue(ExtensionType.supported_versions, out var version)
            || version is not [0x03, 0x04])
        {
            return null;
        }

        return serverHello.CipherSuite switch
        {
            CipherSuite.TLS_AES_128_GCM_SHA256 or CipherSuite.TLS_CHACHA20_POLY1305_SHA256
                or CipherSuite.TLS_AES_128_CCM_SHA256 or CipherSuite.TLS_AES_128_CCM_8_SHA256 => HashAlgorithmName.SHA256,
            CipherSuite.TLS_AES_256_GCM_SHA384 => HashAlgorithmName.SHA384,
            _ => null,
        };
    }

    // Header, version, random, session ID, cipher suite, compression method, extensions length; BouncyCastle already validated the framing.
    private static int RetrySignalOffset(ReadOnlySpan<byte> message)
    {
        var offset = 4 + 2 + RandomLength;
        offset += 1 + message[offset] + 2 + 1 + 2;
        while (BinaryPrimitives.ReadUInt16BigEndian(message[offset..]) != EchConfig.Version)
        {
            offset += 4 + BinaryPrimitives.ReadUInt16BigEndian(message[(offset + 2)..]);
        }

        return offset + 4;
    }

    /// <summary>A ClientHello this library serialised, taken apart again: the inner hello must repeat exactly what the outer one says.</summary>
    private sealed record ParsedHello(int Version, byte[] SessionId, byte[] CipherSuites, List<(int Type, byte[] Body)> Extensions, int ExtensionsOffset)
    {
        public static ParsedHello Parse(ReadOnlySpan<byte> message)
        {
            var offset = 4 + 2 + RandomLength;
            var sessionId = message.Slice(offset + 1, message[offset]);
            offset += 1 + sessionId.Length;
            var suites = message.Slice(offset + 2, BinaryPrimitives.ReadUInt16BigEndian(message[offset..]));
            offset += 2 + suites.Length;
            offset += 1 + message[offset] + 2;

            var start = offset;
            var extensions = new List<(int, byte[])>();
            while (offset < message.Length)
            {
                var length = BinaryPrimitives.ReadUInt16BigEndian(message[(offset + 2)..]);
                extensions.Add((BinaryPrimitives.ReadUInt16BigEndian(message[offset..]), message.Slice(offset + 4, length).ToArray()));
                offset += 4 + length;
            }

            return new ParsedHello(BinaryPrimitives.ReadUInt16BigEndian(message[4..]), sessionId.ToArray(), suites.ToArray(), extensions, start);
        }

        /// <summary>Where the extension's body ends in the message.</summary>
        public int ExtensionEnd(int type)
        {
            var index = Extensions.FindIndex(extension => extension.Type == type);
            return ExtensionsOffset + Extensions.Take(index + 1).Sum(static extension => 4 + extension.Body.Length);
        }
    }
}
