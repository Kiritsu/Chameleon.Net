using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using BcChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;

namespace Chameleon.Net.Quic;

/// <summary>The TLS 1.3 cipher suites QUIC can use (RFC 9001 §5.3; CCM is left out, no profile offers it).</summary>
internal enum QuicCipherSuite
{
    Aes128GcmSha256 = 0x1301,
    Aes256GcmSha384 = 0x1302,
    ChaCha20Poly1305Sha256 = 0x1303,
}

/// <summary>Key derivation of RFC 9001 §5.</summary>
internal static class QuicKeyDerivation
{
    private static readonly byte[] InitialSalt = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");

    /// <summary>The secrets of the Initial packets both sides exchange, which anyone who sees the first packet can derive.</summary>
    /// <param name="destinationConnectionId">Of the client's first Initial packet, or the one after a Retry.</param>
    public static (byte[] Client, byte[] Server) InitialSecrets(ReadOnlySpan<byte> destinationConnectionId)
    {
        var initial = HKDF.Extract(HashAlgorithmName.SHA256, destinationConnectionId.ToArray(), InitialSalt);
        return (ExpandLabel(HashAlgorithmName.SHA256, initial, "client in", 32), ExpandLabel(HashAlgorithmName.SHA256, initial, "server in", 32));
    }

    public static HashAlgorithmName HashOf(QuicCipherSuite suite) =>
        suite == QuicCipherSuite.Aes256GcmSha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;

    public static int KeyLengthOf(QuicCipherSuite suite) => suite == QuicCipherSuite.Aes128GcmSha256 ? 16 : 32;

    /// <summary>The secret after a key update (RFC 9001 §6.1).</summary>
    public static byte[] NextSecret(QuicCipherSuite suite, byte[] secret) => ExpandLabel(HashOf(suite), secret, "quic ku", secret.Length);

    /// <summary>HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.</summary>
    public static byte[] ExpandLabel(HashAlgorithmName hash, byte[] secret, string label, int length)
    {
        var name = Encoding.ASCII.GetBytes("tls13 " + label);
        return HKDF.Expand(hash, secret, length, [(byte)(length >> 8), (byte)length, (byte)name.Length, .. name, 0]);
    }
}

/// <summary>One direction's AEAD key at one encryption level and key phase.</summary>
internal sealed class QuicPacketKey : IDisposable
{
    public const int TagLength = 16;

    private const int NonceLength = 12;

    private readonly byte[] _iv;
    private readonly AesGcm? _aes;
    private readonly ChaCha20Poly1305? _chaCha;
    private readonly byte[]? _managedChaChaKey;

    public QuicPacketKey(QuicCipherSuite suite, byte[] secret)
    {
        var hash = QuicKeyDerivation.HashOf(suite);
        var key = QuicKeyDerivation.ExpandLabel(hash, secret, "quic key", QuicKeyDerivation.KeyLengthOf(suite));
        _iv = QuicKeyDerivation.ExpandLabel(hash, secret, "quic iv", NonceLength);
        if (suite != QuicCipherSuite.ChaCha20Poly1305Sha256)
        {
            _aes = new AesGcm(key, TagLength);
        }
        else if (ChaCha20Poly1305.IsSupported)
        {
            _chaCha = new ChaCha20Poly1305(key);
        }
        else
        {
            _managedChaChaKey = key;
        }
    }

    /// <summary>Encrypts <paramref name="packet"/>'s payload in place.</summary>
    /// <param name="packet">Header, payload, and <see cref="TagLength"/> bytes for the tag.</param>
    public void Seal(long packetNumber, Span<byte> packet, int headerLength)
    {
        Span<byte> nonce = stackalloc byte[NonceLength];
        Nonce(packetNumber, nonce);
        var header = packet[..headerLength];
        var payload = packet[headerLength..^TagLength];
        var tag = packet[^TagLength..];
        if (_aes is not null)
        {
            _aes.Encrypt(nonce, payload, payload, tag, header);
        }
        else if (_chaCha is not null)
        {
            _chaCha.Encrypt(nonce, payload, payload, tag, header);
        }
        else
        {
            ManagedChaCha(forEncryption: true, nonce, header, payload.ToArray()).CopyTo(packet[headerLength..]);
        }
    }

    /// <summary>Decrypts <paramref name="protectedPayload"/> into <paramref name="plaintext"/>, which it must not overlap: a packet that
    /// fails under one key phase is tried under another.</summary>
    /// <returns>False when the packet doesn't authenticate.</returns>
    public bool TryOpen(long packetNumber, ReadOnlySpan<byte> header, ReadOnlySpan<byte> protectedPayload, Span<byte> plaintext)
    {
        if (protectedPayload.Length < TagLength)
        {
            return false;
        }

        Span<byte> nonce = stackalloc byte[NonceLength];
        Nonce(packetNumber, nonce);
        var ciphertext = protectedPayload[..^TagLength];
        var tag = protectedPayload[^TagLength..];
        plaintext = plaintext[..ciphertext.Length];
        try
        {
            if (_aes is not null)
            {
                _aes.Decrypt(nonce, ciphertext, tag, plaintext, header);
            }
            else if (_chaCha is not null)
            {
                _chaCha.Decrypt(nonce, ciphertext, tag, plaintext, header);
            }
            else
            {
                ManagedChaCha(forEncryption: false, nonce, header, protectedPayload.ToArray()).CopyTo(plaintext);
            }

            return true;
        }
        catch (Exception exception) when (exception is AuthenticationTagMismatchException or Org.BouncyCastle.Crypto.InvalidCipherTextException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        _aes?.Dispose();
        _chaCha?.Dispose();
    }

    private void Nonce(long packetNumber, Span<byte> nonce)
    {
        _iv.CopyTo(nonce);
        var tail = nonce[^8..];
        BinaryPrimitives.WriteInt64BigEndian(tail, BinaryPrimitives.ReadInt64BigEndian(tail) ^ packetNumber);
    }

    /// <summary>For systems whose own library has no ChaCha20-Poly1305 (Windows before 10 20H2).</summary>
    private byte[] ManagedChaCha(bool forEncryption, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> header, byte[] input)
    {
        var cipher = new BcChaCha20Poly1305();
        cipher.Init(forEncryption, new AeadParameters(new KeyParameter(_managedChaChaKey!), TagLength * 8, nonce.ToArray(), header.ToArray()));
        var output = new byte[cipher.GetOutputSize(input.Length)];
        var length = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        cipher.DoFinal(output, length);
        return output;
    }
}

/// <summary>One direction's header protection key (RFC 9001 §5.4), which key updates leave alone.</summary>
internal sealed class QuicHeaderKey : IDisposable
{
    public const int SampleLength = 16;

    /// <summary>The sample starts where the payload would if the packet number took its maximum of 4 bytes.</summary>
    public const int SampleOffset = 4;

    private readonly Aes? _aes;
    private readonly byte[] _key;

    public QuicHeaderKey(QuicCipherSuite suite, byte[] secret)
    {
        _key = QuicKeyDerivation.ExpandLabel(QuicKeyDerivation.HashOf(suite), secret, "quic hp", QuicKeyDerivation.KeyLengthOf(suite));
        if (suite != QuicCipherSuite.ChaCha20Poly1305Sha256)
        {
            _aes = Aes.Create();
            _aes.Key = _key;
        }
    }

    /// <summary>Masks a sealed packet's first byte and packet number.</summary>
    public void Protect(Span<byte> packet, int packetNumberOffset, int packetNumberLength)
    {
        Span<byte> mask = stackalloc byte[SampleLength];
        Mask(packet.Slice(packetNumberOffset + SampleOffset, SampleLength), mask);
        packet[0] ^= (byte)(mask[0] & FirstByteBits(packet[0]));
        for (var i = 0; i < packetNumberLength; i++)
        {
            packet[packetNumberOffset + i] ^= mask[1 + i];
        }
    }

    /// <summary>Unmasks a received packet's first byte and packet number in place.</summary>
    /// <returns>The packet number's length, or 0 when the packet is too short to sample.</returns>
    public int Unprotect(Span<byte> packet, int packetNumberOffset)
    {
        if (packet.Length < packetNumberOffset + SampleOffset + SampleLength)
        {
            return 0;
        }

        Span<byte> mask = stackalloc byte[SampleLength];
        Mask(packet.Slice(packetNumberOffset + SampleOffset, SampleLength), mask);
        packet[0] ^= (byte)(mask[0] & FirstByteBits(packet[0]));
        var length = (packet[0] & 0x03) + 1;
        for (var i = 0; i < length; i++)
        {
            packet[packetNumberOffset + i] ^= mask[1 + i];
        }

        return length;
    }

    public void Dispose() => _aes?.Dispose();

    internal void Mask(ReadOnlySpan<byte> sample, Span<byte> mask)
    {
        if (_aes is not null)
        {
            _aes.EncryptEcb(sample, mask, PaddingMode.None);
            return;
        }

        ChaCha20Block(_key, sample, mask);
    }

    /// <summary>The four low bits of a long header (reserved, packet number length), five of a short one (key phase too).</summary>
    private static int FirstByteBits(byte first) => (first & 0x80) != 0 ? 0x0F : 0x1F;

    /// <summary>The start of one ChaCha20 keystream block (RFC 8439 §2.3), counter and nonce both taken from the sample. Neither .NET nor
    /// BouncyCastle lets the caller choose the counter.</summary>
    private static void ChaCha20Block(ReadOnlySpan<byte> key, ReadOnlySpan<byte> counterAndNonce, Span<byte> output)
    {
        Span<uint> initial = stackalloc uint[16];
        initial[0] = 0x61707865;
        initial[1] = 0x3320646E;
        initial[2] = 0x79622D32;
        initial[3] = 0x6B206574;
        for (var i = 0; i < 8; i++)
        {
            initial[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        }

        for (var i = 0; i < 4; i++)
        {
            initial[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(counterAndNonce[(i * 4)..]);
        }

        Span<uint> state = stackalloc uint[16];
        initial.CopyTo(state);
        for (var round = 0; round < 10; round++)
        {
            QuarterRound(state, 0, 4, 8, 12);
            QuarterRound(state, 1, 5, 9, 13);
            QuarterRound(state, 2, 6, 10, 14);
            QuarterRound(state, 3, 7, 11, 15);
            QuarterRound(state, 0, 5, 10, 15);
            QuarterRound(state, 1, 6, 11, 12);
            QuarterRound(state, 2, 7, 8, 13);
            QuarterRound(state, 3, 4, 9, 14);
        }

        for (var i = 0; i < output.Length / 4; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(i * 4)..], state[i] + initial[i]);
        }
    }

    private static void QuarterRound(Span<uint> state, int a, int b, int c, int d)
    {
        state[a] += state[b];
        state[d] = BitOperations.RotateLeft(state[d] ^ state[a], 16);
        state[c] += state[d];
        state[b] = BitOperations.RotateLeft(state[b] ^ state[c], 12);
        state[a] += state[b];
        state[d] = BitOperations.RotateLeft(state[d] ^ state[a], 8);
        state[c] += state[d];
        state[b] = BitOperations.RotateLeft(state[b] ^ state[c], 7);
    }
}

/// <summary>The keys of one encryption level.</summary>
internal sealed class QuicLevelKeys(QuicCipherSuite suite, byte[] sendSecret, byte[] receiveSecret) : IDisposable
{
    public QuicPacketKey Send { get; } = new(suite, sendSecret);

    public QuicPacketKey Receive { get; } = new(suite, receiveSecret);

    public QuicHeaderKey SendHeader { get; } = new(suite, sendSecret);

    public QuicHeaderKey ReceiveHeader { get; } = new(suite, receiveSecret);

    /// <summary>A client's Initial keys.</summary>
    public static QuicLevelKeys Initial(ReadOnlySpan<byte> destinationConnectionId)
    {
        var (client, server) = QuicKeyDerivation.InitialSecrets(destinationConnectionId);
        return new QuicLevelKeys(QuicCipherSuite.Aes128GcmSha256, client, server);
    }

    public void Dispose()
    {
        Send.Dispose();
        Receive.Dispose();
        SendHeader.Dispose();
        ReceiveHeader.Dispose();
    }
}

/// <summary>1-RTT keys, which either side can update (RFC 9001 §6). The next generation is derived ahead, so that meeting it takes no
/// longer than an ordinary packet; the previous one is kept for packets the update overtook.</summary>
internal sealed class QuicApplicationKeys : IDisposable
{
    private readonly QuicCipherSuite _suite;
    private byte[] _sendSecret;
    private byte[] _receiveSecret;
    private QuicPacketKey _nextSend;

    public QuicApplicationKeys(QuicCipherSuite suite, byte[] sendSecret, byte[] receiveSecret)
    {
        _suite = suite;
        SendHeader = new QuicHeaderKey(suite, sendSecret);
        ReceiveHeader = new QuicHeaderKey(suite, receiveSecret);
        Send = new QuicPacketKey(suite, sendSecret);
        Receive = new QuicPacketKey(suite, receiveSecret);
        _sendSecret = QuicKeyDerivation.NextSecret(suite, sendSecret);
        _receiveSecret = QuicKeyDerivation.NextSecret(suite, receiveSecret);
        _nextSend = new QuicPacketKey(suite, _sendSecret);
        NextReceive = new QuicPacketKey(suite, _receiveSecret);
    }

    public QuicHeaderKey SendHeader { get; }

    public QuicHeaderKey ReceiveHeader { get; }

    public QuicPacketKey Send { get; private set; }

    public QuicPacketKey Receive { get; private set; }

    public QuicPacketKey NextReceive { get; private set; }

    public QuicPacketKey? PreviousReceive { get; private set; }

    /// <summary>The KEY_PHASE bit, for both directions.</summary>
    public bool Phase { get; private set; }

    /// <summary>RFC 9001 §6.6: packets AES-GCM may protect under one key. ChaCha20-Poly1305 has no limit a connection can reach.</summary>
    public long ConfidentialityLimit => _suite == QuicCipherSuite.ChaCha20Poly1305Sha256 ? long.MaxValue : 1L << 23;

    /// <summary>RFC 9001 §6.6: forged packets a connection may reject before it must close.</summary>
    public long IntegrityLimit => _suite == QuicCipherSuite.ChaCha20Poly1305Sha256 ? 1L << 36 : 1L << 52;

    public void Update()
    {
        Send.Dispose();
        PreviousReceive?.Dispose();
        PreviousReceive = Receive;
        Send = _nextSend;
        Receive = NextReceive;
        Phase = !Phase;

        _sendSecret = QuicKeyDerivation.NextSecret(_suite, _sendSecret);
        _receiveSecret = QuicKeyDerivation.NextSecret(_suite, _receiveSecret);
        _nextSend = new QuicPacketKey(_suite, _sendSecret);
        NextReceive = new QuicPacketKey(_suite, _receiveSecret);
    }

    public void DropPrevious()
    {
        PreviousReceive?.Dispose();
        PreviousReceive = null;
    }

    public void Dispose()
    {
        SendHeader.Dispose();
        ReceiveHeader.Dispose();
        Send.Dispose();
        Receive.Dispose();
        _nextSend.Dispose();
        NextReceive.Dispose();
        DropPrevious();
    }
}

/// <summary>The Retry packet's integrity tag (RFC 9001 §5.8): proof that the sender saw the client's first Initial packet.</summary>
internal static class QuicRetryIntegrity
{
    private static readonly byte[] Key = Convert.FromHexString("be0c690b9f66575a1d766b54e368c84e");
    private static readonly byte[] Nonce = Convert.FromHexString("461599d35d632bf2239825bb");

    /// <param name="retry">The whole Retry packet, tag included.</param>
    public static bool Verify(ReadOnlySpan<byte> originalDestinationConnectionId, ReadOnlySpan<byte> retry)
    {
        if (retry.Length < QuicPacketKey.TagLength)
        {
            return false;
        }

        Span<byte> expected = stackalloc byte[QuicPacketKey.TagLength];
        ComputeTag(originalDestinationConnectionId, retry[..^QuicPacketKey.TagLength], expected);
        return CryptographicOperations.FixedTimeEquals(expected, retry[^QuicPacketKey.TagLength..]);
    }

    public static void ComputeTag(ReadOnlySpan<byte> originalDestinationConnectionId, ReadOnlySpan<byte> retryWithoutTag, Span<byte> tag)
    {
        byte[] pseudoPacket = [(byte)originalDestinationConnectionId.Length, .. originalDestinationConnectionId, .. retryWithoutTag];
        using var aes = new AesGcm(Key, QuicPacketKey.TagLength);
        aes.Encrypt(Nonce, [], [], tag, pseudoPacket);
    }
}
