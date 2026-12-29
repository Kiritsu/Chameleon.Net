using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;

namespace Chameleon.Net.Tls;

/// <summary>The sending side of HPKE (RFC 9180) that ECH needs, which BouncyCastle 2.6 lacks: base mode, DHKEM(X25519, HKDF-SHA256) and
/// HKDF-SHA256, the only KEM and KDF Chrome and Firefox accept for ECH. One instance is one encryption context: each <see cref="Seal"/>
/// uses the next nonce.</summary>
internal sealed class HpkeSender
{
    public const ushort KemX25519 = 0x0020;
    public const ushort KdfHkdfSha256 = 0x0001;
    public const ushort AeadAes128Gcm = 0x0001;
    public const ushort AeadAes256Gcm = 0x0002;
    public const ushort AeadChaCha20Poly1305 = 0x0003;

    public const int TagLength = 16;
    private const int NonceLength = 12;

    private readonly ushort _aead;
    private readonly byte[] _key;
    private readonly byte[] _baseNonce;
    private ulong _sequence;

    private HpkeSender(ushort aead, byte[] encapsulatedKey, byte[] key, byte[] baseNonce)
    {
        _aead = aead;
        EncapsulatedKey = encapsulatedKey;
        _key = key;
        _baseNonce = baseNonce;
    }

    /// <summary>"enc": the ephemeral public key the receiver derives the same context from.</summary>
    public byte[] EncapsulatedKey { get; }

    public static bool SupportsAead(ushort aead) => aead is AeadAes128Gcm or AeadAes256Gcm or AeadChaCha20Poly1305;

    public static HpkeSender Setup(ReadOnlySpan<byte> recipientPublicKey, ReadOnlySpan<byte> info, ushort aead, SecureRandom random)
    {
        var ephemeral = new byte[X25519.ScalarSize];
        X25519.GeneratePrivateKey(random, ephemeral);
        return Setup(recipientPublicKey, info, aead, ephemeral);
    }

    /// <summary>With a chosen ephemeral key: only for test vectors.</summary>
    internal static HpkeSender Setup(ReadOnlySpan<byte> recipientPublicKey, ReadOnlySpan<byte> info, ushort aead, byte[] ephemeralPrivateKey)
    {
        var recipient = recipientPublicKey.ToArray();
        var enc = new byte[X25519.PointSize];
        X25519.GeneratePublicKey(ephemeralPrivateKey, 0, enc, 0);

        var dh = new byte[X25519.PointSize];
        if (!X25519.CalculateAgreement(ephemeralPrivateKey, 0, recipient, 0, dh, 0))
        {
            throw new EncryptedClientHelloException("The ECH configuration's public key is not a valid X25519 key.");
        }

        // RFC 9180 §4.1: ExtractAndExpand.
        byte[] kemSuite = [.. "KEM"u8, KemX25519 >> 8, KemX25519 & 0xFF];
        var kemSecret = LabeledExtract(kemSuite, [], "eae_prk"u8, dh);
        var sharedSecret = LabeledExpand(kemSuite, kemSecret, "shared_secret"u8, [.. enc, .. recipient], 32);

        // RFC 9180 §5.1: KeySchedule with mode_base (0), no PSK and an empty psk_id.
        byte[] suite = [.. "HPKE"u8, KemX25519 >> 8, KemX25519 & 0xFF, KdfHkdfSha256 >> 8, KdfHkdfSha256 & 0xFF, (byte)(aead >> 8), (byte)aead];
        byte[] context = [0, .. LabeledExtract(suite, [], "psk_id_hash"u8, []), .. LabeledExtract(suite, [], "info_hash"u8, info)];
        var secret = LabeledExtract(suite, sharedSecret, "secret"u8, []);
        return new HpkeSender(
            aead,
            enc,
            LabeledExpand(suite, secret, "key"u8, context, aead == AeadAes128Gcm ? 16 : 32),
            LabeledExpand(suite, secret, "base_nonce"u8, context, NonceLength));
    }

    public byte[] Seal(byte[] associatedData, byte[] plaintext)
    {
        var nonce = (byte[])_baseNonce.Clone();
        var counter = nonce.AsSpan(NonceLength - sizeof(ulong));
        BinaryPrimitives.WriteUInt64BigEndian(counter, BinaryPrimitives.ReadUInt64BigEndian(counter) ^ _sequence);
        _sequence = checked(_sequence + 1);

        // BouncyCastle's ciphers rather than .NET's: ChaCha20Poly1305 isn't available on every OS .NET runs on.
        IAeadCipher cipher = _aead == AeadChaCha20Poly1305
            ? new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305()
            : new GcmBlockCipher(AesUtilities.CreateEngine());
        cipher.Init(forEncryption: true, new AeadParameters(new KeyParameter(_key), TagLength * 8, nonce, associatedData));
        var output = new byte[cipher.GetOutputSize(plaintext.Length)];
        var written = cipher.ProcessBytes(plaintext, 0, plaintext.Length, output, 0);
        cipher.DoFinal(output, written);
        return output;
    }

    private static byte[] LabeledExtract(byte[] suite, byte[] salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> keyMaterial) =>
        HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. suite, .. label, .. keyMaterial], salt);

    private static byte[] LabeledExpand(byte[] suite, byte[] key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, int length) =>
        HKDF.Expand(HashAlgorithmName.SHA256, key, length, [(byte)(length >> 8), (byte)length, .. "HPKE-v1"u8, .. suite, .. label, .. info]);
}
