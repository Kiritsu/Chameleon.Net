using System.Security.Cryptography;
using Chameleon.Net.Quic;

namespace Chameleon.Net.Tests.Quic;

/// <summary>The sample packets of RFC 9001 appendix A.</summary>
public sealed class QuicPacketProtectionTests
{
    private const string ClientHello =
        "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff";

    private static readonly byte[] ConnectionId = Hex("8394c8f03e515708");

    [Fact]
    public void InitialSecretsMatchTheRfc()
    {
        var (client, server) = QuicKeyDerivation.InitialSecrets(ConnectionId);

        Assert.Equal("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea", Text(client));
        Assert.Equal("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b", Text(server));
        Assert.Equal("1f369613dd76d5467730efcbe3b1a22d", Text(QuicKeyDerivation.ExpandLabel(HashAlgorithmName.SHA256, client, "quic key", 16)));
        Assert.Equal("fa044b2f42a3fd3b46fb255c", Text(QuicKeyDerivation.ExpandLabel(HashAlgorithmName.SHA256, client, "quic iv", 12)));
        Assert.Equal("9f50449e04a0e810283a1e9933adedd2", Text(QuicKeyDerivation.ExpandLabel(HashAlgorithmName.SHA256, client, "quic hp", 16)));
    }

    /// <summary>A.2: a 1200-byte client Initial, packet number 2.</summary>
    [Fact]
    public void ClientInitialMatchesTheRfc()
    {
        var header = Hex("c300000001088394c8f03e5157080000449e00000002");
        var packet = new byte[1200];
        header.CopyTo(packet, 0);
        Hex(ClientHello).CopyTo(packet, header.Length);

        using var keys = QuicLevelKeys.Initial(ConnectionId);
        keys.Send.Seal(2, packet, header.Length);
        keys.SendHeader.Protect(packet, header.Length - 4, 4);

        Assert.Equal("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9b", Text(packet.AsSpan(0, 38)));
        Assert.Equal("e221af44860018ab0856972e194cd934", Text(packet.AsSpan(packet.Length - 16)));
    }

    /// <summary>A.3: the server's Initial, opened as this client would.</summary>
    [Fact]
    public void ServerInitialOpens()
    {
        var packet = Hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
        Assert.True(QuicPacketHeader.TryParse(packet, 0, out var header));
        Assert.Equal(QuicPacketType.Initial, header.Type);
        Assert.Equal("f067a5502a4262b5", Text(header.Source));
        Assert.Equal(packet.Length, header.Length);

        using var keys = QuicLevelKeys.Initial(ConnectionId);
        Assert.Equal(2, keys.ReceiveHeader.Unprotect(packet, header.PacketNumberOffset));
        Assert.Equal("c1000000010008f067a5502a4262b50040750001", Text(packet.AsSpan(0, header.PacketNumberOffset + 2)));

        var headerLength = header.PacketNumberOffset + 2;
        var plaintext = new byte[packet.Length - headerLength - 16];
        Assert.True(keys.Receive.TryOpen(1, packet.AsSpan(0, headerLength), packet.AsSpan(headerLength), plaintext));
        Assert.StartsWith("02000000000600405a020000560303", Text(plaintext), StringComparison.Ordinal);

        packet[^1] ^= 1;
        Assert.False(keys.Receive.TryOpen(1, packet.AsSpan(0, headerLength), packet.AsSpan(headerLength), plaintext));
    }

    /// <summary>A.4.</summary>
    [Fact]
    public void RetryIntegrityMatchesTheRfc()
    {
        var retry = Hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");

        Assert.True(QuicRetryIntegrity.Verify(ConnectionId, retry));
        retry[20] ^= 1;
        Assert.False(QuicRetryIntegrity.Verify(ConnectionId, retry));
    }

    /// <summary>A.5: a short header packet under ChaCha20-Poly1305, and the secret after a key update.</summary>
    [Fact]
    public void ChaCha20PacketMatchesTheRfc()
    {
        const QuicCipherSuite suite = QuicCipherSuite.ChaCha20Poly1305Sha256;
        var secret = Hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        byte[] packet = [.. Hex("4200bff4"), 0x01, .. new byte[16]];

        using var key = new QuicPacketKey(suite, secret);
        using var headerKey = new QuicHeaderKey(suite, secret);
        key.Seal(654360564, packet, 4);
        headerKey.Protect(packet, 1, 3);

        Assert.Equal("4cfe4189655e5cd55c41f69080575d7999c25a5bfb", Text(packet));
        Assert.Equal("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9", Text(QuicKeyDerivation.NextSecret(suite, secret)));
    }

    /// <summary>RFC 9000 appendix A.2 and A.3.</summary>
    [Fact]
    public void PacketNumbersDecode()
    {
        Assert.Equal(0xA82F9B32, QuicPacketHeader.DecodePacketNumber(0xA82F30EA, 0x9B32, 2));
        Assert.Equal(2, QuicPacketHeader.PacketNumberLength(0xAC5C02, 0xABE8B3));
        Assert.Equal(3, QuicPacketHeader.PacketNumberLength(0xACE8FE, 0xABE8B3));
        Assert.Equal(0, QuicPacketHeader.DecodePacketNumber(-1, 0, 1));
    }

    /// <summary>RFC 9000 appendix A.1.</summary>
    [Theory]
    [InlineData("c2197c5eff14e88c", 151288809941952652)]
    [InlineData("9d7f3e7d", 494878333)]
    [InlineData("7bbd", 15293)]
    [InlineData("25", 37)]
    public void VariableLengthIntegersRoundTrip(string encoded, long value)
    {
        Assert.True(QuicVarInt.TryRead(Hex(encoded), out var read, out var length));
        Assert.Equal((value, encoded.Length / 2), (read, length));
        var written = new byte[length];
        Assert.Equal(length, QuicVarInt.Write(written, value));
        Assert.Equal(encoded, Text(written));
        Assert.False(QuicVarInt.TryRead(Hex(encoded).AsSpan(0, length - 1), out _, out _));
    }

    private static byte[] Hex(string value) => Convert.FromHexString(value);

    private static string Text(ReadOnlySpan<byte> value) => Convert.ToHexStringLower(value);
}
