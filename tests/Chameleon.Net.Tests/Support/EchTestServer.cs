using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Chameleon.Net.Tests.Support;

/// <summary>An ECH key pair with its ECHConfig; opens what a client sealed to it (the receiving side of RFC 9180, on .NET's primitives).</summary>
internal sealed class EchKey
{
    private readonly byte[] _privateKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _publicKey = new byte[32];

    public EchKey(string publicName, byte configId = 7, byte maximumNameLength = 0, ushort aead = 1)
    {
        X25519.GeneratePublicKey(_privateKey, 0, _publicKey, 0);
        ConfigId = configId;
        PublicName = publicName;
        Config = BuildConfig(_publicKey, publicName, configId, maximumNameLength, [0, 1, (byte)(aead >> 8), (byte)aead]);
    }

    public byte ConfigId { get; }

    public string PublicName { get; }

    public byte[] Config { get; }

    public byte[] ConfigList => ListOf(Config);

    public static byte[] ListOf(params byte[][] configs) => Wire.Vector16([.. configs.SelectMany(static config => config)]);

    public static byte[] BuildConfig(
        byte[] publicKey, string publicName, byte configId = 7, byte maximumNameLength = 0, byte[]? suites = null, byte[]? extensions = null, ushort version = 0xFE0D, ushort kem = 0x20)
    {
        var name = Encoding.ASCII.GetBytes(publicName);
        byte[] contents =
        [
            configId, (byte)(kem >> 8), (byte)kem, .. Wire.Vector16(publicKey), .. Wire.Vector16(suites ?? [0, 1, 0, 1]),
            maximumNameLength, (byte)name.Length, .. name, .. Wire.Vector16(extensions ?? []),
        ];
        return [(byte)(version >> 8), (byte)version, .. Wire.Vector16(contents)];
    }

    public Receiver Open(byte[] enc) => new(this, enc);

    internal sealed class Receiver
    {
        private readonly byte[] _key;
        private readonly byte[] _nonce;
        private int _sequence;

        public Receiver(EchKey owner, byte[] enc)
        {
            var dh = new byte[32];
            Assert.True(X25519.CalculateAgreement(owner._privateKey, 0, enc, 0, dh, 0));
            byte[] kem = [.. "KEM"u8, 0, 0x20];
            var shared = Expand(kem, Extract(kem, [], "eae_prk", dh), "shared_secret", [.. enc, .. owner._publicKey], 32);
            byte[] suite = [.. "HPKE"u8, 0, 0x20, 0, 1, 0, 1];
            byte[] info = [.. "tls ech"u8, 0, .. owner.Config];
            byte[] context = [0, .. Extract(suite, [], "psk_id_hash", []), .. Extract(suite, [], "info_hash", info)];
            var secret = Extract(suite, shared, "secret", []);
            _key = Expand(suite, secret, "key", context, 16);
            _nonce = Expand(suite, secret, "base_nonce", context, 12);
        }

        /// <returns>Null when the payload wasn't sealed to this key, or not together with this hello.</returns>
        public byte[]? TryOpen(byte[] associatedData, byte[] payload)
        {
            var nonce = (byte[])_nonce.Clone();
            nonce[^1] ^= (byte)_sequence;
            var plaintext = new byte[payload.Length - 16];
            using var aes = new AesGcm(_key, 16);
            try
            {
                aes.Decrypt(nonce, payload.AsSpan(..^16), payload.AsSpan(^16..), plaintext, associatedData);
            }
            catch (AuthenticationTagMismatchException)
            {
                return null;
            }

            _sequence++;
            return plaintext;
        }

        private static byte[] Extract(byte[] suite, byte[] salt, string label, byte[] material) =>
            HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. material], salt);

        private static byte[] Expand(byte[] suite, byte[] key, string label, byte[] info, int length) =>
            HKDF.Expand(HashAlgorithmName.SHA256, key, length, [0, (byte)length, .. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. info]);
    }
}

/// <summary>A minimal TLS 1.3 server for ECH, written from RFC 8446 and RFC 9849 on .NET's primitives, sharing nothing with the client under test:
/// TLS_AES_128_GCM_SHA256, one ticket per connection, no ALPN. Answers application data with the name it was reached under.</summary>
internal sealed class EchTestServer : IAsyncDisposable
{
    private const ushort Ech = 0xFE0D;
    private const ushort RetryGroup = 24;

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _certificates = new();
    private readonly ConcurrentDictionary<string, byte[]> _tickets = new();
    private readonly Task _serving;

    public EchTestServer(EchKey? key)
    {
        Key = key;
        RetryConfigs = key?.ConfigList;
        _listener.Start();
        _serving = ServeAsync();
    }

    /// <summary>Null: the server doesn't know ECH.</summary>
    public EchKey? Key { get; set; }

    /// <summary>Sent when ECH is rejected.</summary>
    public byte[]? RetryConfigs { get; set; }

    /// <summary>Asks for a P-384 key share, which no profile sends up front.</summary>
    public bool RequestRetry { get; set; }

    /// <summary>Accepts ECH in the HelloRetryRequest, then leaves the confirmation out of the ServerHello.</summary>
    public bool ForgetConfirmation { get; set; }

    /// <summary>The name in the certificate, whatever was asked for.</summary>
    public string? CertificateName { get; set; }

    /// <summary>Hangs up instead of sending a ServerHello.</summary>
    public bool HangUp { get; set; }

    /// <summary>Asks for a P-256 client certificate, and goes on without one.</summary>
    public bool RequestCertificate { get; set; }

    public List<Connection> Connections { get; } = [];

    public ITransport Transport => new LoopbackTransport(((IPEndPoint)_listener.LocalEndpoint).Port);

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _serving;
        foreach (var certificate in _certificates.Values)
        {
            certificate.Dispose();
        }

        _stop.Dispose();
    }

    public static X509Certificate2 Certificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
    }

    private async Task ServeAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                var connection = new Connection();
                Connections.Add(connection);
                await using var stream = client.GetStream();
                await using var abort = _stop.Token.Register(client.Dispose);
                await Task.Run(() =>
                {
                    try
                    {
                        new Session(this, stream, connection).Run();
                    }
                    catch (Exception exception) when (exception is IOException or ObjectDisposedException)
                    {
                        // The client hung up.
                    }
                    catch (Exception exception)
                    {
                        connection.Failure = exception;
                    }
                    finally
                    {
                        connection.Closed.TrySetResult();
                    }
                });
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    internal sealed class Connection
    {
        /// <summary>As sent, handshake header included.</summary>
        public List<Hello> Outer { get; } = [];

        public List<Hello> Inner { get; } = [];

        /// <summary>The types listed in each ech_outer_extensions, and the length each EncodedClientHelloInner was padded to.</summary>
        public List<(List<ushort> References, int PaddedLength)> Encoded { get; } = [];

        public bool Resumed { get; set; }

        public string? ApplicationData { get; set; }

        /// <summary>The certificate the client proved to hold; empty when it was asked and had none, null when it never answered.</summary>
        public byte[]? ClientCertificate { get; set; }

        /// <summary>The alert that ended the connection.</summary>
        public int? Alert { get; set; }

        public Exception? Failure { get; set; }

        public TaskCompletionSource Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Session(EchTestServer server, Stream stream, Connection connection)
    {
        private readonly List<byte> _transcript = [];
        private Direction? _read;
        private Direction? _write;

        public void Run()
        {
            var hello = ReadHello(receiver: null, out var receiver);
            if (server.HangUp)
            {
                return;
            }

            if (server.RequestRetry)
            {
                var first = Hash(hello.Message);
                var retry = ServerHello(HelloRetryMagic, hello, [(43, [3, 4]), (51, [0, (byte)RetryGroup]), .. receiver is null ? Array.Empty<(ushort, byte[])>() : [(Ech, new byte[8])]]);
                if (receiver is not null)
                {
                    Confirmation("hrr ech accept confirmation", hello.Random, [254, 0, 0, 32, .. first, .. retry]).CopyTo(retry, retry.Length - 8);
                }

                _transcript.AddRange([254, 0, 0, 32, .. first, .. retry]);
                WriteRecord(22, retry);
                hello = ReadHello(receiver, out _);
            }

            var ticket = hello.Extension(41) is { } offer && server._tickets.TryGetValue(Convert.ToHexString(offer.AsSpan(4, BinaryPrimitives.ReadUInt16BigEndian(offer.AsSpan(2)))), out var psk) ? psk : null;
            var early = HKDF.Extract(HashAlgorithmName.SHA256, ticket ?? new byte[32], new byte[32]);
            if (ticket is not null)
            {
                var finishedKey = Derive(Derive(early, "res binder", Hash([])), "finished", []);
                Assert.Equal(HMACSHA256.HashData(finishedKey, Hash([.. _transcript, .. hello.Message[..^35]])), hello.Message[^32..]);
                connection.Resumed = true;
            }

            _transcript.AddRange(hello.Message);
            var (share, secret) = Agree(hello);
            var serverHello = ServerHello(RandomNumberGenerator.GetBytes(32), hello,
                [(43, [3, 4]), (51, share), .. ticket is null ? Array.Empty<(ushort, byte[])>() : [(41, [0, 0])]]);
            if (receiver is not null && !server.ForgetConfirmation)
            {
                serverHello.AsSpan(30, 8).Clear();
                Confirmation("ech accept confirmation", hello.Random, [.. _transcript, .. serverHello]).CopyTo(serverHello, 30);
            }

            _transcript.AddRange(serverHello);
            WriteRecord(22, serverHello);

            var handshake = HKDF.Extract(HashAlgorithmName.SHA256, secret, Derive(early, "derived", Hash([])));
            var clientSecret = Derive(handshake, "c hs traffic", Hash([.. _transcript]));
            var serverSecret = Derive(handshake, "s hs traffic", Hash([.. _transcript]));
            _write = new Direction(serverSecret);
            _read = new Direction(clientSecret);

            Send(8, Wire.Vector16(receiver is null && server.RetryConfigs is { } configs ? [Ech >> 8, Ech & 0xFF, .. Wire.Vector16(configs)] : []));
            if (ticket is null)
            {
                if (server.RequestCertificate)
                {
                    Send(13, [0, .. Wire.Vector16(Wire.Extension(13, Wire.Vector16([4, 3])))]);
                }

                var certificate = server._certificates.GetOrAdd(server.CertificateName ?? hello.ServerName, Certificate);
                Send(11, [0, .. Wire.Vector24([.. Wire.Vector24(certificate.RawData), 0, 0])]);
                using var key = certificate.GetECDsaPrivateKey()!;
                byte[] signed = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. Hash([.. _transcript])];
                Send(15, [4, 3, .. Wire.Vector16(key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))]);
            }

            Send(20, HMACSHA256.HashData(Derive(serverSecret, "finished", []), Hash([.. _transcript])));

            var master = HKDF.Extract(HashAlgorithmName.SHA256, new byte[32], Derive(handshake, "derived", Hash([])));
            var applicationHash = Hash([.. _transcript]);
            var finished = ReadHandshake();
            if (server.RequestCertificate && ticket is null && finished is not null)
            {
                finished = ReadCertificate(finished);
            }

            if (finished is null)
            {
                return;
            }

            // The profile's ALPS isn't answered, so the client's Finished comes alone.
            Assert.Equal(20, finished[0]);
            Assert.Equal(HMACSHA256.HashData(Derive(clientSecret, "finished", []), Hash([.. _transcript])), finished[4..]);
            _transcript.AddRange(finished);
            _write = new Direction(Derive(master, "s ap traffic", applicationHash));
            _read = new Direction(Derive(master, "c ap traffic", applicationHash));

            // Sent with the first answer: a client that is about to hang up would reset the connection over it, and its alert would be lost.
            var identity = RandomNumberGenerator.GetBytes(48);
            server._tickets[Convert.ToHexString(identity)] = Derive(Derive(master, "res master", Hash([.. _transcript])), "resumption", [1, 2]);

            while (ReadRecord() is var (type, data))
            {
                if (type == 21)
                {
                    connection.Alert = data[1];
                    return;
                }

                Assert.Equal(23, type);
                connection.ApplicationData = Encoding.ASCII.GetString(data);
                WriteRecord(22, Wire.Handshake(4, [0, 0, 14, 16, 1, 2, 3, 4, 2, 1, 2, .. Wire.Vector16(identity), 0, 0]));
                WriteRecord(23, Encoding.ASCII.GetBytes(hello.ServerName));
            }
        }

        /// <returns>The message after the client's certificate.</returns>
        private byte[]? ReadCertificate(byte[] message)
        {
            Assert.Equal(11, message[0]);
            _transcript.AddRange(message);
            // Header, empty context, list length, then the first entry's own length.
            if (message.Length == 4 + 1 + 3)
            {
                connection.ClientCertificate = [];
                return ReadHandshake();
            }

            var length = (message[8] << 16) | (message[9] << 8) | message[10];
            var encoded = message[11..(11 + length)];
            var verify = ReadHandshake() ?? throw new IOException("No CertificateVerify.");
            Assert.Equal([15, 4, 3], [verify[0], verify[4], verify[5]]);
            byte[] signed = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, client CertificateVerify"u8, 0, .. Hash([.. _transcript])];
            using var certificate = X509CertificateLoader.LoadCertificate(encoded);
            using var key = certificate.GetECDsaPublicKey()!;
            Assert.True(key.VerifyData(signed, verify.AsSpan(8), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            _transcript.AddRange(verify);
            connection.ClientCertificate = encoded;
            return ReadHandshake();
        }

        private static readonly byte[] HelloRetryMagic = SHA256.HashData("HelloRetryRequest"u8);

        /// <summary>The hello to answer: the inner one when it can be decrypted.</summary>
        private Hello ReadHello(EchKey.Receiver? receiver, out EchKey.Receiver? opened)
        {
            var outer = Hello.Parse(ReadHandshake() ?? throw new IOException("No ClientHello."));
            connection.Outer.Add(outer);
            opened = null;
            if (server.Key is not { } key || outer.Extension(Ech) is not [0, 0, 1, 0, 1, var configId, ..] extension || configId != key.ConfigId)
            {
                return outer;
            }

            var encLength = BinaryPrimitives.ReadUInt16BigEndian(extension.AsSpan(6));
            Assert.Equal(receiver is null ? 32 : 0, encLength);
            var payload = extension[(8 + encLength + 2)..];
            var associated = outer.Message[4..];
            associated.AsSpan(outer.OffsetOf(Ech) - 4 + extension.Length - payload.Length, payload.Length).Clear();

            var candidate = receiver ?? key.Open(extension[8..40]);
            if (candidate.TryOpen(associated, payload) is not { } encoded)
            {
                Assert.Null(receiver);
                return outer;
            }

            opened = candidate;
            var inner = Decode(encoded, outer);
            connection.Inner.Add(inner);
            return inner;
        }

        private Hello Decode(byte[] encoded, Hello outer)
        {
            var compact = Hello.Parse([1, 0, 0, 0, .. encoded]);
            Assert.Empty(compact.SessionId);
            Assert.All(encoded[(compact.Message.Length - 4)..], static padding => Assert.Equal(0, padding));

            var extensions = new List<(ushort Type, byte[] Body)>();
            foreach (var (type, body) in compact.Extensions)
            {
                if (type != 0xFD00)
                {
                    extensions.Add((type, body));
                    continue;
                }

                Assert.Equal(body.Length - 1, body[0]);
                var references = body[1..].Chunk(2).Select(static pair => BinaryPrimitives.ReadUInt16BigEndian(pair)).ToList();
                connection.Encoded.Add((references, encoded.Length));
                Assert.DoesNotContain(Ech, references);
                // Present, once each and in the outer hello's order.
                Assert.Equal(outer.Extensions.Where(extension => references.Contains(extension.Type)).Select(static extension => extension.Type), references);
                extensions.AddRange(references.Select(reference => (reference, outer.Extension(reference)!)));
            }

            var head = compact.Message.AsSpan(4 + 34 + 1, compact.ExtensionsOffset - (4 + 34 + 1) - 2).ToArray();
            var inner = Hello.Parse(Wire.Handshake(1,
            [
                .. compact.Message.AsSpan(4, 34), (byte)outer.SessionId.Length, .. outer.SessionId, .. head,
                .. Wire.Vector16([.. extensions.SelectMany(static extension => Wire.Extension(extension.Type, extension.Body))]),
            ]));
            Assert.Equal([1], inner.Extension(Ech));
            return inner;
        }

        private (byte[] Share, byte[] Secret) Agree(Hello hello)
        {
            var shares = hello.KeyShares();
            if (server.RequestRetry)
            {
                var (group, point) = Assert.Single(shares);
                Assert.Equal(RetryGroup, group);
                using var own = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
                using var peer = ECDiffieHellman.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint { X = point[1..49], Y = point[49..] },
                });
                var q = own.ExportParameters(false).Q;
                return ([0, (byte)RetryGroup, .. Wire.Vector16([4, .. q.X!, .. q.Y!])], own.DeriveRawSecretAgreement(peer.PublicKey));
            }

            var client = shares.Single(static share => share.Group == 29).Key;
            var privateKey = RandomNumberGenerator.GetBytes(32);
            var publicKey = new byte[32];
            var secret = new byte[32];
            X25519.GeneratePublicKey(privateKey, 0, publicKey, 0);
            Assert.True(X25519.CalculateAgreement(privateKey, 0, client, 0, secret, 0));
            return ([0, 29, .. Wire.Vector16(publicKey)], secret);
        }

        private static byte[] ServerHello(byte[] random, Hello hello, (ushort Type, byte[] Body)[] extensions) => Wire.Handshake(2,
        [
            3, 3, .. random, (byte)hello.SessionId.Length, .. hello.SessionId, 0x13, 0x01, 0,
            .. Wire.Vector16([.. extensions.SelectMany(static extension => Wire.Extension(extension.Type, extension.Body))]),
        ]);

        private static byte[] Confirmation(string label, byte[] innerRandom, byte[] transcript) =>
            Derive(HKDF.Extract(HashAlgorithmName.SHA256, innerRandom, new byte[32]), label, Hash(transcript), 8);

        private static byte[] Hash(byte[] data) => SHA256.HashData(data);

        private void Send(byte type, byte[] body)
        {
            var message = Wire.Handshake(type, body);
            _transcript.AddRange(message);
            WriteRecord(22, message);
        }

        /// <summary>Null when the client sent an alert instead. Messages come one per record, as this client writes them.</summary>
        private byte[]? ReadHandshake()
        {
            if (ReadRecord() is not var (type, data))
            {
                throw new IOException("The client hung up.");
            }

            if (type == 21)
            {
                connection.Alert = data[1];
                return null;
            }

            Assert.Equal(22, type);
            return data;
        }

        private (int Type, byte[] Data)? ReadRecord()
        {
            while (true)
            {
                var header = new byte[5];
                if (stream.ReadAtLeast(header, 5, throwOnEndOfStream: false) < 5)
                {
                    return null;
                }

                var data = new byte[BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3))];
                stream.ReadExactly(data);
                switch (header[0])
                {
                    case 20:
                        continue;
                    case 23:
                        var plaintext = _read!.Decrypt(header, data);
                        var end = Array.FindLastIndex(plaintext, static value => value != 0);
                        return (plaintext[end], plaintext[..end]);
                    default:
                        return (header[0], data);
                }
            }
        }

        private void WriteRecord(byte type, byte[] data) =>
            stream.Write(_write is null ? [type, 3, 3, .. Wire.Vector16(data)] : _write.Encrypt([.. data, type]));
    }

    private static byte[] Derive(byte[] secret, string label, byte[] context, int length = 32)
    {
        var fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, [0, (byte)length, (byte)fullLabel.Length, .. fullLabel, (byte)context.Length, .. context]);
    }

    private sealed class Direction(byte[] secret)
    {
        private readonly byte[] _key = Derive(secret, "key", [], 16);
        private readonly byte[] _iv = Derive(secret, "iv", [], 12);
        private byte _sequence;

        public byte[] Encrypt(byte[] plaintext)
        {
            byte[] header = [23, 3, 3, (byte)((plaintext.Length + 16) >> 8), (byte)(plaintext.Length + 16)];
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(_key, 16);
            aes.Encrypt(Nonce(), plaintext, ciphertext, tag, header);
            return [.. header, .. ciphertext, .. tag];
        }

        public byte[] Decrypt(byte[] header, byte[] data)
        {
            var plaintext = new byte[data.Length - 16];
            using var aes = new AesGcm(_key, 16);
            aes.Decrypt(Nonce(), data.AsSpan(..^16), data.AsSpan(^16..), plaintext, header);
            return plaintext;
        }

        private byte[] Nonce()
        {
            var nonce = (byte[])_iv.Clone();
            nonce[^1] ^= checked(_sequence++);
            return nonce;
        }
    }

    /// <summary>Connects to the server whatever the host.</summary>
    private sealed class LoopbackTransport(int port) : ITransport
    {
        public Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default) =>
            new TcpTransport().ConnectAsync(new DnsEndPoint("127.0.0.1", port), cancellationToken);
    }
}

internal static class Wire
{
    public static byte[] Vector16(byte[] data) => [(byte)(data.Length >> 8), (byte)data.Length, .. data];

    public static byte[] Vector24(byte[] data) => [(byte)(data.Length >> 16), (byte)(data.Length >> 8), (byte)data.Length, .. data];

    public static byte[] Handshake(byte type, byte[] body) => [type, .. Vector24(body)];

    public static byte[] Extension(ushort type, byte[] body) => [(byte)(type >> 8), (byte)type, .. Vector16(body)];
}

/// <summary>A ClientHello taken apart. <see cref="Message"/> ends where the hello does, without any ECH padding behind it.</summary>
internal sealed record Hello(byte[] Message, byte[] Random, byte[] SessionId, List<ushort> CipherSuites, List<(ushort Type, byte[] Body)> Extensions, int ExtensionsOffset)
{
    public string ServerName => Extension(0) is { } body ? Encoding.ASCII.GetString(body.AsSpan(5)) : "";

    public IEnumerable<ushort> Types => Extensions.Select(static extension => extension.Type);

    public byte[]? Extension(ushort type) => Extensions.Where(extension => extension.Type == type).Select(static extension => extension.Body).SingleOrDefault();

    /// <summary>Where the extension's body starts in the message.</summary>
    public int OffsetOf(ushort type) =>
        ExtensionsOffset + Extensions.TakeWhile(extension => extension.Type != type).Sum(static extension => 4 + extension.Body.Length) + 4;

    public List<(ushort Group, byte[] Key)> KeyShares()
    {
        var shares = new List<(ushort, byte[])>();
        for (var rest = Extension(51).AsSpan(2); !rest.IsEmpty;)
        {
            var length = BinaryPrimitives.ReadUInt16BigEndian(rest[2..]);
            shares.Add((BinaryPrimitives.ReadUInt16BigEndian(rest), rest.Slice(4, length).ToArray()));
            rest = rest[(4 + length)..];
        }

        return shares;
    }

    public static Hello Parse(byte[] message)
    {
        var offset = 4 + 2 + 32;
        var sessionId = message.AsSpan(offset + 1, message[offset]).ToArray();
        offset += 1 + sessionId.Length;
        var suites = message.AsSpan(offset + 2, BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset))).ToArray();
        offset += 2 + suites.Length + 2;
        var end = offset + 2 + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset));
        offset += 2;

        var start = offset;
        var extensions = new List<(ushort, byte[])>();
        while (offset < end)
        {
            var length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset + 2));
            extensions.Add((BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset)), message.AsSpan(offset + 4, length).ToArray()));
            offset += 4 + length;
        }

        return new Hello(message[..end], message[6..38], sessionId,
            [.. suites.Chunk(2).Select(static pair => BinaryPrimitives.ReadUInt16BigEndian(pair))], extensions, start);
    }
}

/// <summary>Trusts any issuer, but the certificate must be for the host; remembers whom it was asked about.</summary>
internal sealed class NameOnlyValidator : IServerCertificateValidator
{
    public List<string> Hosts { get; } = [];

    public void Validate(X509Certificate2Collection chain, string targetHost)
    {
        Hosts.Add(targetHost);
        if (!chain[0].MatchesHostname(targetHost))
        {
            throw new AuthenticationException($"The certificate is not for {targetHost}.");
        }
    }
}

internal sealed class FixedEchConfig(byte[] configList) : IEchConfigProvider
{
    public int Lookups { get; private set; }

    public ValueTask<ReadOnlyMemory<byte>> GetConfigListAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        Lookups++;
        return ValueTask.FromResult<ReadOnlyMemory<byte>>(configList);
    }
}
