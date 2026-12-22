using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Chameleon.Net.Quic;

/// <summary>What the handshake hands to the connection, in the order it happens.</summary>
internal interface IQuicTlsSink
{
    /// <summary>A handshake message to send in CRYPTO frames.</summary>
    void OnCryptoData(QuicEncryptionLevel level, ReadOnlySpan<byte> message);

    void OnSecrets(QuicEncryptionLevel level, QuicCipherSuite suite, byte[] clientSecret, byte[] serverSecret);
}

/// <summary>TLS 1.3 without its record layer, as QUIC uses it (RFC 9001 §4): the same BouncyCastle client, ClientHello encoder, certificate
/// validation and session tickets as over TCP.</summary>
/// <remarks>BouncyCastle has no QUIC mode, but it asks its <see cref="TlsCrypto"/> for a cipher whenever keys change, traffic secrets in
/// hand. <see cref="QuicTlsCrypto"/> answers with one that encrypts nothing: the secrets and the outgoing messages go to the
/// <see cref="IQuicTlsSink"/>, and incoming messages are offered as plaintext records.</remarks>
internal sealed class QuicTlsHandshake
{
    private const int RecordHeaderLength = 5;

    private const int MaxRecordPlaintext = 16384;

    /// <summary>A message is only offered once complete, and none is larger than this (BouncyCastle's own limit is lower).</summary>
    private const int MaxMessageLength = 128 * 1024;

    private readonly ChameleonTlsClientProtocol _protocol;
    private readonly QuicTlsClient _client;
    private readonly IQuicTlsSink _sink;
    private readonly List<byte>[] _incoming = [[], [], []];
    private QuicEncryptionLevel _receiveLevel;

    /// <param name="profile">The profile's QUIC ClientHello.</param>
    /// <param name="transportParameters">The body of the quic_transport_parameters extension.</param>
    public QuicTlsHandshake(
        TlsProfile profile,
        string serverName,
        byte[] transportParameters,
        IClientHelloEncoder encoder,
        IServerCertificateValidator certificateValidator,
        SecureRandom random,
        SessionTicket? resumption,
        Action<SessionTicket>? onTicket,
        ClientCertificateAnswer? clientCertificates,
        IQuicTlsSink sink)
    {
        if (!profile.Extensions.Any(static extension => extension is QuicTransportParametersExtension))
        {
            throw new ArgumentException("The HTTP/3 ClientHello lacks QuicTransportParametersExtension.", nameof(profile));
        }

        profile = profile with
        {
            Extensions =
            [
                .. profile.Extensions.Select(extension =>
                    extension is QuicTransportParametersExtension ? new RawExtension(extension.Type, transportParameters) : extension),
            ],
        };

        _sink = sink;
        _protocol = new ChameleonTlsClientProtocol(profile, encoder, resumption, onTicket);
        _client = new QuicTlsClient(new QuicTlsCrypto(random, this), profile, serverName, certificateValidator)
        {
            Resumption = resumption,
            ClientCertificates = clientCertificates,
        };
    }

    public bool IsComplete => _protocol.IsConnected && !_protocol.IsHandshaking;

    public string? ApplicationProtocol => _protocol.NegotiatedApplicationProtocol;

    public bool SessionResumed => _protocol.SessionResumed;

    /// <summary>The server's quic_transport_parameters; authentic only once <see cref="IsComplete"/>.</summary>
    public byte[]? PeerTransportParameters => _client.PeerTransportParameters;

    /// <summary>Produces the ClientHello.</summary>
    public void Start() => Run(() => _protocol.Connect(_client));

    /// <summary>Takes the next in-order bytes of a level's CRYPTO stream.</summary>
    /// <exception cref="QuicTransportException">CRYPTO_ERROR with the TLS alert.</exception>
    public void Receive(QuicEncryptionLevel level, ReadOnlySpan<byte> data)
    {
        if (level < _receiveLevel && !data.IsEmpty)
        {
            throw Alert(AlertDescription.unexpected_message, "Handshake data at an encryption level that is over.");
        }

        var incoming = _incoming[(int)level];
        incoming.AddRange(data);
        while (incoming.Count >= 4)
        {
            // Data for a level may arrive before the messages of the one below it are in.
            var length = 4 + ((incoming[1] << 16) | (incoming[2] << 8) | incoming[3]);
            if (length > MaxMessageLength)
            {
                throw Alert(AlertDescription.decode_error, "Handshake message too long.");
            }

            if (incoming.Count < length)
            {
                break;
            }

            RequireAllowed(level, incoming[0]);
            var message = incoming.GetRange(0, length).ToArray();
            incoming.RemoveRange(0, length);
            Offer(message);
        }
    }

    private void Offer(byte[] message) => Run(() =>
    {
        for (var offset = 0; offset < message.Length; offset += MaxRecordPlaintext)
        {
            var length = Math.Min(MaxRecordPlaintext, message.Length - offset);
            byte[] record =
            [
                (byte)ContentType.handshake, 3, 3, (byte)(length >> 8), (byte)length, .. message.AsSpan(offset, length),
            ];
            _protocol.OfferInput(record);
        }
    });

    private void Run(Action step)
    {
        try
        {
            step();
            DrainOutput();
        }
        catch (TlsFatalAlert alert)
        {
            throw Alert(alert.AlertDescription, $"The TLS handshake failed: {alert.InnerException?.Message ?? alert.Message}", alert);
        }
        catch (IOException exception)
        {
            throw Alert(AlertDescription.internal_error, $"The TLS handshake failed: {exception.Message}", exception);
        }
    }

    /// <summary>Records written before there are keys: the ClientHello. Later ones went to the sink already and left empty records.</summary>
    private void DrainOutput()
    {
        var output = new byte[_protocol.GetAvailableOutputBytes()];
        _protocol.ReadOutput(output, 0, output.Length);
        for (var offset = 0; offset + RecordHeaderLength <= output.Length;)
        {
            var length = (output[offset + 3] << 8) | output[offset + 4];
            if (output[offset] == ContentType.handshake && length > 0)
            {
                _sink.OnCryptoData(QuicEncryptionLevel.Initial, output.AsSpan(offset + RecordHeaderLength, length));
            }

            offset += RecordHeaderLength + length;
        }
    }

    /// <summary>BouncyCastle checks the order of messages but doesn't know which packets they came in.</summary>
    private static void RequireAllowed(QuicEncryptionLevel level, byte type)
    {
        var allowed = level switch
        {
            QuicEncryptionLevel.Initial => type == HandshakeType.server_hello,
            QuicEncryptionLevel.Handshake => type is (byte)HandshakeType.encrypted_extensions or (byte)HandshakeType.certificate_request
                or (byte)HandshakeType.certificate or (byte)HandshakeType.compressed_certificate or (byte)HandshakeType.certificate_verify
                or (byte)HandshakeType.finished,
            // Not KeyUpdate: QUIC has its own (RFC 9001 §6).
            _ => type == HandshakeType.new_session_ticket,
        };
        if (!allowed)
        {
            throw Alert(AlertDescription.unexpected_message, $"Unexpected handshake message {type}.");
        }
    }

    private void OnKeys(SecurityParameters security)
    {
        // First for the handshake, then for application data.
        var level = _receiveLevel == QuicEncryptionLevel.Initial ? QuicEncryptionLevel.Handshake : QuicEncryptionLevel.Application;
        if (_incoming[(int)_receiveLevel].Count > 0)
        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message, "Handshake data left over at a key change.");
        }

        _receiveLevel = level;
        var suite = (QuicCipherSuite)security.CipherSuite;
        if (!Enum.IsDefined(suite))
        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure, $"Cipher suite 0x{security.CipherSuite:x4} is not supported over QUIC.");
        }

        _sink.OnSecrets(level, suite, Copy(security.TrafficSecretClient), Copy(security.TrafficSecretServer));

        // Extracting a secret destroys it, and BouncyCastle still needs these.
        byte[] Copy(TlsSecret secret) => _client.Crypto.AdoptSecret(secret).Extract();
    }

    private static QuicTransportException Alert(short description, string message, Exception? inner = null) =>
        new(QuicErrorCode.CryptoError + description, message, inner);

    private sealed class QuicTlsClient(TlsCrypto crypto, TlsProfile profile, string serverName, IServerCertificateValidator certificateValidator)
        : ProfileTlsClient(crypto, profile, serverName, certificateValidator)
    {
        private const int TransportParametersExtension = 57;

        public byte[]? PeerTransportParameters { get; private set; }

        /// <summary>RFC 9001 §8.4: no legacy session ID, no ChangeCipherSpec.</summary>
        public override bool ShouldUseCompatibilityMode() => false;

        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        public override void ProcessServerExtensions(IDictionary<int, byte[]> serverExtensions)
        {
            base.ProcessServerExtensions(serverExtensions);
            PeerTransportParameters = serverExtensions.TryGetValue(TransportParametersExtension, out var parameters)
                ? parameters
                : throw new TlsFatalAlert(AlertDescription.missing_extension, "The server sent no QUIC transport parameters.");
        }
    }

    private sealed class QuicTlsCrypto(SecureRandom random, QuicTlsHandshake owner) : BcTlsCrypto(random)
    {
        public override TlsCipher CreateCipher(TlsCryptoParameters cryptoParams, int encryptionAlgorithm, int macAlgorithm)
        {
            owner.OnKeys(cryptoParams.SecurityParameters);
            return new PassThroughCipher(owner._sink, owner._receiveLevel);
        }
    }

    /// <summary>Stands where BouncyCastle expects a record cipher.</summary>
    private sealed class PassThroughCipher(IQuicTlsSink sink, QuicEncryptionLevel level) : TlsCipher
    {
        /// <summary>Records keep their real content type.</summary>
        public bool UsesOpaqueRecordType => false;

        public int GetCiphertextDecodeLimit(int plaintextLimit) => plaintextLimit;

        public int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit) => plaintextLength;

        public int GetPlaintextLimit(int ciphertextLimit) => ciphertextLimit;

        public TlsEncodeResult EncodePlaintext(
            long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int offset, int len) =>
            EncodePlaintext(seqNo, contentType, recordVersion, headerAllocation, plaintext.AsSpan(offset, len));

        public TlsEncodeResult EncodePlaintext(
            long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, ReadOnlySpan<byte> plaintext)
        {
            // Alerts become CONNECTION_CLOSE codes, through the exception that comes with them.
            if (contentType == ContentType.handshake)
            {
                sink.OnCryptoData(level, plaintext);
            }

            return new TlsEncodeResult(new byte[headerAllocation], 0, headerAllocation, contentType);
        }

        public TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int offset, int len) =>
            new(ciphertext, offset, len, recordType);

        public void RekeyDecoder() => throw new TlsFatalAlert(AlertDescription.unexpected_message);

        public void RekeyEncoder() => throw new TlsFatalAlert(AlertDescription.internal_error);
    }
}
