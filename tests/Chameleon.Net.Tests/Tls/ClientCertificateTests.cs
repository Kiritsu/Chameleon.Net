using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Chameleon.Net.Fingerprints;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Chameleon.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using TlsCertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Chameleon.Net.Tests.Tls;

/// <summary>Mutual TLS against the OS TLS stack through Kestrel, and against made-up certificate requests.</summary>
public sealed class ClientCertificateTests : IDisposable
{
    private readonly X509Certificate2 _serverCertificate = TestCertificates.SelfSigned();
    private readonly TestAuthority _authority = new();

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _serverCertificate.Dispose();
        _authority.Dispose();
    }

    [Theory]
    [InlineData("rsa", SslProtocols.Tls12)]
    [InlineData("rsa", SslProtocols.Tls13)]
    [InlineData("P-256", SslProtocols.Tls12)]
    [InlineData("P-256", SslProtocols.Tls13)]
    [InlineData("P-384", SslProtocols.Tls12)]
    [InlineData("P-384", SslProtocols.Tls13)]
    public async Task TheServerReceivesTheCertificateAndAProofOfItsKey(string keyType, SslProtocols version)
    {
        using var certificate = Issue("CN=client", keyType);
        await using var server = await StartAsync(version);

        Assert.Equal($"{certificate.Thumbprint} {version}", await GetAsync(server, Options(certificate)));
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public async Task AServerThatRequiresACertificateRejectsAClientWithoutOne(SslProtocols version)
    {
        await using var server = await StartAsync(version);

        await Assert.ThrowsAsync<HttpRequestException>(() => GetAsync(server, Options()));
    }

    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public async Task AServerThatOnlyAsksForACertificateAcceptsAClientWithoutOne(SslProtocols version)
    {
        await using var server = await StartAsync(version, ClientCertificateMode.AllowCertificate);

        Assert.Equal($"none {version}", await GetAsync(server, Options()));
    }

    [Fact]
    public async Task WebSocketsPresentTheCertificateToo()
    {
        using var certificate = Issue("CN=client");
        await using var server = await StartAsync();
        var uri = new Uri($"wss://127.0.0.1:{server.Url("/").Port}/ws");

        using var socket = await new ChameleonWebSocketConnector(Options(certificate))
            .ConnectAsync(uri, BuiltInProfiles.OkHttp4Android13, cancellationToken: CancellationToken);

        var buffer = new byte[256];
        var received = await socket.ReceiveAsync(buffer, CancellationToken);
        Assert.Equal(certificate.Thumbprint, System.Text.Encoding.ASCII.GetString(buffer, 0, received.Count));
    }

    [Fact]
    public async Task IntermediateCertificatesAreSentAlong()
    {
        using var intermediate = _authority.Intermediate("CN=Intermediate");
        using var publicIntermediate = X509CertificateLoader.LoadCertificate(intermediate.Certificate.RawData);
        using var certificate = intermediate.Issue("CN=client", TestAuthority.ClientAuthentication);
        var received = new ConcurrentQueue<string>();
        await using var server = await StartAsync(validate: chain =>
        {
            foreach (var extra in chain!.ChainPolicy.ExtraStore)
            {
                received.Enqueue(extra.Subject);
            }
        });

        await GetAsync(server, Options(certificate, publicIntermediate));

        Assert.Contains("CN=Intermediate", received);
        Assert.DoesNotContain("CN=Test CA", received);
    }

    [Fact]
    public async Task TheSelectorSeesTheTargetAndItsAnswerIsUsed()
    {
        using var configured = Issue("CN=configured");
        using var selected = Issue("CN=selected");
        await using var server = await StartAsync(mode: ClientCertificateMode.AllowCertificate);
        var requests = new ConcurrentQueue<(string Host, int Port)>();
        X509Certificate2? answer = selected;
        var options = Options(configured);
        options.ClientCertificateSelector = request =>
        {
            requests.Enqueue((request.Host, request.Port));
            return answer;
        };

        Assert.StartsWith(selected.Thumbprint, await GetAsync(server, options), StringComparison.Ordinal);
        answer = null;
        // Had the session been resumed, the server would still see the first certificate.
        Assert.StartsWith("none", await GetAsync(server, options), StringComparison.Ordinal);

        Assert.Equal(Enumerable.Repeat(("127.0.0.1", server.Url("/").Port), 2), requests);
    }

    [Fact]
    public async Task ASelectorFailureFailsTheHandshakeWithItsReason()
    {
        await using var server = await StartAsync();
        using var publicOnly = X509CertificateLoader.LoadCertificate(_serverCertificate.RawData);
        var options = Options();

        options.ClientCertificateSelector = _ => publicOnly;
        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => GetAsync(server, options));
        Assert.Equal(HttpRequestError.SecureConnectionError, exception.HttpRequestError);
        Assert.Contains("has no private key", exception.InnerException!.Message, StringComparison.Ordinal);

        options.ClientCertificateSelector = static _ => throw new InvalidOperationException("no smart card");
        exception = await Assert.ThrowsAsync<HttpRequestException>(() => GetAsync(server, options));
        Assert.Contains("no smart card", exception.InnerException!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CertificatesWithoutAnyPrivateKeyAreRejectedUpFront()
    {
        using var publicOnly = X509CertificateLoader.LoadCertificate(_serverCertificate.RawData);

        Assert.Throws<ArgumentException>(() => new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, Options(publicOnly)));
        Assert.Throws<ArgumentException>(() => new ChameleonWebSocketConnector(Options(publicOnly)));
    }

    /// <summary>A resumed session keeps the identity of the first connection, so it must only come from the same certificate.</summary>
    [Fact]
    public async Task SessionsAreOnlyResumedWithTheSameCertificate()
    {
        using var alice = Issue("CN=alice");
        using var bob = Issue("CN=bob");
        await using var server = await StartAsync(mode: ClientCertificateMode.AllowCertificate);
        var logs = new CapturingLoggerProvider();
        using var loggerFactory = LoggerFactory.Create(builder => builder.AddProvider(logs).SetMinimumLevel(LogLevel.Debug));
        var cache = new TlsSessionCache();

        string[] identities = [await IdentityAsync(alice), await IdentityAsync(bob), await IdentityAsync(null), await IdentityAsync(alice), await IdentityAsync(bob)];

        Assert.Equal([alice.Thumbprint, bob.Thumbprint, "none", alice.Thumbprint, bob.Thumbprint], identities);
        // The last two may resume, but Kestrel issues tickets for sessions with a client certificate without taking them back.
        Assert.Equal(["False", "False", "False"],
            logs.Messages.Where(static m => m.StartsWith("Connected to", StringComparison.Ordinal)).Select(static m => m[(m.LastIndexOf(' ') + 1)..]).Take(3));

        async Task<string> IdentityAsync(X509Certificate2? certificate)
        {
            var options = certificate is null ? Options() : Options(certificate);
            options.TlsSessionCache = cache;
            options.LoggerFactory = loggerFactory;
            return (await GetAsync(server, options)).Split(' ')[0];
        }
    }

    /// <summary>Whatever the server would make of it, a ticket is only offered with the certificate it was issued to.</summary>
    [Fact]
    public async Task TicketsAreOnlyOfferedWithTheSameCertificate()
    {
        const ushort preSharedKey = 41;
        using var alice = Issue("CN=alice");
        using var bob = Issue("CN=bob");
        await using var server = await StartAsync(mode: ClientCertificateMode.AllowCertificate);
        var validator = new TrustAnyCertificate();
        var cache = new TlsSessionCache();
        ClientCertificateSelector selector = _ => alice;
        await GetWithSharedCacheAsync(Options(alice));
        await GetWithSharedCacheAsync(new ChameleonOptions { ClientCertificateSelector = selector });

        Assert.False(await OffersTicketAsync(Options(bob)));
        Assert.False(await OffersTicketAsync(Options(alice, bob)));
        Assert.False(await OffersTicketAsync(Options()));
        // It may choose otherwise next time, which only a full handshake lets it do.
        Assert.False(await OffersTicketAsync(new ChameleonOptions { ClientCertificateSelector = selector }));
        Assert.True(await OffersTicketAsync(Options(alice)));

        async Task GetWithSharedCacheAsync(ChameleonOptions options)
        {
            options.CertificateValidator = validator;
            options.TlsSessionCache = cache;
            await GetAsync(server, options);
        }

        async Task<bool> OffersTicketAsync(ChameleonOptions options)
        {
            var random = new SecureRandom();
            var factory = new BouncyCastleTlsConnectionFactory(new ProfileTlsClientFactory(), new ClientHelloEncoder(random), validator, random)
            {
                SessionCache = cache,
                ClientCertificates = ClientCertificateSource.From(options),
            };
            var hello = await ClientHelloCapture.CaptureAsync(factory, BuiltInProfiles.OkHttp4Android13.SessionTls(), "127.0.0.1", server.Url("/").Port);
            return ClientHelloParser.Parse(hello).ExtensionTypes.Contains(preSharedKey);
        }
    }

    /// <summary>The proxy asks for a certificate as well, and must not learn who the client is.</summary>
    [Fact]
    public async Task AnHttpsProxyIsNotGivenTheCertificate()
    {
        using var certificate = Issue("CN=client");
        await using var server = await StartAsync();
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: _serverCertificate) { AsksForClientCertificate = true };
        var options = Options(certificate);
        options.Proxy = new FixedProxy(proxy.Uri());

        Assert.StartsWith(certificate.Thumbprint, await GetAsync(server, options), StringComparison.Ordinal);

        Assert.Equal([null], proxy.ClientCertificates);
    }

    [Theory]
    [InlineData("rsa", true, new[] { 0x0401, 0x0804, 0x0403 }, 0x0804)]
    [InlineData("rsa", true, new[] { 0x0401, 0x0805 }, 0x0805)]
    [InlineData("rsa", true, new[] { 0x0401, 0x0403 }, null)] // PKCS #1 v1.5 isn't allowed in TLS 1.3.
    [InlineData("rsa", false, new[] { 0x0401, 0x0403 }, 0x0401)]
    [InlineData("rsa", false, new[] { 0x0501, 0x0804 }, 0x0804)]
    [InlineData("rsa", false, new[] { 0x0201 }, null)] // SHA-1.
    [InlineData("rsa1024", true, new[] { 0x0806 }, null)] // Too small for PSS with SHA-512.
    [InlineData("P-256", true, new[] { 0x0503, 0x0403 }, 0x0403)]
    [InlineData("P-256", true, new[] { 0x0503, 0x0804 }, null)] // TLS 1.3 ties each scheme to a curve, TLS 1.2 doesn't.
    [InlineData("P-256", false, new[] { 0x0503, 0x0804 }, 0x0503)]
    [InlineData("P-384", true, new[] { 0x0403, 0x0503 }, 0x0503)]
    [InlineData("P-521", true, new[] { 0x0403, 0x0603 }, 0x0603)]
    public void SignsWithASchemeTheServerAskedFor(string keyType, bool tls13, int[] offered, int? expected)
    {
        using var certificate = Issue("CN=client", keyType);

        var credentials = (TlsCredentialedSigner?)Select(Options(certificate), Request(tls13, offered));

        var algorithm = credentials?.SignatureAndHashAlgorithm;
        Assert.Equal(expected, algorithm is null ? null : (algorithm.Hash << 8) + algorithm.Signature);
        if (credentials is null)
        {
            return;
        }

        var hashName = (expected >> 8, expected & 0xFF) switch
        {
            (4, _) or (8, 4) => HashAlgorithmName.SHA256,
            (5, _) or (8, 5) => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        };
        var hash = CryptographicOperations.HashData(hashName, [1, 2, 3]);
        var signature = credentials.GenerateRawSignature(hash);
        using var rsa = certificate.GetRSAPublicKey();
        using var ecdsa = certificate.GetECDsaPublicKey();
        Assert.True(rsa?.VerifyHash(hash, signature, hashName, expected >> 8 == 8 ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1)
            ?? ecdsa!.VerifyHash(hash, signature, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public void TheFirstCertificateForClientAuthenticationFromAnAcceptableIssuerIsChosen()
    {
        using var other = new TestAuthority("CN=Other CA");
        using var intermediate = other.Intermediate("CN=Other Intermediate");
        using var forServers = _authority.Issue("CN=server", TestAuthority.ServerAuthentication);
        using var forNotaries = _authority.Issue("CN=notary", null, keyUsage: X509KeyUsageFlags.NonRepudiation);
        using var first = Issue("CN=first");
        using var second = intermediate.Issue("CN=second", null);
        using var publicIntermediate = X509CertificateLoader.LoadCertificate(intermediate.Certificate.RawData);
        var options = Options(forServers, forNotaries, first, second, publicIntermediate);

        Assert.Equal(first.RawData, Leaf(Request(true, [0x0403])));
        Assert.Equal(first.RawData, Leaf(Request(true, [0x0403], _authority.Certificate)));
        Assert.Equal(second.RawData, Leaf(Request(true, [0x0403], intermediate.Certificate)));
        Assert.Equal(second.RawData, Leaf(Request(true, [0x0403], other.Certificate))); // Through the intermediate.
        Assert.Null(Leaf(Request(true, [0x0403], _serverCertificate)));

        byte[]? Leaf(TlsCertificateRequest request) => Select(options, request)?.Certificate.GetCertificateAt(0).GetEncoded();
    }

    [Fact]
    public void TheSelectorSeesTheAcceptableIssuers()
    {
        IReadOnlyList<X500DistinguishedName>? issuers = null;
        var options = Options();
        options.ClientCertificateSelector = request =>
        {
            issuers = request.AcceptableIssuers;
            return null;
        };

        Assert.Null(Select(options, Request(true, [0x0403], _authority.Certificate)));
        Assert.Equal(_authority.Certificate.SubjectName.RawData, Assert.Single(issuers!).RawData);
        Assert.Null(Select(options, Request(false, [0x0403])));
        Assert.Empty(issuers!);
    }

    /// <summary>The key of an OS store or HSM can't be exported; the tests' certificates must be like that for the handshakes to prove anything.</summary>
    [Fact]
    public void TheTestKeysAreNotExportable()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Only Windows enforces it.");
        using var certificate = Issue("CN=client", "rsa");
        using var key = certificate.GetRSAPrivateKey()!;

        Assert.ThrowsAny<CryptographicException>(() => key.ExportParameters(includePrivateParameters: true));
    }

    [Fact]
    public async Task TheClientHelloDoesNotChange()
    {
        using var certificate = Issue("CN=client");
        var with = await HelloAsync(ClientCertificateSource.From(Options(certificate)));
        var without = await HelloAsync(null);

        Assert.Equal(without.Length, with.Length);
        Assert.Equivalent(ClientHelloParser.Parse(without), ClientHelloParser.Parse(with), strict: true);

        static Task<byte[]> HelloAsync(ClientCertificateSource? source)
        {
            var random = new SecureRandom();
            var factory = new BouncyCastleTlsConnectionFactory(new ProfileTlsClientFactory(), new ClientHelloEncoder(random), new TrustAnyCertificate(), random)
            {
                ClientCertificates = source,
            };
            return ClientHelloCapture.CaptureAsync(factory, BuiltInProfiles.OkHttp4Android13.Tls, "example.com", 443);
        }
    }

    /// <summary>BoringSSL servers that negotiate ALPS read the client's EncryptedExtensions before its Certificate.</summary>
    [Fact]
    public async Task ClientEncryptedExtensionsPrecedeTheCertificate()
    {
        using var certificate = Issue("CN=client");
        var profile = BuiltInProfiles.Chromium152Windows.Tls;
        var alps = profile.Extensions.OfType<ApplicationSettingsExtension>().Single();
        var random = new SecureRandom();
        var toServer = new Pipe();
        var toClient = new Pipe();
        var server = new RecordingServerProtocol(toServer.Reader.AsStream(), toClient.Writer.AsStream());
        var accepting = Task.Run(() => server.Accept(new AlpsServer(new BcTlsCrypto(random), alps.Type)), CancellationToken);

        var client = new ProfileTlsClient(new BcTlsCrypto(random), profile, "example.com", new TrustAnyCertificate())
        {
            ClientCertificates = ClientCertificateSource.From(Options(certificate))!.ForConnection("example.com", 443),
        };
        var protocol = new ChameleonTlsClientProtocol(new DuplexStream(toClient.Reader.AsStream(), toServer.Writer.AsStream()), profile, new ClientHelloEncoder(random));
        await Task.Run(() => protocol.Connect(client), CancellationToken).WaitAsync(TimeSpan.FromSeconds(30), CancellationToken);
        await accepting.WaitAsync(TimeSpan.FromSeconds(30), CancellationToken);

        Assert.Equal([HandshakeType.encrypted_extensions, HandshakeType.certificate, HandshakeType.certificate_verify, HandshakeType.finished], server.Received);
    }

    private X509Certificate2 Issue(string name, string keyType = "P-256")
    {
        using AsymmetricAlgorithm key = keyType switch
        {
            "rsa" => RSA.Create(2048),
            "rsa1024" => RSA.Create(1024),
            "P-384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            "P-521" => ECDsa.Create(ECCurve.NamedCurves.nistP521),
            _ => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        };
        return _authority.Issue(name, TestAuthority.ClientAuthentication, key);
    }

    private static ChameleonOptions Options(params X509Certificate2[] certificates) => new()
    {
        CertificateValidator = new TrustAnyCertificate(),
        ClientCertificates = [.. certificates],
    };

    private static TlsCredentials? Select(ChameleonOptions options, TlsCertificateRequest request) =>
        ClientCertificateSource.From(options)!.Select(request, "example.com", 443, new BcTlsCrypto(new SecureRandom()));

    private static TlsCertificateRequest Request(bool tls13, int[] schemes, params X509Certificate2[] issuers)
    {
        var algorithms = schemes.Select(static scheme => new SignatureAndHashAlgorithm((short)(scheme >> 8), (short)(scheme & 0xFF))).ToList();
        var names = issuers.Length == 0 ? null : issuers.Select(static issuer => X509Name.GetInstance(issuer.SubjectName.RawData)).ToList();
        return tls13
            ? new TlsCertificateRequest([], algorithms, null, names)
            : new TlsCertificateRequest([ClientCertificateType.rsa_sign, ClientCertificateType.ecdsa_sign], algorithms, names);
    }

    /// <summary>Answers with the client certificate's thumbprint (or "none") and the TLS version.</summary>
    private Task<KestrelHttp2Server> StartAsync(
        SslProtocols version = SslProtocols.Tls13, ClientCertificateMode mode = ClientCertificateMode.RequireCertificate, Action<X509Chain?>? validate = null) =>
        KestrelHttp2Server.StartAsync(static app =>
        {
            app.UseWebSockets();
            app.MapGet("/", static (HttpContext context) =>
                $"{context.Connection.ClientCertificate?.Thumbprint ?? "none"} {context.Features.Get<Microsoft.AspNetCore.Connections.Features.ITlsHandshakeFeature>()!.Protocol}");
            app.Map("/ws", static async (HttpContext context) =>
            {
                using var socket = await context.WebSockets.AcceptWebSocketAsync();
                await socket.SendAsync(System.Text.Encoding.ASCII.GetBytes(context.Connection.ClientCertificate!.Thumbprint), WebSocketMessageType.Text, true, context.RequestAborted);
                await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, context.RequestAborted);
            });
        }, certificate: _serverCertificate, configureTls: tls =>
        {
            tls.SslProtocols = version;
            tls.ClientCertificateMode = mode;
            tls.ClientCertificateValidation = (_, chain, _) =>
            {
                validate?.Invoke(chain);
                return true;
            };
        });

    /// <summary>A new handler each time, so that every request opens a connection.</summary>
    private static async Task<string> GetAsync(KestrelHttp2Server server, ChameleonOptions options)
    {
        using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, options));
        return await client.GetStringAsync(server.Url("/"), CancellationToken);
    }

    private sealed class AlpsServer(TlsCrypto crypto, int alpsType) : DefaultTlsServer(crypto)
    {
        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        protected override int[] GetSupportedCipherSuites() => [CipherSuite.TLS_AES_128_GCM_SHA256];

        public override TlsCredentials GetCredentials()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var certificate = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=example.com", key, HashAlgorithmName.SHA256)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            return new BcDefaultTlsCredentialedSigner(
                new TlsCryptoParameters(m_context),
                (BcTlsCrypto)Crypto,
                PrivateKeyFactory.CreateKey(key.ExportPkcs8PrivateKey()),
                new Certificate([], [new CertificateEntry(Crypto.CreateCertificate(certificate.RawData), null)]),
                new SignatureAndHashAlgorithm(Org.BouncyCastle.Tls.HashAlgorithm.sha256, Org.BouncyCastle.Tls.SignatureAlgorithm.ecdsa));
        }

        public override IDictionary<int, byte[]> GetServerExtensions()
        {
            var extensions = base.GetServerExtensions() ?? new Dictionary<int, byte[]>();
            extensions[alpsType] = [];
            return extensions;
        }

        public override TlsCertificateRequest GetCertificateRequest() => Request(tls13: true, [0x0403]);

        public override void NotifyClientCertificate(Certificate clientCertificate) => Assert.False(clientCertificate.IsEmpty);
    }

    /// <summary>Skips the client's EncryptedExtensions, which BouncyCastle doesn't know. Its Finished and CertificateVerify checks still cover it.</summary>
    private sealed class RecordingServerProtocol(Stream input, Stream output) : TlsServerProtocol(input, output)
    {
        public List<short> Received { get; } = [];

        protected override void Handle13HandshakeMessage(short type, HandshakeMessageInput buf)
        {
            Received.Add(type);
            if (type == HandshakeType.encrypted_extensions)
            {
                buf.ReadExactly(new byte[buf.Length - buf.Position]);
                return;
            }

            base.Handle13HandshakeMessage(type, buf);
        }
    }

    private sealed class DuplexStream(Stream input, Stream output) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);

        public override void Flush() => output.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
