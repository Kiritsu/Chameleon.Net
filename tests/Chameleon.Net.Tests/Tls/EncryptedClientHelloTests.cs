using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Chameleon.Net.Fingerprints;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;

namespace Chameleon.Net.Tests.Tls;

/// <summary>Real ECH against a loopback server that decrypts it. No network.</summary>
public sealed class EncryptedClientHelloTests
{
    private const string Host = "secret.example";
    private const string PublicName = "public.example";
    private const int EchRequired = 121;

    private static readonly int[] GreasePayloadLengths = [144, 176, 208, 240];

    private readonly NameOnlyValidator _validator = new();

    public static TheoryData<string> Profiles => ["chrome", "firefox"];

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AcceptedEchConnectsToTheInnerNameAndShowsOnlyThePublicOne(string name)
    {
        await using var server = new EchTestServer(new EchKey(PublicName));

        var (response, connection) = await GetAsync(Factory(server.Key!.ConfigList), server.Transport, Profile(name));

        Assert.Equal(Host, response);
        Assert.True(connection.EncryptedClientHelloAccepted);
        Assert.Equal([Host], _validator.Hosts);
        var seen = await ClosedAsync(server, 1);
        Assert.Equal(PublicName, seen.Outer[0].ServerName);
        Assert.Equal(Host, seen.Inner[0].ServerName);
        Assert.NotEqual(seen.Outer[0].Random, seen.Inner[0].Random);
        Assert.False(Contains(seen.Outer[0].Message, Host));
    }

    /// <summary>What the network sees must be the profile's fingerprint, and what the server decrypts must be the browser's inner hello.</summary>
    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task HellosAreShapedLikeTheBrowsers(string name)
    {
        await using var server = new EchTestServer(new EchKey(PublicName, maximumNameLength: 100));
        var profile = Profile(name);
        await GetAsync(Factory(server.Key!.ConfigList), server.Transport, profile);
        await GetAsync(Factory(configList: null), server.Transport, profile);
        var real = await ClosedAsync(server, 1);
        var grease = (await ClosedAsync(server, 2)).Outer[0];
        var outer = real.Outer[0];
        var inner = real.Inner[0];

        Assert.Equal(Fingerprint(grease), Fingerprint(outer));
        Assert.Equal(grease.Extensions.Count, outer.Extensions.Count);
        Assert.Equal(grease.Extension(0xFE0D)!.AsSpan(0, 3).ToArray(), outer.Extension(0xFE0D)!.AsSpan(0, 3).ToArray());

        // 32-byte steps, the name hidden up to the config's maximum.
        var (references, length) = real.Encoded[0];
        Assert.Equal(0, length % 32);
        Assert.Equal(outer.Extension(0xFE0D)!.Length, 1 + 4 + 1 + 2 + 32 + 2 + length + 16);

        // No TLS 1.2 in the inner hello, and everything shared left to the outer one.
        ushort[] tls12Only = [11, 23, 35, 65281];
        Assert.DoesNotContain(inner.Types, tls12Only.Contains);
        Assert.Equal(outer.Types.Where(type => !tls12Only.Contains(type) && type is not (0 or 43 or 0xFE0D)), references);
        var separate = inner.Types.Take(3).ToList();
        Assert.Equal([0, 43, 0xFE0D], separate.Order().ToList());
        if (name == "chrome")
        {
            // BoringSSL: the shuffled order, GREASE versions and only the TLS 1.3 suites.
            Assert.Equal(outer.Types.Where(separate.Contains), separate);
            Assert.Equal(outer.CipherSuites.Take(4), inner.CipherSuites);
            Assert.Equal([4, .. outer.Extension(43)!.AsSpan(1, 4)], inner.Extension(43));
        }
        else
        {
            // NSS: ECH first, and the full suite list.
            Assert.Equal([0xFE0D, 0, 43], separate);
            Assert.Equal(outer.CipherSuites, inner.CipherSuites);
            Assert.Equal([2, 3, 4], inner.Extension(43));
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task HelloRetryRequestKeepsEch(string name)
    {
        await using var server = new EchTestServer(new EchKey(PublicName)) { RequestRetry = true };

        var (response, connection) = await GetAsync(Factory(server.Key!.ConfigList), server.Transport, Profile(name));

        Assert.Equal(Host, response);
        Assert.True(connection.EncryptedClientHelloAccepted);
        var seen = await ClosedAsync(server, 1);
        Assert.Equal(2, seen.Inner.Count);
        Assert.Equal(seen.Inner[0].Random, seen.Inner[1].Random);
        Assert.Equal(seen.Outer[0].Random, seen.Outer[1].Random);
        Assert.Equal(seen.Outer[0].Types, seen.Outer[1].Types);
        Assert.All(seen.Outer, static hello => Assert.Equal(PublicName, hello.ServerName));
    }

    [Fact]
    public async Task ServerThatTakesBackItsAcceptanceIsRefused()
    {
        await using var server = new EchTestServer(new EchKey(PublicName)) { RequestRetry = true, ForgetConfirmation = true };

        var refusal = await Assert.ThrowsAsync<TlsFatalAlert>(() => GetAsync(Factory(server.Key!.ConfigList), server.Transport, Profile("chrome")));

        Assert.Equal(AlertDescription.illegal_parameter, refusal.AlertDescription);
        Assert.Null((await ClosedAsync(server, 1)).ApplicationData);
        Assert.Single(server.Connections);
    }

    [Theory]
    [InlineData("chrome", false)]
    [InlineData("firefox", false)]
    [InlineData("chrome", true)]
    [InlineData("firefox", true)]
    public async Task RejectionIsRetriedOnceWithTheServersConfig(string name, bool helloRetry)
    {
        await using var server = new EchTestServer(new EchKey(PublicName)) { RequestRetry = helloRetry };
        var outdated = new EchKey(PublicName);

        var (response, connection) = await GetAsync(Factory(outdated.ConfigList), server.Transport, Profile(name));

        Assert.Equal(Host, response);
        Assert.True(connection.EncryptedClientHelloAccepted);
        Assert.Equal([PublicName, Host], _validator.Hosts);
        var rejected = await ClosedAsync(server, 1);
        Assert.Equal(EchRequired, rejected.Alert);
        Assert.Null(rejected.ApplicationData);
        Assert.Empty(rejected.Inner);
        if (helloRetry)
        {
            Assert.Equal(rejected.Outer[0].Extension(0xFE0D), rejected.Outer[1].Extension(0xFE0D));
        }

        Assert.NotEmpty((await ClosedAsync(server, 2)).Inner);
        Assert.Equal(2, server.Connections.Count);
        Assert.DoesNotContain(server.Connections.SelectMany(static seen => seen.Outer), static hello => Contains(hello.Message, Host));
    }

    [Fact]
    public async Task SecondRejectionFailsTheConnection()
    {
        // Its retry configs are for a key it doesn't have.
        await using var server = new EchTestServer(new EchKey(PublicName)) { RetryConfigs = new EchKey(PublicName).ConfigList };

        await Assert.ThrowsAsync<EncryptedClientHelloException>(
            () => GetAsync(Factory(new EchKey(PublicName).ConfigList), server.Transport, Profile("chrome")));

        await ClosedAsync(server, 2);
        Assert.Equal(2, server.Connections.Count);
        Assert.DoesNotContain(server.Connections.SelectMany(static seen => seen.Outer), static hello => Contains(hello.Message, Host));
    }

    /// <summary>Someone on the path who can't prove to be the public name must not get the host name out of the client.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnauthenticatedRejectionNeverRevealsTheHost(bool hangUp)
    {
        await using var server = new EchTestServer(key: null) { CertificateName = "attacker.example", HangUp = hangUp };

        await Assert.ThrowsAnyAsync<IOException>(() => GetAsync(Factory(new EchKey(PublicName).ConfigList), server.Transport, Profile("chrome")));

        var seen = await ClosedAsync(server, 1);
        Assert.Single(server.Connections);
        Assert.False(Contains(Assert.Single(seen.Outer).Message, Host));
        Assert.Null(seen.ApplicationData);
    }

    /// <summary>A server that doesn't know ECH but is the public name turns it off; TLS 1.2 is always a rejection.</summary>
    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public async Task ServerWithoutEchTurnsItOffOnceAuthenticated(SslProtocols protocol)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var publicCertificate = EchTestServer.Certificate(PublicName);
        using var hostCertificate = EchTestServer.Certificate(Host);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var names = new List<string?>();
        var serving = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                using var client = await listener.AcceptTcpClientAsync(cancellationToken);
                await using var tls = new SslStream(client.GetStream());
                try
                {
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        EnabledSslProtocols = protocol,
                        ServerCertificateSelectionCallback = (_, name) =>
                        {
                            names.Add(name);
                            return name == PublicName ? publicCertificate : hostCertificate;
                        },
                    }, cancellationToken);
                    var buffer = new byte[64];
                    var read = await tls.ReadAsync(buffer, cancellationToken);
                    await tls.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }
                catch (Exception exception) when (exception is IOException or AuthenticationException)
                {
                    // ech_required.
                }
            }
        }, cancellationToken);

        var (response, connection) = await GetAsync(
            Factory(new EchKey(PublicName).ConfigList), new FixedTransport((IPEndPoint)listener.LocalEndpoint), Profile("chrome"));

        await serving;
        Assert.Equal("hello", response);
        Assert.False(connection.EncryptedClientHelloAccepted);
        Assert.Equal([PublicName, Host], names);
        Assert.Equal([PublicName, Host], _validator.Hosts);
    }

    [Theory]
    [InlineData("chrome", false)]
    [InlineData("firefox", false)]
    [InlineData("chrome", true)]
    [InlineData("firefox", true)]
    public async Task ResumptionOffersTheTicketInTheInnerHelloOnly(string name, bool helloRetry)
    {
        await using var server = new EchTestServer(new EchKey(PublicName));
        var factory = Factory(server.Key!.ConfigList);
        await GetAsync(factory, server.Transport, Profile(name));
        await ClosedAsync(server, 1);
        server.RequestRetry = helloRetry;

        var (response, connection) = await GetAsync(factory, server.Transport, Profile(name));

        Assert.Equal(Host, response);
        Assert.True(connection.SessionResumed);
        Assert.True(connection.EncryptedClientHelloAccepted);
        var seen = await ClosedAsync(server, 2);
        Assert.True(seen.Resumed);
        for (var i = 0; i < seen.Outer.Count; i++)
        {
            var real = seen.Inner[i].Extension(41)!;
            Assert.Equal(41, seen.Inner[i].Types.Last());
            if (name == "chrome")
            {
                Assert.Null(seen.Outer[i].Extension(41));
                continue;
            }

            var grease = seen.Outer[i].Extension(41)!;
            Assert.Equal(41, seen.Outer[i].Types.Last());
            Assert.Equal(real.Length, grease.Length);
            Assert.Equal(real[..4], grease[..4]);
            Assert.False(Contains(grease, real[4..^35]));
        }
    }

    /// <summary>The server never saw the ticket, so it is still good on the connection made with the retry config.</summary>
    [Fact]
    public async Task TicketSurvivesARejection()
    {
        await using var server = new EchTestServer(new EchKey(PublicName));
        var factory = Factory(server.Key!.ConfigList);
        await GetAsync(factory, server.Transport, Profile("firefox"));
        await ClosedAsync(server, 1);
        server.Key = new EchKey(PublicName);
        server.RetryConfigs = server.Key.ConfigList;

        var (_, connection) = await GetAsync(factory, server.Transport, Profile("firefox"));

        Assert.True(connection.SessionResumed);
        Assert.Equal(EchRequired, (await ClosedAsync(server, 2)).Alert);
        Assert.True((await ClosedAsync(server, 3)).Resumed);
    }

    [Fact]
    public async Task HostWithoutConfigGetsGreaseEch()
    {
        await using var server = new EchTestServer(key: null);
        var provider = new FixedEchConfig([]);

        var (response, connection) = await GetAsync(Factory(provider), server.Transport, Profile("chrome"));

        Assert.Equal(Host, response);
        Assert.False(connection.EncryptedClientHelloAccepted);
        Assert.Equal(1, provider.Lookups);
        Assert.Contains((await ClosedAsync(server, 1)).Outer[0].Extension(0xFE0D)!.Length - 42, GreasePayloadLengths);
    }

    [Fact]
    public async Task FailedLookupFailsTheConnectionBeforeAnythingIsSent()
    {
        await using var server = new EchTestServer(key: null);

        var malformed = await Assert.ThrowsAsync<EncryptedClientHelloException>(
            () => GetAsync(Factory([0, 9, 1]), server.Transport, Profile("chrome")));

        Assert.IsType<FormatException>(malformed.InnerException);
        Assert.Empty(server.Connections);
    }

    [Fact]
    public async Task NothingIsLookedUpForAddressesOrClientsWithoutEch()
    {
        await using var server = new EchTestServer(key: null) { CertificateName = Host };
        var provider = new FixedEchConfig(new EchKey(PublicName).ConfigList);

        await GetAsync(Factory(provider), server.Transport, BuiltInProfiles.OkHttp4Android13.Tls);
        await Assert.ThrowsAnyAsync<IOException>(() => GetAsync(Factory(provider), server.Transport, Profile("chrome"), "127.0.0.1"));

        Assert.Equal(0, provider.Lookups);
    }

    /// <summary>The certificate says who the client is: only the server that decrypted the hello may see it, not one that answers for the public name.</summary>
    [Theory]
    [InlineData("chrome", false)]
    [InlineData("firefox", false)]
    [InlineData("chrome", true)]
    [InlineData("firefox", true)]
    public async Task ClientCertificateOnlyGoesToAServerThatAcceptedEch(string name, bool helloRetry)
    {
        await using var server = new EchTestServer(new EchKey(PublicName)) { RequestCertificate = true, RequestRetry = helloRetry };
        using var authority = new TestAuthority();
        using var certificate = authority.Issue("CN=client", TestAuthority.ClientAuthentication);

        var (response, connection) = await GetAsync(Factory(new FixedEchConfig(new EchKey(PublicName).ConfigList), certificate), server.Transport, Profile(name));

        Assert.Equal(Host, response);
        Assert.True(connection.EncryptedClientHelloAccepted);
        Assert.Empty((await ClosedAsync(server, 1)).ClientCertificate!);
        Assert.Equal(certificate.RawData, (await ClosedAsync(server, 2)).ClientCertificate!);
    }

    /// <summary>The connection to an HTTPS proxy: it gets no certificate, but ECH all the same.</summary>
    [Fact]
    public async Task LeavingOutTheClientCertificateKeepsEch()
    {
        await using var server = new EchTestServer(new EchKey(PublicName)) { RequestCertificate = true };
        using var authority = new TestAuthority();
        using var certificate = authority.Issue("CN=client", TestAuthority.ClientAuthentication);

        var (_, connection) = await GetAsync(
            Factory(new FixedEchConfig(server.Key!.ConfigList), certificate).WithoutClientCertificates(), server.Transport, Profile("chrome"));

        Assert.True(connection.EncryptedClientHelloAccepted);
        Assert.Empty((await ClosedAsync(server, 1)).ClientCertificate!);
    }

    private BouncyCastleTlsConnectionFactory Factory(byte[]? configList) => Factory(configList is null ? null : new FixedEchConfig(configList));

    private BouncyCastleTlsConnectionFactory Factory(IEchConfigProvider? provider, X509Certificate2? certificate = null)
    {
        var random = new SecureRandom();
        return new BouncyCastleTlsConnectionFactory(new ProfileTlsClientFactory(), new ClientHelloEncoder(random), _validator, random)
        {
            EchConfigProvider = provider,
            ClientCertificates = certificate is null ? null : ClientCertificateSource.From(new ChameleonOptions { ClientCertificates = [certificate] }),
        };
    }

    private static TlsProfile Profile(string name) => (name == "chrome" ? BuiltInProfiles.Chrome159Windows : BuiltInProfiles.Firefox162Windows).Tls;

    private static async Task<(string Response, TlsConnection Connection)> GetAsync(
        BouncyCastleTlsConnectionFactory factory, ITransport transport, TlsProfile profile, string host = Host)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var connection = await factory.ConnectAsync(transport, host, 443, profile, cancellationToken);
        await using var stream = connection.Stream;
        await stream.WriteAsync("hello"u8.ToArray(), cancellationToken);
        var buffer = new byte[256];
        var read = await stream.ReadAsync(buffer, cancellationToken);
        return (Encoding.ASCII.GetString(buffer, 0, read), connection);
    }

    /// <param name="number">Counted from 1.</param>
    private static async Task<EchTestServer.Connection> ClosedAsync(EchTestServer server, int number)
    {
        var connection = server.Connections[number - 1];
        await connection.Closed.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Null(connection.Failure);
        return connection;
    }

    private static string Fingerprint(Hello hello) =>
        TlsFingerprinter.Compute(ClientHelloParser.Parse([22, 3, 1, .. Wire.Vector16(hello.Message)])).Ja4;

    private static bool Contains(byte[] data, string text) => Contains(data, Encoding.ASCII.GetBytes(text));

    private static bool Contains(byte[] data, byte[] part) => data.AsSpan().IndexOf(part) >= 0;

    private sealed class FixedTransport(IPEndPoint address) : ITransport
    {
        public Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default) =>
            new TcpTransport().ConnectAsync(new DnsEndPoint(address.Address.ToString(), address.Port), cancellationToken);
    }
}
