using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.AspNetCore.Builder;

namespace Chameleon.Net.Tests.Http;

public sealed class ProxyTests
{
    private static readonly NetworkCredential Credentials = new("user", "p@ss");

    /// <summary>The user ID a SOCKS4 proxy requires.</summary>
    private static readonly NetworkCredential Socks4User = new("alice", string.Empty);

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    /// <summary>https targets are tunnelled; so is HTTP/2 prior knowledge, which a forward proxy couldn't carry.</summary>
    [Fact]
    public async Task TunnelsUseConnectWithPreemptiveBasicAuth()
    {
        await using var target = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "via proxy"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")));
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;

        Assert.Equal("via proxy", await client.GetStringAsync(target.Url("/"), CancellationToken));

        var lines = Assert.Single(proxy.Handshakes).Split("\r\n");
        Assert.Equal($"CONNECT 127.0.0.1:{target.Url("/").Port} HTTP/1.1", lines[0]);
        Assert.Equal(
            [$"Host: 127.0.0.1:{target.Url("/").Port}", "Proxy-Connection: Keep-Alive", "User-Agent: okhttp/4.12.0", "Proxy-Authorization: Basic dXNlcjpwQHNz"],
            lines[1..]);
    }

    /// <summary>OkHttp doesn't tunnel plain http: it sends the request itself to the proxy, with the full URL as the target.</summary>
    [Fact]
    public async Task PlainHttpIsSentToTheProxyInAbsoluteForm()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("via proxy"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")));

        Assert.Equal("via proxy", await client.GetStringAsync(target.Url("/a?b=1"), CancellationToken));

        var lines = Assert.Single(proxy.Handshakes).Split("\r\n");
        Assert.Equal($"GET http://127.0.0.1:{target.Port}/a?b=1 HTTP/1.1", lines[0]);
        Assert.Equal(
            [$"Host: 127.0.0.1:{target.Port}", "Connection: Keep-Alive", "Accept-Encoding: gzip", "User-Agent: okhttp/4.12.0", "Proxy-Authorization: Basic dXNlcjpwQHNz"],
            lines[1..]);
    }

    [Fact]
    public async Task ProxyCredentialsCanComeFromTheWebProxy()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri()) { Credentials = Credentials });

        Assert.Equal("ok", await client.GetStringAsync(target.Url("/"), CancellationToken));
    }

    [Fact]
    public async Task RejectedTunnelIsAProxyTunnelError()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("unreachable"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri()));
        using var tunnelled = new HttpRequestMessage(HttpMethod.Get, target.Url("/"))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(tunnelled, CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Equal(HttpStatusCode.ProxyAuthenticationRequired, exception.StatusCode);
    }

    [Fact]
    public async Task ForwardProxyRejectionIsAnOrdinaryResponse()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("unreachable"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri()));

        using var response = await client.GetAsync(target.Url("/"), CancellationToken);

        Assert.Equal(HttpStatusCode.ProxyAuthenticationRequired, response.StatusCode);
    }

    [Fact]
    public async Task Socks5ProxyAuthenticatesWithUsernameAndPassword()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("via socks"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")));

        Assert.Equal("via socks", await client.GetStringAsync(target.Url("/"), CancellationToken));
        Assert.Equal($"methods=0,2 user=user type=1 target=127.0.0.1:{target.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task Socks5LeavesHostNameResolutionToTheProxy()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("resolved remotely"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5);
        using var client = Client(new FixedProxy(proxy.Uri()));

        Assert.Equal("resolved remotely", await client.GetStringAsync(new Uri($"http://localhost:{target.Port}/"), CancellationToken));
        Assert.Equal($"methods=0 type=3 target=localhost:{target.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task Socks5WithoutRequiredCredentialsIsAProxyTunnelError()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("unreachable"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5, Credentials);
        using var client = Client(new FixedProxy(proxy.Uri()));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(target.Url("/"), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
    }

    [Fact]
    public async Task Socks4SendsItsUserIdAndCarriesHttp2()
    {
        await using var target = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "h2 via socks4"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4, Socks4User);
        using var client = Client(new FixedProxy(proxy.Uri("alice")));
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;

        using var response = await client.GetAsync(target.Url("/"), CancellationToken);

        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal("h2 via socks4", await response.Content.ReadAsStringAsync(CancellationToken));
        Assert.Equal($"userid=alice ip=127.0.0.1 target=127.0.0.1:{target.Url("/").Port}", Assert.Single(proxy.Handshakes));
    }

    /// <summary>The user ID can come from <see cref="IWebProxy.Credentials"/>; SOCKS4 has nowhere to send its password.</summary>
    [Fact]
    public async Task Socks4UserIdCanComeFromTheWebProxy()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4, Socks4User);
        using var client = Client(new FixedProxy(proxy.Uri()) { Credentials = new NetworkCredential("alice", "unused") });

        Assert.Equal("ok", await client.GetStringAsync(target.Url("/"), CancellationToken));
        Assert.Equal($"userid=alice ip=127.0.0.1 target=127.0.0.1:{target.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task Socks4ResolvesHostNamesLocallyToIPv4()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("resolved locally"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        using var client = Client(new FixedProxy(proxy.Uri()));

        Assert.Equal("resolved locally", await client.GetStringAsync(new Uri($"http://localhost:{target.Port}/"), CancellationToken));
        Assert.Equal($"userid= ip=127.0.0.1 target=127.0.0.1:{target.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task Socks4aLeavesHostNameResolutionToTheProxy()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("resolved remotely"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        using var client = Client(new FixedProxy(proxy.Uri(scheme: "socks4a")));

        Assert.Equal("resolved remotely", await client.GetStringAsync(new Uri($"http://localhost:{target.Port}/"), CancellationToken));
        Assert.Equal($"userid= ip=0.0.0.1 target=localhost:{target.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task Socks4WithTheWrongUserIdIsAProxyTunnelError()
    {
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("unreachable"));
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4, Socks4User);
        using var client = Client(new FixedProxy(proxy.Uri("bob")));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(target.Url("/"), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Contains("different user ID", exception.Message, StringComparison.Ordinal);
    }

    /// <summary>Plain SOCKS4 looks host names up itself: a failed lookup reads like one on a direct connection.</summary>
    [Fact]
    public async Task Socks4LookupFailureIsAConnectionError()
    {
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        using var client = Client(new FixedProxy(proxy.Uri()));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(new Uri("http://unresolvable.invalid/"), CancellationToken));

        Assert.Equal(HttpRequestError.ConnectionError, exception.HttpRequestError);
        Assert.IsType<SocketException>(exception.InnerException);
        Assert.Empty(proxy.Handshakes);
    }

    [Theory]
    [InlineData("socks4")]
    [InlineData("socks4a")]
    public void Socks4PasswordsInTheProxyUriAreRejectedUpFront(string scheme)
    {
        var exception = Assert.Throws<NotSupportedException>(() =>
            new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { Proxy = new WebProxy($"{scheme}://alice:secret@proxy.example:1080") }));

        Assert.DoesNotContain("secret", exception.Message, StringComparison.Ordinal);
    }

    /// <summary>A custom <see cref="IWebProxy"/> names its proxy per request, so the password is caught there.</summary>
    [Fact]
    public async Task Socks4PasswordFromACustomWebProxyIsRejectedBeforeConnecting()
    {
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        using var client = Client(new FixedProxy(proxy.Uri("alice:secret")));

        await Assert.ThrowsAsync<NotSupportedException>(() => client.GetStringAsync(new Uri("http://127.0.0.1:9/"), CancellationToken));

        Assert.Empty(proxy.Handshakes);
    }

    [Theory]
    [InlineData("socks4://alice@proxy.example:1080")]
    [InlineData("socks4://alice:@proxy.example:1080")]
    [InlineData("socks4a://proxy.example")]
    public void Socks4ProxiesAreAccepted(string proxyUri)
    {
        using var handler = new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { Proxy = new WebProxy(proxyUri) });
    }

    [Fact]
    public async Task Http2WorksThroughTheTunnel()
    {
        await using var target = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "h2 via proxy"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect);
        using var client = Client(new FixedProxy(proxy.Uri()));
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;

        using var response = await client.GetAsync(target.Url("/"), CancellationToken);

        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal("h2 via proxy", await response.Content.ReadAsStringAsync(CancellationToken));
    }

    /// <summary>TLS to the target inside TLS to the proxy. Each certificate is checked against its own host, and HTTP/2 is negotiated with the
    /// target but never offered to the proxy.</summary>
    [Fact]
    public async Task HttpsProxyTunnelsTlsInsideTls()
    {
        using var certificate = TestCertificates.SelfSigned();
        var large = new string('x', 300_000);
        await using var target = await KestrelHttp2Server.StartAsync(app => app.MapGet("/", () => large), certificate: certificate);
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials, certificate);
        var validator = new RecordingValidator();
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")), validator);
        client.DefaultRequestVersion = HttpVersion.Version20;

        var port = target.Url("/").Port;
        using var response = await client.GetAsync(new Uri($"https://localhost:{port}/"), CancellationToken);

        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal(large, await response.Content.ReadAsStringAsync(CancellationToken));
        Assert.Equal(["127.0.0.1", "localhost"], validator.Hosts);
        Assert.Equal("http/1.1", Assert.Single(proxy.NegotiatedProtocols));
        var lines = Assert.Single(proxy.Handshakes).Split("\r\n");
        Assert.Equal($"CONNECT localhost:{port} HTTP/1.1", lines[0]);
        Assert.Contains("Proxy-Authorization: Basic dXNlcjpwQHNz", lines);
    }

    [Fact]
    public async Task HttpsProxyReceivesPlainHttpInAbsoluteForm()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var target = new LoopbackHttpServer(static _ => Reply.Ok("via tls proxy"));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials, certificate);
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")), new TrustAnyCertificate());

        Assert.Equal("via tls proxy", await client.GetStringAsync(target.Url("/a?b=1"), CancellationToken));

        var lines = Assert.Single(proxy.Handshakes).Split("\r\n");
        Assert.Equal($"GET http://127.0.0.1:{target.Port}/a?b=1 HTTP/1.1", lines[0]);
        Assert.Contains("Proxy-Authorization: Basic dXNlcjpwQHNz", lines);
    }

    /// <summary>Many proxies hang up without a TLS close_notify (so does <see cref="LoopbackProxy"/>). The hop behind the proxy is plain http
    /// and couldn't reveal a truncated body anyway, so that ends a body without a length, as it does through an http proxy.</summary>
    [Fact]
    public async Task HttpsProxyMayEndACloseDelimitedBodyWithoutCloseNotify()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var target = new LoopbackHttpServer(static _ => Reply.Raw("HTTP/1.1 200 OK\r\n\r\nwhole body", close: true));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: certificate);
        using var client = Client(new FixedProxy(proxy.Uri()), new TrustAnyCertificate());

        Assert.Equal("whole body", await client.GetStringAsync(target.Url("/"), CancellationToken));
    }

    /// <summary>A known length still exposes a truncated body.</summary>
    [Fact]
    public async Task HttpsProxyCuttingABodyWithALengthShortIsAnError()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var target = new LoopbackHttpServer(static _ => Reply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial", close: true));
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: certificate);
        using var client = Client(new FixedProxy(proxy.Uri()), new TrustAnyCertificate());

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(target.Url("/"), CancellationToken));
    }

    /// <summary>With an https target, a missing close_notify may mean someone cut the body short, whether or not there is a proxy on the way.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HttpsTargetsMustEndACloseDelimitedBodyWithCloseNotify(bool throughProxy)
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var target = new LoopbackHttpServer(static _ => Reply.Raw("HTTP/1.1 200 OK\r\n\r\nmaybe truncated", close: true), certificate);
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: certificate);
        using var client = Client(throughProxy ? new FixedProxy(proxy.Uri()) : null, new TrustAnyCertificate());

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(target.Url("/"), CancellationToken));
    }

    [Fact]
    public async Task HttpsProxyRejectingTheCredentialsIsAProxyTunnelError()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials, certificate);
        using var client = Client(new FixedProxy(proxy.Uri("user:wrong")), new TrustAnyCertificate());

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(new Uri("https://target.example/"), CancellationToken));

        Assert.Equal(HttpRequestError.ProxyTunnelError, exception.HttpRequestError);
        Assert.Equal(HttpStatusCode.ProxyAuthenticationRequired, exception.StatusCode);
    }

    /// <summary>The error names the proxy, not the target, and no credentials reach a proxy that can't prove who it is.</summary>
    [Theory]
    [InlineData("https://target.example/")]
    [InlineData("http://target.example/")]
    public async Task UntrustedHttpsProxyIsASecureConnectionError(string target)
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, Credentials, certificate);
        using var client = Client(new FixedProxy(proxy.Uri("user:p%40ss")));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(new Uri(target), CancellationToken));

        Assert.Equal(HttpRequestError.SecureConnectionError, exception.HttpRequestError);
        Assert.Contains($"proxy 127.0.0.1:{proxy.Port}", exception.Message, StringComparison.Ordinal);
        Assert.Empty(proxy.Handshakes);
    }

    /// <summary>Accepts TCP connections but never answers the ClientHello.</summary>
    [Fact]
    public async Task ConnectTimeoutCoversTheTlsHandshakeWithTheProxy()
    {
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        var port = ((IPEndPoint)silent.LocalEndpoint).Port;
        using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions
        {
            Proxy = new FixedProxy(new Uri($"https://127.0.0.1:{port}")),
            ConnectTimeout = TimeSpan.FromMilliseconds(300),
        }));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(new Uri("https://target.example/"), CancellationToken))
            .WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

        Assert.Equal(HttpRequestError.ConnectionError, exception.HttpRequestError);
        Assert.IsType<TimeoutException>(exception.InnerException);
    }

    [Fact]
    public void UnknownProxySchemesAreRejectedUpFront()
    {
        Assert.Throws<NotSupportedException>(() =>
            new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { Proxy = new WebProxy("ftp://proxy.example:21") }));
    }

    private static HttpClient Client(IWebProxy? proxy, IServerCertificateValidator? certificateValidator = null) =>
        new(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { Proxy = proxy, CertificateValidator = certificateValidator }));

    private sealed class RecordingValidator : IServerCertificateValidator
    {
        public List<string> Hosts { get; } = [];

        public void Validate(X509Certificate2Collection chain, string targetHost) => Hosts.Add(targetHost);
    }
}
