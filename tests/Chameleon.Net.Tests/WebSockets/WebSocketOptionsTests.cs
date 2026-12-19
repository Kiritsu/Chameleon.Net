using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.WebSockets;
using Microsoft.AspNetCore.Builder;

namespace Chameleon.Net.Tests.WebSockets;

/// <summary><see cref="ChameleonOptions"/> applied to WebSocket connections.</summary>
public sealed class WebSocketOptionsTests
{
    private static readonly ClientProfile Profile = BuiltInProfiles.OkHttp4Android13;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ConnectsThroughAnHttpProxy()
    {
        await using var server = new LoopbackWebSocketServer();
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri()) });

        using var webSocket = await connector.ConnectAsync(server.Uri, Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("through the proxy", CancellationToken);

        Assert.Equal("through the proxy", await webSocket.ReceiveTextAsync(CancellationToken));
        // ws:// is plain http: OkHttp sends the upgrade to the proxy in absolute form rather than tunnelling.
        Assert.StartsWith($"GET http://127.0.0.1:{server.Port}/chat?room=1 HTTP/1.1", Assert.Single(proxy.Handshakes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConnectsThroughAnHttpsProxy()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = new LoopbackWebSocketServer();
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: certificate);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri()), CertificateValidator = new TrustAnyCertificate() });

        using var webSocket = await connector.ConnectAsync(server.Uri, Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("ws over tls", CancellationToken);

        Assert.Equal("ws over tls", await webSocket.ReceiveTextAsync(CancellationToken));
        Assert.StartsWith($"GET http://127.0.0.1:{server.Port}/chat?room=1 HTTP/1.1", Assert.Single(proxy.Handshakes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SecureWebSocketsAreTunnelledThroughAnHttpsProxy()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(
            static app =>
            {
                app.UseWebSockets();
                app.Map("/ws", static async context =>
                {
                    using var accepted = await context.WebSockets.AcceptWebSocketAsync();
                    await accepted.SendTextAsync(await accepted.ReceiveTextAsync(context.RequestAborted), context.RequestAborted);
                });
            },
            certificate: certificate);
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, certificate: certificate);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri()), CertificateValidator = new TrustAnyCertificate() });
        var port = server.Url("/").Port;

        using var webSocket = await connector.ConnectAsync(new Uri($"wss://127.0.0.1:{port}/ws"), Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("tls in tls", CancellationToken);

        Assert.Equal("tls in tls", await webSocket.ReceiveTextAsync(CancellationToken));
        Assert.StartsWith($"CONNECT 127.0.0.1:{port} HTTP/1.1", Assert.Single(proxy.Handshakes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AConnectionCanUseItsOwnProxy()
    {
        await using var first = new LoopbackWebSocketServer();
        await using var second = new LoopbackWebSocketServer();
        await using var configured = new LoopbackProxy(ProxyKind.HttpConnect);
        await using var own = new LoopbackProxy(ProxyKind.Socks5);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(configured.Uri()) });

        using var proxied = await connector.ConnectAsync(first.Uri, Profile, new ChameleonWebSocketOptions { Proxy = new FixedProxy(own.Uri()) }, CancellationToken);
        using var direct = await connector.ConnectAsync(second.Uri, Profile, new ChameleonWebSocketOptions { Proxy = new WebProxy() }, CancellationToken);

        Assert.EndsWith($"target=127.0.0.1:{first.Port}", Assert.Single(own.Handshakes), StringComparison.Ordinal);
        Assert.StartsWith("GET /chat?room=1 HTTP/1.1", await second.RequestHead, StringComparison.Ordinal);
        Assert.Empty(configured.Handshakes);
    }

    [Fact]
    public async Task ConnectsThroughASocks5Proxy()
    {
        await using var server = new LoopbackWebSocketServer();
        await using var proxy = new LoopbackProxy(ProxyKind.Socks5);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri()) });

        using var webSocket = await connector.ConnectAsync(server.Uri, Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("socks", CancellationToken);

        Assert.Equal("socks", await webSocket.ReceiveTextAsync(CancellationToken));
    }

    [Fact]
    public async Task ConnectsThroughASocks4Proxy()
    {
        await using var server = new LoopbackWebSocketServer();
        await using var proxy = new LoopbackProxy(ProxyKind.Socks4);
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri("alice")) });

        using var webSocket = await connector.ConnectAsync(server.Uri, Profile, cancellationToken: CancellationToken);
        await webSocket.SendTextAsync("socks4", CancellationToken);

        Assert.Equal("socks4", await webSocket.ReceiveTextAsync(CancellationToken));
        Assert.Equal($"userid=alice ip=127.0.0.1 target=127.0.0.1:{server.Port}", Assert.Single(proxy.Handshakes));
    }

    [Fact]
    public async Task CookiesAreSentInProfilePositionAndStoredFromTheUpgrade()
    {
        await using var server = new LoopbackWebSocketServer(upgradeHeaders: ["Set-Cookie: session=new; Path=/"]);
        var cookies = new CookieContainer();
        cookies.Add(new Uri($"http://127.0.0.1:{server.Port}/"), new Cookie("seen", "1"));
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { Cookies = cookies });

        using var webSocket = await connector.ConnectAsync(server.Uri, Profile, cancellationToken: CancellationToken);
        var lines = (await server.RequestHead).Split("\r\n");

        Assert.Contains("Cookie: seen=1", lines);
        Assert.Equal(["Host", "Accept-Encoding", "Cookie", "User-Agent"], lines[^4..].Select(static l => l[..l.IndexOf(':', StringComparison.Ordinal)]));
        Assert.Equal("new", cookies.GetCookies(new Uri($"http://127.0.0.1:{server.Port}/"))["session"]?.Value);
    }

    [Fact]
    public async Task CancellingDuringTheTlsHandshakeThrowsOperationCanceled()
    {
        // Accepts TCP connections but never answers the ClientHello.
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        var port = ((IPEndPoint)silent.LocalEndpoint).Port;
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
        cancellation.CancelAfter(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new ChameleonWebSocketConnector().ConnectAsync(new Uri($"wss://127.0.0.1:{port}/"), Profile, cancellationToken: cancellation.Token))
            .WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
    }

    [Fact]
    public async Task ConnectTimeoutCoversTheTlsHandshake()
    {
        // Accepts TCP connections but never answers the ClientHello.
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        var port = ((IPEndPoint)silent.LocalEndpoint).Port;
        var connector = new ChameleonWebSocketConnector(new ChameleonOptions { ConnectTimeout = TimeSpan.FromMilliseconds(300) });

        var exception = await Assert.ThrowsAsync<WebSocketException>(() =>
            connector.ConnectAsync(new Uri($"wss://127.0.0.1:{port}/"), Profile, cancellationToken: CancellationToken)).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

        Assert.IsType<TimeoutException>(exception.InnerException);
    }
}
