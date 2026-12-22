using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Http.Http2.Hpack;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Chameleon.Net.Tests.WebSockets;

/// <summary>RFC 8441: WebSockets on a stream of an HTTP/2 connection the handler already has.</summary>
public sealed class WebSocketOverHttp2Tests
{
    private static readonly ClientProfile Chrome = BuiltInProfiles.Chrome159Windows;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task UsesTheHandlersConnection()
    {
        using var certificate = TestCertificates.SelfSigned();
        // One stream at a time, so the last request also shows that closing the WebSocket frees its stream.
        await using var server = await KestrelHttp2Server.StartAsync(Map, maxStreamsPerConnection: 1, certificate: certificate);
        using var handler = new ChameleonHttpMessageHandler(Chrome, Options());
        using var client = new HttpClient(handler);
        var connector = new ChameleonWebSocketConnector(handler);

        var connection = await client.GetStringAsync(server.Url("/"), CancellationToken);
        var options = new ChameleonWebSocketOptions { SubProtocols = { "chat" } };
        using (var webSocket = await connector.ConnectAsync(WebSocketUrl(server), Chrome, options, CancellationToken))
        {
            Assert.Equal("chat", webSocket.SubProtocol);
            Assert.Equal($"HTTP/2 {connection}", await webSocket.ReceiveTextAsync(CancellationToken));

            // Larger than the flow-control windows on either side.
            var large = string.Create(CultureInfo.InvariantCulture, $"{new string('x', 2_000_000)}{Random.Shared.Next()}");
            var received = webSocket.ReceiveTextAsync(CancellationToken);
            await webSocket.SendTextAsync(large, CancellationToken);
            Assert.Equal(large, await received);

            await webSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, CancellationToken);
            Assert.Equal(WebSocketState.Closed, webSocket.State);
        }

        Assert.Equal(connection, await client.GetStringAsync(server.Url("/"), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken));
        Assert.Equal(1, server.ConnectionCount);
    }

    [Fact]
    public async Task DisposingAnOpenWebSocketFreesItsStream()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(Map, maxStreamsPerConnection: 1, certificate: certificate);
        using var handler = new ChameleonHttpMessageHandler(Chrome, Options());
        using var client = new HttpClient(handler);

        await client.GetStringAsync(server.Url("/"), CancellationToken);
        (await new ChameleonWebSocketConnector(handler).ConnectAsync(WebSocketUrl(server), Chrome, cancellationToken: CancellationToken)).Dispose();
        await client.GetStringAsync(server.Url("/"), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

        Assert.Equal(1, server.ConnectionCount);
    }

    /// <summary>No connection yet, another profile's connection, or a client that never does it: an HTTP/1.1 connection of its own.</summary>
    [Theory]
    [InlineData("cold")]
    [InlineData("other profile")]
    [InlineData("okhttp")]
    public async Task OtherwiseOpensAnHttp11Connection(string reason)
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(Map, certificate: certificate);
        var profile = reason == "okhttp" ? BuiltInProfiles.OkHttp4Android13 : Chrome;
        using var handler = new ChameleonHttpMessageHandler(profile, Options());
        using var client = new HttpClient(handler);
        if (reason != "cold")
        {
            await client.GetStringAsync(server.Url("/"), CancellationToken);
        }

        using var webSocket = await new ChameleonWebSocketConnector(handler).ConnectAsync(
            WebSocketUrl(server), reason == "other profile" ? BuiltInProfiles.Edge159Windows : profile, cancellationToken: CancellationToken);

        Assert.StartsWith("HTTP/1.1 ", await webSocket.ReceiveTextAsync(CancellationToken), StringComparison.Ordinal);
    }

    [Fact]
    public async Task FindsTheConnectionOfRequestsThatChoseTheProfile()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(Map, certificate: certificate);
        using var handler = new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, Options());
        using var client = new HttpClient(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
        request.Options.Set(ChameleonRequestOptions.Profile, Chrome);
        using var response = await client.SendAsync(request, CancellationToken);

        using var webSocket = await new ChameleonWebSocketConnector(handler).ConnectAsync(WebSocketUrl(server), Chrome, cancellationToken: CancellationToken);

        Assert.Equal($"HTTP/2 {await response.Content.ReadAsStringAsync(CancellationToken)}", await webSocket.ReceiveTextAsync(CancellationToken));
    }

    [Fact]
    public async Task ARejectionCarriesTheStatusAndLeavesTheConnectionUsable()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(Map, maxStreamsPerConnection: 1, certificate: certificate);
        using var handler = new ChameleonHttpMessageHandler(Chrome, Options());
        using var client = new HttpClient(handler);
        await client.GetStringAsync(server.Url("/"), CancellationToken);

        var exception = await Assert.ThrowsAsync<WebSocketException>(() => new ChameleonWebSocketConnector(handler).ConnectAsync(
            new Uri($"wss://127.0.0.1:{server.Url("/").Port}/forbidden"), Chrome, cancellationToken: CancellationToken));

        Assert.Equal(HttpStatusCode.Forbidden, Assert.IsType<WebSocketUpgradeRejectedException>(exception.InnerException).StatusCode);
        await client.GetStringAsync(server.Url("/"), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
        Assert.Equal(1, server.ConnectionCount);
    }

    /// <summary>From Chromium's <c>CreateSpdyHeadersFromHttpRequestForWebSocket</c> and quiche's HPACK policy (pseudo-headers aren't indexed).</summary>
    [Fact]
    public async Task ChromiumsRequestFollowsItsSource()
    {
        var (frame, _) = await CaptureConnectAsync(Chrome);

        // END_HEADERS and PRIORITY, no END_STREAM; exclusive on stream 0, weight 147.
        Assert.Equal(0x4 | 0x20, frame.Flags);
        Assert.Equal("8000000092", Convert.ToHexStringLower(frame.Payload.AsSpan(0, 5)));
        Assert.Equal(
            [":method: CONNECT", $":authority: 127.0.0.1:{frame.Port}", ":scheme: https", ":path: /chat?room=1", ":protocol: websocket", "pragma: no-cache", "cache-control: no-cache",
                $"user-agent: {Chrome.Headers.DefaultHeaders["User-Agent"]}", "origin: https://example.com", "sec-websocket-version: 13", "accept-encoding: gzip, deflate, br, zstd",
                "accept-language: en-US,en;q=0.9", "cookie: a=1", "cookie: b=2", "sec-websocket-extensions: permessage-deflate; client_max_window_bits", "sec-websocket-protocol: chat, v2"],
            frame.Headers);
        // A literal without indexing and with a new name: 0000 0000, then ":protocol" Huffman-coded.
        var name = new byte[Huffman.EncodedLength(":protocol"u8)];
        Huffman.Encode(":protocol"u8, name);
        Assert.Contains(Convert.ToHexString([0x00, (byte)(0x80 | name.Length), .. name]), Convert.ToHexString(frame.Payload), StringComparison.Ordinal);
    }

    /// <summary>From Firefox's <c>Http2Compressor::EncodeHeaderBlock</c>.</summary>
    [Fact]
    public async Task FirefoxsRequestFollowsItsSource()
    {
        var (frame, _) = await CaptureConnectAsync(BuiltInProfiles.Firefox162Windows);

        Assert.Equal(0x4 | 0x20, frame.Flags);
        Assert.Equal("0000000015", Convert.ToHexStringLower(frame.Payload.AsSpan(0, 5)));
        Assert.Equal(
            [":method", ":path", ":authority", ":scheme", ":protocol", "user-agent", "accept", "accept-language", "accept-encoding", "sec-websocket-version", "origin",
                "sec-websocket-protocol", "sec-websocket-extensions", "cookie", "cookie", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "pragma", "cache-control"],
            frame.Headers.Select(static header => header[..header.IndexOf(':', 1)]));
    }

    /// <summary>The server doesn't announce extended CONNECT, or answers it with HTTP_1_1_REQUIRED.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FallsBackToHttp11WhenTheServerCannot(bool announced)
    {
        var (frame, protocols) = await CaptureConnectAsync(Chrome, announced, reject: true);

        Assert.Equal(announced, frame.Headers.Count > 0);
        Assert.Equal(["h2", "http/1.1"], protocols);
    }

    private static void Map(WebApplication app)
    {
        app.UseWebSockets();
        app.MapGet("/", static (HttpContext context) => context.Connection.Id);
        app.Map("/forbidden", static () => Results.StatusCode(403));
        app.Map("/ws", static async context =>
        {
            using var webSocket = await context.WebSockets.AcceptWebSocketAsync(context.WebSockets.WebSocketRequestedProtocols.FirstOrDefault());
            await webSocket.SendTextAsync($"{context.Request.Protocol} {context.Connection.Id}", context.RequestAborted);
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var result = await webSocket.ReceiveAsync(buffer.AsMemory(), context.RequestAborted);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await webSocket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, context.RequestAborted);
                    return;
                }

                await webSocket.SendAsync(buffer.AsMemory(0, result.Count), result.MessageType, result.EndOfMessage, context.RequestAborted);
            }
        });
    }

    private static Uri WebSocketUrl(KestrelHttp2Server server) => new($"wss://127.0.0.1:{server.Url("/").Port}/ws");

    private static ChameleonOptions Options() => new() { CertificateValidator = new TrustAnyCertificate() };

    /// <summary>Makes a request, then a WebSocket, to a scripted server. Returns the CONNECT it got (no headers: none) and the protocol
    /// negotiated on each connection.</summary>
    /// <param name="reject">Answer the CONNECT with HTTP_1_1_REQUIRED instead of accepting it.</param>
    private static async Task<(ConnectRequest Request, List<string> Protocols)> CaptureConnectAsync(ClientProfile profile, bool announced = true, bool reject = false)
    {
        using var certificate = TestCertificates.SelfSigned();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var protocols = new List<string>();
        var request = new ConnectRequest(port, 0, [], []);
        var serving = Task.Run(async () =>
        {
            using var first = await AcceptAsync(listener, certificate, protocols);
            var http2 = ServeHttp2Async(first, port, announced, reject, connect => request = connect);
            if (!reject)
            {
                await http2;
                return;
            }

            using var second = await AcceptAsync(listener, certificate, protocols);
            await second.WriteAsync("HTTP/1.1 418 Teapot\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), CancellationToken);
            await second.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false, CancellationToken);
        }, CancellationToken);

        using var handler = new ChameleonHttpMessageHandler(profile, Options());
        using var client = new HttpClient(handler);
        using var response = await client.GetAsync(new Uri($"https://127.0.0.1:{port}/"), CancellationToken);

        var jar = new CookieContainer();
        jar.Add(new Uri($"https://127.0.0.1:{port}/"), new Cookie("a", "1"));
        jar.Add(new Uri($"https://127.0.0.1:{port}/"), new Cookie("b", "2"));
        var options = new ChameleonWebSocketOptions { Cookies = jar, SubProtocols = { "chat", "v2" }, Headers = { new("Origin", "https://example.com") } };
        var connecting = new ChameleonWebSocketConnector(handler).ConnectAsync(new Uri($"wss://127.0.0.1:{port}/chat?room=1"), profile, options, CancellationToken);
        if (reject)
        {
            var exception = await Assert.ThrowsAsync<WebSocketException>(() => connecting);
            Assert.Equal((HttpStatusCode)418, Assert.IsType<WebSocketUpgradeRejectedException>(exception.InnerException).StatusCode);
        }
        else
        {
            using var webSocket = await connecting;
            Assert.Equal(WebSocketState.Open, webSocket.State);
        }

        client.Dispose();
        await serving.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
        return (request, protocols);
    }

    private static async Task<SslStream> AcceptAsync(TcpListener listener, X509Certificate2 certificate, List<string> protocols)
    {
        var tls = new SslStream((await listener.AcceptTcpClientAsync(CancellationToken)).GetStream());
        await tls.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions { ServerCertificate = certificate, ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11] },
            CancellationToken);
        protocols.Add(Encoding.ASCII.GetString(tls.NegotiatedApplicationProtocol.Protocol.Span));
        return tls;
    }

    /// <summary>Answers every request with 200, until the client closes the connection.</summary>
    private static async Task ServeHttp2Async(SslStream stream, int port, bool announced, bool reject, Action<ConnectRequest> onConnect)
    {
        try
        {
            await stream.ReadExactlyAsync(new byte[24], CancellationToken);
            await stream.WriteAsync(announced ? new byte[] { 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 1 } : [0, 0, 0, 4, 0, 0, 0, 0, 0], CancellationToken);
            var decoder = new HpackDecoder(65536);
            var header = new byte[9];
            while (true)
            {
                await stream.ReadExactlyAsync(header, CancellationToken);
                var payload = new byte[(header[0] << 16) | (header[1] << 8) | header[2]];
                await stream.ReadExactlyAsync(payload, CancellationToken);
                if (header[3] != 1)
                {
                    continue;
                }

                var id = header.AsSpan(5).ToArray();
                var headers = decoder.Decode(payload.AsSpan(5)).Select(static h => $"{h.Key}: {h.Value}").ToList();
                var connect = headers.Contains(":method: CONNECT");
                if (connect)
                {
                    onConnect(new ConnectRequest(port, header[4], payload, headers));
                }

                // RST_STREAM with HTTP_1_1_REQUIRED, or :status 200 (static entry 8), ending the stream except for CONNECT.
                await stream.WriteAsync(
                    connect && reject ? [0, 0, 4, 3, 0, .. id, 0, 0, 0, 0xD] : (byte[])[0, 0, 1, 1, (byte)(connect ? 0x4 : 0x5), .. id, 0x88], CancellationToken);
            }
        }
        catch (IOException)
        {
            // The client is done.
        }
    }

    private sealed record ConnectRequest(int Port, byte Flags, byte[] Payload, IReadOnlyList<string> Headers);
}
