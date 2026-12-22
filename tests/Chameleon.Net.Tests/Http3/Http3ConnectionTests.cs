using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Http.Http3;
using Chameleon.Net.Http.Http3.Qpack;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging.Abstractions;
using Org.BouncyCastle.Security;

namespace Chameleon.Net.Tests.Http3;

/// <summary>HTTP/3 against Kestrel, and against a server that misbehaves on purpose.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class Http3ConnectionTests
{
    /// <summary>":status: 200", as a HEADERS frame.</summary>
    private static readonly byte[] Ok = Headers((":status", "200"));

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task GetsAResponse()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapGet("/hello", static context =>
        {
            context.Response.Headers["x-protocol"] = context.Request.Protocol;
            context.Response.Headers["x-cookie"] = context.Request.Headers.Cookie;
            context.Response.Headers["x-query"] = context.Request.QueryString.Value;
            return context.Response.WriteAsync("Hello, " + context.Request.Host);
        }));
        using var connection = await ConnectAsync(server.EndPoint);

        using var response = await connection.SendAsync(new HttpRequestMessage(HttpMethod.Get, server.Url("/hello?a=b")), RequestKind.Fetch, "a=1; b=2", Cancellation);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(HttpVersion.Version30, response.Version);
        Assert.Equal("HTTP/3", response.Headers.GetValues("x-protocol").Single());
        Assert.Equal("a=1; b=2", response.Headers.GetValues("x-cookie").Single());
        Assert.Equal("?a=b", response.Headers.GetValues("x-query").Single());
        Assert.Equal($"Hello, {server.EndPoint}", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.True(connection.IsReusable);
        Assert.NotNull(connection.IdleTime);
    }

    [Theory]
    [InlineData(0, 0.0)]
    [InlineData(1, 0.0)]
    [InlineData(3_000_000, 0.0)]
    [InlineData(300_000, 0.05)]
    public async Task SendsAndReceivesBodies(int size, double trouble)
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapPost("/hash", static async context =>
        {
            var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body);
            context.Response.Headers["x-hash"] = Convert.ToHexString(SHA256.HashData(body.ToArray()));
            await context.Response.Body.WriteAsync(body.ToArray());
        }));
        using var relay = new UdpRelay(server.EndPoint, loss: trouble, reorder: trouble, duplicate: trouble);
        using var connection = await ConnectAsync(relay.EndPoint);
        var data = RandomNumberGenerator.GetBytes(size);

        using var response = await SendAsync(connection, HttpMethod.Post, server.Url("/hash"), new ByteArrayContent(data));

        Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), response.Headers.GetValues("x-hash").Single());
        Assert.Equal(data, await response.Content.ReadAsByteArrayAsync(Cancellation));
    }

    [Fact]
    public async Task RunsRequestsAtTheSameTime()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapGet("/{id}", static async (int id) =>
        {
            await Task.Delay(id % 7);
            return new string((char)('a' + (id % 26)), 1000 + id);
        }));
        using var relay = new UdpRelay(server.EndPoint, loss: 0.02, reorder: 0.05);
        using var connection = await ConnectAsync(relay.EndPoint);

        await Task.WhenAll(Enumerable.Range(0, 250).Select(async id =>
        {
            using var response = await SendAsync(connection, HttpMethod.Get, server.Url($"/{id}"));
            Assert.Equal(new string((char)('a' + (id % 26)), 1000 + id), await response.Content.ReadAsStringAsync(Cancellation));
        }));
        Assert.NotNull(connection.IdleTime);
    }

    [Fact]
    public async Task ReadsTrailers()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapGet("/", static async context =>
        {
            context.Response.DeclareTrailer("x-end");
            await context.Response.WriteAsync("body");
            context.Response.AppendTrailer("x-end", "yes");
        }));
        using var connection = await ConnectAsync(server.EndPoint);

        using var response = await SendAsync(connection, HttpMethod.Get, server.Url("/"));
        await response.Content.ReadAsStringAsync(Cancellation);

        Assert.Equal("yes", response.TrailingHeaders.GetValues("x-end").Single());
    }

    [Theory]
    [InlineData("HEAD", 200)]
    [InlineData("GET", 204)]
    [InlineData("GET", 304)]
    public async Task HandlesResponsesWithoutBody(string method, int status)
    {
        await using var server = await KestrelHttp3Server.StartAsync(app => app.Run(context =>
        {
            context.Response.StatusCode = status;
            if (status != 204)
            {
                context.Response.ContentLength = 100;
            }

            return Task.CompletedTask;
        }));
        using var connection = await ConnectAsync(server.EndPoint);

        using var response = await SendAsync(connection, new HttpMethod(method), server.Url("/"));

        Assert.Equal(status, (int)response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(Cancellation));
        while (connection.IdleTime is null)
        {
            await Task.Delay(5, Cancellation);
        }
    }

    [Fact]
    public async Task CancellationResetsTheStreamOnly()
    {
        var aborted = new TaskCompletionSource();
        await using var server = await KestrelHttp3Server.StartAsync(app =>
        {
            app.MapGet("/slow", async context =>
            {
                context.RequestAborted.Register(aborted.SetResult);
                await Task.Delay(Timeout.Infinite, context.RequestAborted);
            });
            app.MapGet("/fast", static () => "ok");
        });
        using var connection = await ConnectAsync(server.EndPoint);
        using var cancel = new CancellationTokenSource();
        var pending = connection.SendAsync(new HttpRequestMessage(HttpMethod.Get, server.Url("/slow")), RequestKind.Fetch, null, cancel.Token);
        await Task.Delay(100, Cancellation);

        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await aborted.Task.WaitAsync(TimeSpan.FromSeconds(5), Cancellation);
        using var response = await SendAsync(connection, HttpMethod.Get, server.Url("/fast"));
        Assert.Equal("ok", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task DisposingAResponseEarlyFreesItsStream()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapGet("/", static async context =>
        {
            while (!context.RequestAborted.IsCancellationRequested)
            {
                await context.Response.Body.WriteAsync(new byte[10_000], context.RequestAborted);
            }
        }));
        using var connection = await ConnectAsync(server.EndPoint);

        // More data than the connection window, were it never credited back.
        for (var i = 0; i < 20; i++)
        {
            using var response = await SendAsync(connection, HttpMethod.Get, server.Url("/"));
            await using var body = await response.Content.ReadAsStreamAsync(Cancellation);
            await body.ReadExactlyAsync(new byte[500_000], Cancellation);
        }

        Assert.NotNull(connection.IdleTime);
        Assert.True(connection.IsReusable);
    }

    /// <summary>The server answers without reading the body, then asks for it to stop.</summary>
    [Fact]
    public async Task TakesAnEarlyAnswer()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapPost("/", static context =>
        {
            context.Features.GetRequiredFeature<IHttpMaxRequestBodySizeFeature>().MaxRequestBodySize = 10;
            context.Response.StatusCode = 413;
            return context.Response.WriteAsync("too large");
        }));
        using var connection = await ConnectAsync(server.EndPoint);

        using var response = await SendAsync(connection, HttpMethod.Post, server.Url("/"), new ByteArrayContent(new byte[5_000_000]));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal("too large", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task ReportsAFailingRequestBody()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapPost("/", static async context =>
            await context.Request.Body.CopyToAsync(Stream.Null)));
        using var connection = await ConnectAsync(server.EndPoint);

        await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(connection, HttpMethod.Post, server.Url("/"), new FailingContent()));

        Assert.True(connection.IsReusable);
    }

    [Fact]
    public async Task StopsUsingAConnectionThatGoesAway()
    {
        var release = new TaskCompletionSource();
        await using var server = await KestrelHttp3Server.StartAsync(app =>
        {
            app.MapGet("/slow", async context =>
            {
                await context.Response.Body.FlushAsync();
                await release.Task;
                await context.Response.WriteAsync("done");
            });
        });
        using var connection = await ConnectAsync(server.EndPoint);
        using var response = await SendAsync(connection, HttpMethod.Get, server.Url("/slow"));

        var stopping = server.DisposeAsync();
        while (connection.IsReusable)
        {
            await Task.Delay(5, Cancellation);
        }

        release.SetResult();
        Assert.Equal("done", await response.Content.ReadAsStringAsync(Cancellation));
        await Assert.ThrowsAsync<StaleConnectionException>(() => SendAsync(connection, HttpMethod.Get, server.Url("/slow")));
        await stopping;
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("GET")]
    public async Task ReplaysWhatAGoAwayRejects(string method)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(static async connection =>
        {
            var control = await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            await ScriptedHttp3Server.RequestAsync(connection);
            await control.WriteAsync(new byte[] { 0x07, 0x01, 0x00 });
        });
        using var connection = await ConnectAsync(server.EndPoint);

        await Assert.ThrowsAsync<StaleConnectionException>(() => SendAsync(connection, new HttpMethod(method), Url(server.EndPoint)));

        Assert.False(connection.IsReusable);
    }

    [Theory]
    [InlineData(Http3ErrorCode.RequestRejected, true)]
    [InlineData(Http3ErrorCode.VersionFallback, true)]
    [InlineData(Http3ErrorCode.InternalError, false)]
    public async Task ReplaysOnlyWhatWasntProcessed(long code, bool replayed)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(async connection =>
        {
            await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            var stream = await ScriptedHttp3Server.RequestAsync(connection);
            stream.Abort(System.Net.Quic.QuicAbortDirection.Both, code);
        });
        using var connection = await ConnectAsync(server.EndPoint);

        var error = await Assert.ThrowsAnyAsync<Exception>(() => SendAsync(connection, HttpMethod.Post, Url(server.EndPoint)));

        Assert.IsType(replayed ? typeof(StaleConnectionException) : typeof(HttpRequestException), error);
        Assert.Equal(code == Http3ErrorCode.VersionFallback, connection.WantsFallback);
    }

    [Theory]
    [InlineData("GET", true)]
    [InlineData("POST", false)]
    public async Task ReplaysSafeRequestsWhenTheConnectionDies(string method, bool replayed)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(static async connection =>
        {
            await ScriptedHttp3Server.RequestAsync(connection);
            await connection.CloseAsync(Http3ErrorCode.NoError);
        });
        using var connection = await ConnectAsync(server.EndPoint);

        var error = await Assert.ThrowsAnyAsync<Exception>(() => SendAsync(connection, new HttpMethod(method), Url(server.EndPoint)));

        Assert.IsType(replayed ? typeof(StaleConnectionException) : typeof(HttpRequestException), error);
        Assert.False(connection.IsReusable);
    }

    [Fact]
    public async Task SkipsInterimResponsesAndUnknownFrames()
    {
        byte[] response = [0x21, 0x02, 0xAA, 0xBB, .. Headers((":status", "103"), ("link", "</a>")), .. Ok, 0x40, 0x5F, 0x00, 0x00, 0x02, .. "hi"u8, 0x00, 0x00];
        await using var server = await ScriptedHttp3Server.StartAsync(response, [.. ScriptedHttp3Server.Control, 0x40, 0x40, 0x01, 0x00], [0x21, 0x01, 0x02], [0x21]);
        using var connection = await ConnectAsync(server.EndPoint);

        using var result = await SendAsync(connection, HttpMethod.Get, Url(server.EndPoint));

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Empty(result.Headers);
        Assert.Equal("hi", await result.Content.ReadAsStringAsync(Cancellation));
    }

    /// <summary>Kestrel has no QPACK dynamic table: a response that waits for one.</summary>
    [Fact]
    public async Task DecodesDynamicTableReferences()
    {
        await using var server = await ScriptedHttp3Server.StartAsync(static async connection =>
        {
            await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            var encoder = await ScriptedHttp3Server.OpenAsync(connection, [0x02]);
            var stream = await ScriptedHttp3Server.RequestAsync(connection);

            // :status 200 (static 25), then relative index 0.
            await stream.WriteAsync(new byte[] { 0x01, 0x04, 0x02, 0x00, 0xD9, 0x80 }, completeWrites: true);
            await Task.Delay(50);
            await encoder.WriteAsync(new byte[] { 0x3F, 0xBD, 0x01, 0x43, (byte)'x', (byte)'-', (byte)'a', 0x01, (byte)'1' });
        });
        using var connection = await ConnectAsync(server.EndPoint);

        using var response = await SendAsync(connection, HttpMethod.Get, Url(server.EndPoint));

        Assert.Equal("1", response.Headers.GetValues("x-a").Single());
    }

    public static TheoryData<string, byte[][], long> BrokenConnections => new()
    {
        { "control stream without SETTINGS", [[0x00, 0x07, 0x01, 0x00]], Http3ErrorCode.MissingSettings },
        { "second SETTINGS", [[.. ScriptedHttp3Server.Control, 0x04, 0x00]], Http3ErrorCode.FrameUnexpected },
        { "HTTP/2 setting", [[0x00, 0x04, 0x02, 0x04, 0x01]], Http3ErrorCode.SettingsError },
        { "repeated setting", [[0x00, 0x04, 0x04, 0x01, 0x01, 0x01, 0x02]], Http3ErrorCode.SettingsError },
        { "truncated setting", [[0x00, 0x04, 0x01, 0x01]], Http3ErrorCode.FrameError },
        { "huge SETTINGS", [[0x00, 0x04, 0xBF, 0xFF, 0xFF, 0xFF]], Http3ErrorCode.ExcessiveLoad },
        { "two control streams", [ScriptedHttp3Server.Control, ScriptedHttp3Server.Control], Http3ErrorCode.StreamCreationError },
        { "DATA on the control stream", [[.. ScriptedHttp3Server.Control, 0x00, 0x00]], Http3ErrorCode.FrameUnexpected },
        { "HTTP/2 PING", [[.. ScriptedHttp3Server.Control, 0x06, 0x00]], Http3ErrorCode.FrameUnexpected },
        { "MAX_PUSH_ID", [[.. ScriptedHttp3Server.Control, 0x0D, 0x01, 0x00]], Http3ErrorCode.FrameUnexpected },
        { "CANCEL_PUSH", [[.. ScriptedHttp3Server.Control, 0x03, 0x01, 0x00]], Http3ErrorCode.IdError },
        { "GOAWAY with a server stream", [[.. ScriptedHttp3Server.Control, 0x07, 0x01, 0x03]], Http3ErrorCode.IdError },
        { "empty GOAWAY", [[.. ScriptedHttp3Server.Control, 0x07, 0x00]], Http3ErrorCode.FrameError },
        { "push stream", [ScriptedHttp3Server.Control, [0x01, 0x00]], Http3ErrorCode.IdError },
        { "encoder stream nonsense", [ScriptedHttp3Server.Control, [0x02, 0x80, 0x00]], Http3ErrorCode.QpackEncoderStreamError },
        { "decoder stream nonsense", [ScriptedHttp3Server.Control, [0x03, 0x44, 0x01]], Http3ErrorCode.QpackDecoderStreamError },
    };

    [Theory]
    [MemberData(nameof(BrokenConnections))]
    public async Task ClosesBrokenConnections(string what, byte[][] streams, long expected)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(async connection =>
        {
            foreach (var bytes in streams)
            {
                await ScriptedHttp3Server.OpenAsync(connection, bytes);
            }

            while (true)
            {
                await connection.AcceptInboundStreamAsync();
            }
        });
        using var connection = await ConnectAsync(server.EndPoint);

        Assert.True(expected == await server.ClientError.WaitAsync(TimeSpan.FromSeconds(10), Cancellation), what);

        Assert.False(connection.IsReusable);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task ClosesWhenACriticalStreamEnds(int how)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(async connection =>
        {
            var control = await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            await Task.Delay(50);
            if (how == 0)
            {
                control.CompleteWrites();
            }
            else
            {
                control.Abort(System.Net.Quic.QuicAbortDirection.Write, 0x100);
            }

            while (true)
            {
                await connection.AcceptInboundStreamAsync();
            }
        });
        using var connection = await ConnectAsync(server.EndPoint);

        Assert.Equal(Http3ErrorCode.ClosedCriticalStream, await server.ClientError.WaitAsync(TimeSpan.FromSeconds(10), Cancellation));
    }

    [Fact]
    public async Task RefusesAGoAwayThatTakesBackTheLast()
    {
        await using var server = await ScriptedHttp3Server.StartAsync(static async connection =>
        {
            var control = await ScriptedHttp3Server.OpenAsync(connection, ScriptedHttp3Server.Control);
            await ScriptedHttp3Server.RequestAsync(connection);
            await control.WriteAsync(new byte[] { 0x07, 0x01, 0x04, 0x07, 0x01, 0x08 });
        });
        using var connection = await ConnectAsync(server.EndPoint);

        await Assert.ThrowsAnyAsync<Exception>(() => SendAsync(connection, HttpMethod.Post, Url(server.EndPoint)));

        Assert.Equal(Http3ErrorCode.IdError, await server.ClientError.WaitAsync(TimeSpan.FromSeconds(10), Cancellation));
    }

    public static TheoryData<string, byte[]> BrokenResponses => new()
    {
        { "nothing", [] },
        { "DATA first", [0x00, 0x01, 0x00, .. Ok] },
        { "no status", Headers(("server", "x")) },
        { "status not first", Headers(("server", "x"), (":status", "200")) },
        { "two statuses", Headers((":status", "200"), (":status", "200")) },
        { "bad status", Headers((":status", "2x0")) },
        { "101", Headers((":status", "101")) },
        { "request pseudo-header", Headers((":status", "200"), (":path", "/")) },
        { "upper case", Headers((":status", "200"), ("Server", "x")) },
        { "line break", Headers((":status", "200"), ("server", "x\r\ny: z")) },
        { "two lengths", Headers((":status", "200"), ("content-length", "1"), ("content-length", "2")) },
        { "PUSH_PROMISE", [0x05, 0x01, 0x00] },
        { "SETTINGS", [0x04, 0x00] },
        { "truncated frame", [0x01, 0x20, 0x00] },
        { "huge HEADERS", [0x01, 0xBF, 0xFF, 0xFF, 0xFF, 0x00] },
        { "bad QPACK", [0x01, 0x03, 0x00, 0x00, 0x80] },
    };

    [Theory]
    [MemberData(nameof(BrokenResponses))]
    public async Task RefusesBrokenResponses(string what, byte[] response)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(response, ScriptedHttp3Server.Control);
        using var connection = await ConnectAsync(server.EndPoint);

        var error = await Record.ExceptionAsync(() => SendAsync(connection, HttpMethod.Get, Url(server.EndPoint)));

        Assert.True(error is HttpRequestException, $"{what}: {error}");
    }

    public static TheoryData<string, byte[]> BrokenBodies => new()
    {
        { "too short", [.. Headers((":status", "200"), ("content-length", "5")), 0x00, 0x02, .. "hi"u8] },
        { "too long", [.. Headers((":status", "200"), ("content-length", "1")), 0x00, 0x02, .. "hi"u8] },
        { "truncated DATA", [.. Ok, 0x00, 0x05, .. "hi"u8] },
        { "DATA after trailers", [.. Ok, .. Headers(("a", "b")), 0x00, 0x00] },
        { "pseudo-header in trailers", [.. Ok, .. Headers((":status", "200"))] },
        { "GOAWAY", [.. Ok, 0x07, 0x01, 0x00] },
    };

    [Theory]
    [MemberData(nameof(BrokenBodies))]
    public async Task RefusesBrokenBodies(string what, byte[] response)
    {
        await using var server = await ScriptedHttp3Server.StartAsync(response, ScriptedHttp3Server.Control);
        using var connection = await ConnectAsync(server.EndPoint);
        using var result = await SendAsync(connection, HttpMethod.Get, Url(server.EndPoint));

        var error = await Record.ExceptionAsync(() => result.Content.ReadAsByteArrayAsync(Cancellation));

        Assert.True(error is HttpRequestException or HttpIOException, $"{what}: {error}");
        Assert.NotNull(connection.IdleTime);
    }

    private static Uri Url(IPEndPoint endpoint) => new($"https://{endpoint}/");

    private static byte[] Headers(params (string Name, string Value)[] headers) =>
        Http3Frame.Create(Http3FrameType.Headers, QpackEncoder.Encode([.. headers.Select(static header => new KeyValuePair<string, string>(header.Name, header.Value))]));

    private static Task<HttpResponseMessage> SendAsync(Http3Connection connection, HttpMethod method, Uri uri, HttpContent? content = null) =>
        connection.SendAsync(new HttpRequestMessage(method, uri) { Content = content }, RequestKind.Fetch, null, Cancellation);

    private static async Task<Http3Connection> ConnectAsync(IPEndPoint endpoint)
    {
        var random = new SecureRandom();
        var http3 = Http3TestProfile.Http3();
        var profile = BuiltInProfiles.Chrome154Windows with { Http3 = http3 };
        var quic = await QuicConnection.ConnectAsync(
            endpoint,
            new QuicConnectionOptions(endpoint.Address.ToString(), http3.Tls, http3.Quic, new ClientHelloEncoder(random).ForConnection(), new TrustAnyCertificate(), random),
            Cancellation);
        return await Http3Connection.OpenAsync(
            new Route(new Origin("https", endpoint.Address.ToString(), endpoint.Port), null), profile, quic, NullLogger.Instance, Cancellation);
    }

    private sealed class FailingContent : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("start"));
            throw new InvalidOperationException("No more.");
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
