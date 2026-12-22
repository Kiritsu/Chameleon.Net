using System.IO.Compression;
using System.Net;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Chameleon.Net.Tests.Http;

/// <summary><see cref="HttpClient.Send(HttpRequestMessage)"/> and synchronous reads of the response.</summary>
public sealed class SynchronousSendTests
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(20);

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    /// <summary>The caller's only thread is blocked in Send, so anything posted back to it would never run. The request content does post
    /// back: it awaits without ConfigureAwait, as application code does.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task DoesNotDeadlockOnASingleThreadedCaller(bool http2, bool limitedScheduler)
    {
        await using var http1Server = new LoopbackHttpServer(static request => Reply.Ok(request.BodyText));
        await using var http2Server = await StartHttp2Async();
        using var client = Client(http2);
        var url = http2 ? http2Server.Url("/echo") : http1Server.Url("/echo");

        // Twice: on a new connection, then on the pooled one.
        await RunOnBlockedCallerAsync(limitedScheduler, () =>
        {
            for (var i = 0; i < 2; i++)
            {
                using var request = Request(HttpMethod.Post, url, http2);
                request.Content = new ContextCapturingContent("payload");
                using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, CancellationToken);
                using var reader = new StreamReader(response.Content.ReadAsStream(CancellationToken));
                Assert.Equal("payload", reader.ReadToEnd());
            }
        });
    }

    [Theory]
    [InlineData("/length", "body")]
    [InlineData("/chunked", "chunked body")]
    [InlineData("/close", "until close")]
    [InlineData("/gzip", "compressed")]
    public async Task EveryHttp1BodyReadsSynchronously(string path, string expected)
    {
        await using var server = new LoopbackHttpServer(static request => request.Path switch
        {
            "/chunked" => Reply.Raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nchunked \r\n4\r\nbody\r\n0\r\n\r\n"),
            "/close" => Reply.Raw("HTTP/1.1 200 OK\r\n\r\nuntil close", close: true),
            "/gzip" => GzipReply("compressed"),
            _ => Reply.Ok("body"),
        });
        using var client = Client();

        Assert.Equal(expected, SendAndRead(client, server.Url(path), HttpCompletionOption.ResponseHeadersRead));
        Assert.Equal(expected, SendAndRead(client, server.Url(path), HttpCompletionOption.ResponseContentRead));
    }

    [Fact]
    public async Task WorksOverTls()
    {
        using var certificate = TestCertificates.SelfSigned();
        await using var server = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "over tls"), certificate: certificate);
        using var client = new HttpClient(new ChameleonHttpMessageHandler(
            BuiltInProfiles.OkHttp4Android13, new ChameleonOptions { CertificateValidator = new TrustAnyCertificate() }));

        await RunOnBlockedCallerAsync(limitedScheduler: false, () =>
            Assert.Equal("over tls", SendAndRead(client, server.Url("/"), HttpCompletionOption.ResponseContentRead)));
    }

    [Fact]
    public async Task RedirectsAreFollowed()
    {
        await using var server = new LoopbackHttpServer(static request => request.Path == "/start"
            ? Reply.Status("302 Found", string.Empty, "Location: /end")
            : Reply.Ok("done"));
        using var client = Client();

        Assert.Equal("done", SendAndRead(client, server.Url("/start"), HttpCompletionOption.ResponseContentRead));
    }

    /// <summary>The exception itself, not an <see cref="AggregateException"/>.</summary>
    [Fact]
    public async Task FailuresSurfaceUnwrapped()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Raw("nonsense\r\n\r\n"));
        using var client = Client();
        using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));

        Assert.Throws<HttpRequestException>(() => client.Send(request, CancellationToken));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TimeoutInterruptsTheBlockedCaller(bool headersArrive)
    {
        await using var server = new LoopbackHttpServer(_ => headersArrive
            ? Reply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf")
            : Reply.None);
        using var client = Client();
        client.Timeout = TimeSpan.FromMilliseconds(500);

        await RunOnBlockedCallerAsync(limitedScheduler: false, () =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
            Assert.IsType<TimeoutException>(Assert.Throws<TaskCanceledException>(() => client.Send(request, CancellationToken)).InnerException);
        });
    }

    private static string SendAndRead(HttpClient client, Uri url, HttpCompletionOption completion)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        using var response = client.Send(request, completion, CancellationToken);
        using var reader = new StreamReader(response.Content.ReadAsStream(CancellationToken));
        return reader.ReadToEnd();
    }

    /// <summary>Runs <paramref name="action"/> where nothing else can run until it returns: on a thread whose context is never pumped, or
    /// on a scheduler limited to one task at a time.</summary>
    private static async Task RunOnBlockedCallerAsync(bool limitedScheduler, Action action)
    {
        if (limitedScheduler)
        {
            var exclusive = new ConcurrentExclusiveSchedulerPair().ExclusiveScheduler;
            await Task.Factory.StartNew(action, CancellationToken, TaskCreationOptions.LongRunning, exclusive).WaitAsync(Deadline, CancellationToken);
            return;
        }

        var finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new NeverPumpedContext());
            try
            {
                action();
                finished.SetResult();
            }
            catch (Exception exception)
            {
                finished.SetException(exception);
            }
        })
        {
            IsBackground = true,
        };
        thread.Start();
        await finished.Task.WaitAsync(Deadline, CancellationToken);
    }

    private static HttpRequestMessage Request(HttpMethod method, Uri url, bool http2) => new(method, url)
    {
        Version = http2 ? HttpVersion.Version20 : HttpVersion.Version11,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    private static HttpClient Client(bool http2 = false) => new(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13))
    {
        DefaultRequestVersion = http2 ? HttpVersion.Version20 : HttpVersion.Version11,
    };

    private static Task<KestrelHttp2Server> StartHttp2Async() => KestrelHttp2Server.StartAsync(static app => app.MapPost("/echo", static async (HttpContext context) =>
    {
        using var reader = new StreamReader(context.Request.Body);
        return await reader.ReadToEndAsync();
    }));

    private static Reply GzipReply(string text)
    {
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionMode.Compress, leaveOpen: true))
        {
            gzip.Write(Encoding.UTF8.GetBytes(text));
        }

        return new Reply([
            .. Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {compressed.Length}\r\n\r\n"),
            .. compressed.ToArray(),
        ]);
    }

    private sealed class NeverPumpedContext : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state)
        {
        }
    }

    private sealed class ContextCapturingContent(string text) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await Task.Yield();
            await stream.WriteAsync(Encoding.UTF8.GetBytes(text));
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
