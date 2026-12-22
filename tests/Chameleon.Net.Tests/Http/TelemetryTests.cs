using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Chameleon.Net.Tests.Http;

/// <summary>Spans and <c>http.client.*</c> metrics. Listeners are process-wide and other tests run at the same time, so each test only looks at
/// what names its own server's port.</summary>
public sealed class TelemetryTests
{
    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task SpanFollowsTheSemanticConventions()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        using var spans = new SpanRecorder(server.Port);
        using var client = Client();
        using var parent = new Activity("parent").Start();

        await client.GetStringAsync(new Uri($"http://user:secret@127.0.0.1:{server.Port}/path?token=secret#secret"), CancellationToken);

        var span = Assert.Single(spans.Ended);
        Assert.Equal("GET", span.DisplayName);
        Assert.Equal(ActivityKind.Client, span.Kind);
        Assert.Equal(parent.SpanId, span.ParentSpanId);
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Equal(
            new SortedDictionary<string, object?>
            {
                ["http.request.method"] = "GET",
                ["http.response.status_code"] = 200,
                ["network.protocol.version"] = "1.1",
                ["server.address"] = "127.0.0.1",
                ["server.port"] = server.Port,
                ["url.full"] = $"http://127.0.0.1:{server.Port}/path?*",
                ["url.scheme"] = "http",
            },
            new SortedDictionary<string, object?>(span.TagObjects.ToDictionary()));
        Assert.Same(parent, Activity.Current);
    }

    [Fact]
    public async Task ErrorStatusAndUnknownMethodAreReported()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Status("503 Service Unavailable", string.Empty));
        using var spans = new SpanRecorder(server.Port);
        using var client = Client();

        using var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod("PURGE"), server.Url("/")), CancellationToken);

        var span = Assert.Single(spans.Ended);
        Assert.Equal("HTTP", span.DisplayName);
        Assert.Equal("_OTHER", span.GetTagItem("http.request.method"));
        Assert.Equal("PURGE", span.GetTagItem("http.request.method_original"));
        Assert.Equal(503, span.GetTagItem("http.response.status_code"));
        Assert.Equal("503", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task ANavigationRepeatedForClientHintsGetsItsOwnSpan()
    {
        await using var server = new LoopbackHttpServer(static request => request.Path == "/start"
            ? Reply.Status("302 Found", string.Empty, "Location: /end", "Accept-CH: Sec-CH-UA-Arch", "Critical-CH: Sec-CH-UA-Arch")
            : Reply.Ok("done"));
        using var spans = new SpanRecorder(server.Port);
        using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.Chrome159Windows, new ChameleonOptions { RememberClientHints = true }));
        using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/start"));
        request.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate);

        (await client.SendAsync(request, CancellationToken)).Dispose();

        Assert.Equal([302, 302, 200], spans.Ended.Select(static span => span.GetTagItem("http.response.status_code")));
        Assert.Equal([null, 1, 2], spans.Ended.Select(static span => span.GetTagItem("http.request.resend_count")));
    }

    /// <summary>Like HttpClient's own handler: one span per request on the wire, so a redirect shows as two.</summary>
    [Fact]
    public async Task EachRedirectGetsItsOwnSpan()
    {
        await using var server = new LoopbackHttpServer(static request => request.Path == "/start"
            ? Reply.Status("302 Found", string.Empty, "Location: /end")
            : Reply.Ok("done"));
        using var spans = new SpanRecorder(server.Port);
        using var client = Client();

        await client.GetStringAsync(server.Url("/start"), CancellationToken);

        Assert.Equal([302, 200], spans.Ended.Select(static span => span.GetTagItem("http.response.status_code")));
        Assert.Equal([null, 1], spans.Ended.Select(static span => span.GetTagItem("http.request.resend_count")));
    }

    [Fact]
    public async Task ProxyCredentialsAreNeverRecorded()
    {
        await using var proxy = new LoopbackProxy(ProxyKind.HttpConnect, new NetworkCredential("somebody", "else"));
        await using var target = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "unreachable"));
        var port = target.Url("/").Port;
        using var spans = new SpanRecorder(port);
        using var metrics = new MetricRecorder(port);
        using var client = Client(new ChameleonOptions { Proxy = new FixedProxy(proxy.Uri()) { Credentials = new NetworkCredential("proxyuser", "hunter2") } });
        using var request = Http2Request(target.Url("/"));

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, CancellationToken));

        var span = Assert.Single(spans.Ended);
        Assert.Equal("proxy_tunnel_error", span.GetTagItem("error.type"));
        Assert.Empty(span.Events);
        Assert.Null(span.StatusDescription);
        var recorded = string.Join('\n', span.TagObjects.Concat(metrics.All.SelectMany(static m => m.Tags)).Select(static tag => $"{tag.Key}={tag.Value}"));
        Assert.DoesNotContain("proxyuser", recorded, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", recorded, StringComparison.Ordinal);
    }

    /// <summary>With everything on that makes HttpClient propagate a trace: a listener, a current activity, baggage and trace state.</summary>
    [Fact]
    public async Task NoHeaderIsAddedOverHttp1()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        using var spans = new SpanRecorder(server.Port);
        using var client = Client();
        using var parent = TracedParent();

        await client.GetStringAsync(server.Url("/"), CancellationToken);

        Assert.Single(spans.Ended);
        Assert.Equal(["Host", "Connection", "Accept-Encoding", "User-Agent"], Assert.Single(server.Requests).HeaderNames);
    }

    [Fact]
    public async Task NoHeaderIsAddedOverHttp2()
    {
        await using var server = await KestrelHttp2Server.StartAsync(static app =>
            app.MapGet("/", static (HttpContext context) => string.Join(',', context.Request.Headers.Keys.Order(StringComparer.Ordinal))));
        using var spans = new SpanRecorder(server.Url("/").Port);
        using var client = Client();
        using var parent = TracedParent();
        using var request = Http2Request(server.Url("/"));

        using var response = await client.SendAsync(request, CancellationToken);

        Assert.Equal("2", Assert.Single(spans.Ended).GetTagItem("network.protocol.version"));
        Assert.Equal("Accept-Encoding,Host,User-Agent", await response.Content.ReadAsStringAsync(CancellationToken));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MetricsCoverRequestsAndConnections(bool http2)
    {
        await using var http1Server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        await using var http2Server = await KestrelHttp2Server.StartAsync(static app => app.MapGet("/", static () => "ok"));
        var url = http2 ? http2Server.Url("/") : http1Server.Url("/");
        using var metrics = new MetricRecorder(url.Port);

        using (var client = Client())
        {
            for (var i = 0; i < 2; i++)
            {
                using var request = http2 ? Http2Request(url) : new HttpRequestMessage(HttpMethod.Get, url);
                using var response = await client.SendAsync(request, CancellationToken);
            }

            // HTTP/2 streams are released by the connection's read loop, a moment after the response is complete.
            var deadline = Stopwatch.StartNew();
            while (metrics.Sum("http.client.open_connections", "idle") != 1 && deadline.Elapsed < TimeSpan.FromSeconds(5))
            {
                await Task.Delay(10, CancellationToken);
            }

            Assert.Equal(1, metrics.Sum("http.client.open_connections", "idle"));
            Assert.Equal(0, metrics.Sum("http.client.open_connections", "active"));
            Assert.Empty(metrics.Of("http.client.connection.duration"));
        }

        var version = http2 ? "2" : "1.1";
        var durations = metrics.Of("http.client.request.duration");
        Assert.Equal(2, durations.Count);
        Assert.All(durations, measurement =>
        {
            Assert.InRange(measurement.Value, double.Epsilon, 30);
            Assert.Equal(
                new SortedDictionary<string, object?>
                {
                    ["http.request.method"] = "GET",
                    ["http.response.status_code"] = 200,
                    ["network.protocol.version"] = version,
                    ["server.address"] = "127.0.0.1",
                    ["server.port"] = url.Port,
                    ["url.scheme"] = "http",
                },
                new SortedDictionary<string, object?>(measurement.Tags.ToDictionary()));
        });
        Assert.Equal([1, -1, 1, -1], metrics.Of("http.client.active_requests").Select(static m => m.Value));
        Assert.Equal(0, metrics.Sum("http.client.open_connections", "idle"));
        Assert.Equal(version, Assert.Single(metrics.Of("http.client.connection.duration")).Tags["network.protocol.version"]);

        // Only the first request had to wait for a connection.
        Assert.Equal(version, Assert.Single(metrics.Of("http.client.request.time_in_queue")).Tags["network.protocol.version"]);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public async Task MetricsCoverHttp3()
    {
        await using var server = await KestrelHttp3Server.StartAsync(static app => app.MapGet("/", static () => "ok"));
        using var metrics = new MetricRecorder(server.EndPoint.Port);
        var options = new ChameleonOptions { EnableHttp3 = true, CertificateValidator = new TrustAnyCertificate() };
        using (var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.Chrome154Windows with { Http3 = Http3TestProfile.Http3() }, options)))
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/")) { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            (await client.SendAsync(request, CancellationToken)).Dispose();
            var deadline = Stopwatch.StartNew();
            while (metrics.Sum("http.client.open_connections", "idle") != 1 && deadline.Elapsed < TimeSpan.FromSeconds(5))
            {
                await Task.Delay(10, CancellationToken);
            }

            Assert.Equal(1, metrics.Sum("http.client.open_connections", "idle"));
            Assert.Equal(0, metrics.Sum("http.client.open_connections", "active"));
        }

        var closing = Stopwatch.StartNew();
        while (metrics.Of("http.client.connection.duration").Count == 0 && closing.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(10, CancellationToken);
        }

        Assert.Equal(0, metrics.Sum("http.client.open_connections", "idle"));
        foreach (var name in new[] { "http.client.request.duration", "http.client.request.time_in_queue", "http.client.connection.duration" })
        {
            Assert.Equal("3", Assert.Single(metrics.Of(name)).Tags["network.protocol.version"]);
        }
    }

    [Fact]
    public async Task FailedConnectionIsMeasured()
    {
        int port;
        using (var reserved = new TcpListener(IPAddress.Loopback, 0))
        {
            reserved.Start();
            port = ((IPEndPoint)reserved.LocalEndpoint).Port;
        }

        using var metrics = new MetricRecorder(port);
        using var client = Client();

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri($"http://127.0.0.1:{port}/"), CancellationToken));

        var measurement = Assert.Single(metrics.Of("http.client.request.duration"));
        Assert.Equal("connection_error", measurement.Tags["error.type"]);
        Assert.DoesNotContain("http.response.status_code", measurement.Tags.Keys);
        Assert.Equal([1, -1], metrics.Of("http.client.active_requests").Select(static m => m.Value));
        Assert.Empty(metrics.Of("http.client.open_connections"));
    }

    private static HttpClient Client(ChameleonOptions? options = null) => new(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13, options));

    private static HttpRequestMessage Http2Request(Uri url) => new(HttpMethod.Get, url)
    {
        Version = HttpVersion.Version20,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    private static Activity TracedParent()
    {
        var parent = new Activity("parent") { TraceStateString = "vendor=value" };
        parent.AddBaggage("key", "value");
        return parent.Start();
    }

    private sealed class SpanRecorder : IDisposable
    {
        private readonly ConcurrentQueue<Activity> _ended = new();
        private readonly ActivityListener _listener;

        public SpanRecorder(int port)
        {
            _listener = new ActivityListener
            {
                // System.Net.Http too: a span of its own would be a duplicate.
                ShouldListenTo = static source => source.Name is ChameleonTelemetry.ActivitySourceName or "System.Net.Http",
                Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = activity =>
                {
                    if (activity.GetTagItem("server.port") is int serverPort && serverPort == port)
                    {
                        _ended.Enqueue(activity);
                    }
                },
            };
            ActivitySource.AddActivityListener(_listener);
        }

        public IReadOnlyList<Activity> Ended => [.. _ended];

        public void Dispose() => _listener.Dispose();
    }

    private sealed record Measurement(string Name, double Value, IReadOnlyDictionary<string, object?> Tags);

    private sealed class MetricRecorder : IDisposable
    {
        private readonly ConcurrentQueue<Measurement> _measurements = new();
        private readonly MeterListener _listener = new();
        private readonly int _port;

        public MetricRecorder(int port)
        {
            _port = port;
            _listener.InstrumentPublished = static (instrument, listener) =>
            {
                if (instrument.Meter.Name is ChameleonTelemetry.MeterName or "System.Net.Http")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) => Record(instrument, value, tags));
            _listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) => Record(instrument, value, tags));
            _listener.Start();
        }

        public IReadOnlyList<Measurement> All => [.. _measurements];

        public IReadOnlyList<Measurement> Of(string name) => [.. _measurements.Where(measurement => measurement.Name == name)];

        public double Sum(string name, string state) =>
            Of(name).Where(measurement => (string?)measurement.Tags["http.connection.state"] == state).Sum(static measurement => measurement.Value);

        public void Dispose() => _listener.Dispose();

        private void Record(Instrument instrument, double value, ReadOnlySpan<KeyValuePair<string, object?>> tags)
        {
            var recorded = tags.ToArray().ToDictionary();
            if (Convert.ToInt32(recorded.GetValueOrDefault("server.port"), CultureInfo.InvariantCulture) == _port)
            {
                _measurements.Enqueue(new Measurement(instrument.Name, value, recorded));
            }
        }
    }
}
