using System.Collections.Concurrent;
using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Chameleon.Net.Tests.Http;

/// <summary>Simultaneous requests to an origin without a connection: who connects, who waits, and what happens when that connect ends badly.</summary>
public sealed class SharedConnectTests
{
    private static readonly ClientProfile Browser = BuiltInProfiles.Chrome159Windows;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ParallelColdStartRequestsShareOneHttp2Connection()
    {
        using var certificate = TestCertificates.SelfSigned();
        var gate = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId, certificate: certificate, onAccepted: _ => gate.Task);
        using var client = Client(Browser);

        var requests = Enumerable.Range(0, 20).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)).ToList();
        await WaitUntilAsync(() => server.ConnectionCount > 0);
        gate.SetResult();
        var connections = await Task.WhenAll(requests);

        Assert.Single(connections.Distinct());
        Assert.Equal(1, server.ConnectionCount);
    }

    [Fact]
    public async Task PriorKnowledgeRequestsShareOneConnectionToo()
    {
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId);
        using var client = Client(Browser);
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;

        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)));

        Assert.Equal(1, server.ConnectionCount);
    }

    /// <summary>OkHttp's calls each connect, then all use the first HTTP/2 connection.</summary>
    [Fact]
    public async Task OkHttpRequestsRaceToConnect()
    {
        using var certificate = TestCertificates.SelfSigned();
        var accepted = new CountdownEvent(4);
        var gate = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId, certificate: certificate, onAccepted: _ =>
        {
            accepted.Signal();
            return gate.Task;
        });
        using var client = Client(BuiltInProfiles.OkHttp4Android13);

        var requests = Enumerable.Range(0, 4).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)).ToList();
        await WaitUntilAsync(() => accepted.IsSet);
        gate.SetResult();
        var connections = await Task.WhenAll(requests);

        Assert.Single(connections.Distinct());
        Assert.Equal(4, server.ConnectionCount);
    }

    /// <summary>The first request takes the shared connection; the others open theirs without waiting for each other.</summary>
    [Fact]
    public async Task RequestsOpenTheirOwnConnectionsWhenTheServerChoosesHttp11()
    {
        using var certificate = TestCertificates.SelfSigned();
        using var allArrived = new CountdownEvent(5);
        await using var server = new LoopbackHttpServer(
            _ =>
            {
                allArrived.Signal();
                return allArrived.Wait(TimeSpan.FromSeconds(10)) ? Reply.Ok("ok") : Reply.Status("500 Timeout", string.Empty);
            },
            certificate);
        using var client = Client(Browser);

        for (var round = 0; round < 2; round++)
        {
            allArrived.Reset();
            await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)));
        }

        Assert.Equal([0, 1, 2, 3, 4], server.Requests.Select(static r => r.Connection).Distinct().Order());
        Assert.Equal(10, server.Requests.Count);
    }

    [Fact]
    public async Task CancelingTheRequestThatStartedTheConnectLeavesTheOthersWaiting()
    {
        using var certificate = TestCertificates.SelfSigned();
        var gate = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId, certificate: certificate, onAccepted: _ => gate.Task);
        using var client = Client(Browser);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

        var first = client.GetStringAsync(server.Url("/"), cancellation.Token);
        await WaitUntilAsync(() => server.ConnectionCount == 1);
        var others = Enumerable.Range(0, 3).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)).ToList();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        gate.SetResult();
        await Task.WhenAll(others);

        Assert.Equal(1, server.ConnectionCount);
    }

    [Fact]
    public async Task AConnectEveryRequestGaveUpOnIsAbandoned()
    {
        using var certificate = TestCertificates.SelfSigned();
        var never = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(
            ConnectionId, certificate: certificate, onAccepted: number => number == 1 ? never.Task : Task.CompletedTask);
        using var client = Client(Browser);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

        var abandoned = Enumerable.Range(0, 3).Select(_ => client.GetStringAsync(server.Url("/"), cancellation.Token)).ToList();
        await WaitUntilAsync(() => server.ConnectionCount == 1);
        await cancellation.CancelAsync();
        foreach (var request in abandoned)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        }

        await client.GetStringAsync(server.Url("/"), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
        Assert.Equal(2, server.ConnectionCount);
        never.SetResult();
    }

    [Fact]
    public async Task AFailedConnectFailsItsRequestsAndTheNextOneTriesAgain()
    {
        using var certificate = TestCertificates.SelfSigned();
        var gate = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId, certificate: certificate, onAccepted: async number =>
        {
            if (number == 1)
            {
                await gate.Task;
                throw new IOException("Refused by the test.");
            }
        });
        using var client = Client(Browser);

        var requests = Enumerable.Range(0, 3).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)).ToList();
        await WaitUntilAsync(() => server.ConnectionCount == 1);
        gate.SetResult();
        foreach (var request in requests)
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => request);
        }

        await client.GetStringAsync(server.Url("/"), CancellationToken);
        Assert.Equal(2, server.ConnectionCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposingTheHandlerEndsPendingConnects(bool parallelConnects)
    {
        using var certificate = TestCertificates.SelfSigned();
        var never = new TaskCompletionSource();
        await using var server = await KestrelHttp2Server.StartAsync(ConnectionId, certificate: certificate, onAccepted: _ => never.Task);
        var handler = new ChameleonHttpMessageHandler(Browser with { Http2 = Browser.Http2 with { ParallelConnects = parallelConnects } }, Options());
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);

        var requests = Enumerable.Range(0, 3).Select(async _ =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, server.Url("/"));
            return await invoker.SendAsync(request, CancellationToken);
        }).ToList();
        await WaitUntilAsync(() => server.ConnectionCount == (parallelConnects ? 3 : 1));
        handler.Dispose();

        foreach (var request in requests)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(() => request.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken));
        }

        never.SetResult();
    }

    [Fact]
    public async Task MaxConnectionsPerServerLimitsHttp11Connections()
    {
        var busy = 0;
        var seen = new ConcurrentBag<int>();
        await using var server = new LoopbackHttpServer(_ =>
        {
            seen.Add(Interlocked.Increment(ref busy));
            Thread.Sleep(20);
            Interlocked.Decrement(ref busy);
            return Reply.Ok("ok");
        });
        var options = Options();
        options.MaxConnectionsPerServer = 2;
        using var client = Client(Browser, options);
        using var held = await client.GetAsync(server.Url("/held"), HttpCompletionOption.ResponseHeadersRead, CancellationToken);

        // The unread response keeps one of the two connections.
        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)));
        Assert.Equal(1, seen.Max());

        await held.Content.ReadAsStringAsync(CancellationToken);
        await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => client.GetStringAsync(server.Url("/"), CancellationToken)));
        Assert.Equal([0, 1], server.Requests.Select(static r => r.Connection).Distinct().Order());
    }

    [Fact]
    public async Task ARequestWaitingForAConnectionSlotCanBeCanceled()
    {
        await using var server = new LoopbackHttpServer(static _ => Reply.Ok("ok"));
        var options = Options();
        options.MaxConnectionsPerServer = 1;
        using var client = Client(Browser, options);
        using var held = await client.GetAsync(server.Url("/held"), HttpCompletionOption.ResponseHeadersRead, CancellationToken);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

        var waiting = client.GetStringAsync(server.Url("/"), cancellation.Token);
        cancellation.CancelAfter(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        held.Dispose();

        await client.GetStringAsync(server.Url("/"), CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
    }

    private static void ConnectionId(WebApplication app) => app.MapGet("/", static (HttpContext context) => context.Connection.Id);

    private static ChameleonOptions Options() => new() { CertificateValidator = new TrustAnyCertificate() };

    private static HttpClient Client(ClientProfile profile, ChameleonOptions? options = null) => new(new ChameleonHttpMessageHandler(profile, options ?? Options()));

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20, CancellationToken);
        }

        // Requests started just before get to where they wait.
        await Task.Delay(100, CancellationToken);
    }
}
