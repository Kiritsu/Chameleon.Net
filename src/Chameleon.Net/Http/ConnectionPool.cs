using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Http.Http1;
using Chameleon.Net.Http.Http2;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Http;

/// <summary>Per route (origin, proxy and requested profile): one shared HTTP/2 connection, or a stack of idle HTTP/1.1 connections. ALPN
/// decides which one a new connection becomes; until it has, the requests that need one wait for a single connect.</summary>
internal sealed class ConnectionPool : IDisposable
{
    /// <summary>OkHttp's ConnectionPool defaults. Servers usually drop idle connections sooner (60–75 s); a request that meets such a
    /// connection is replayed on a fresh one, as OkHttp does.</summary>
    private static readonly TimeSpan KeepAlive = TimeSpan.FromMinutes(5);

    private const int MaxIdleConnections = 5;

    private const int MaxHttp1Origins = 1024;

    private static readonly TimeSpan CleanupInterval = TimeSpan.FromSeconds(10);

    /// <summary>OkHttp's IDLE_CONNECTION_HEALTHY_NS: past this idle time a connection gets an extensive health check before carrying a
    /// request body it couldn't replay. Without a way to probe a TLS socket here, such requests skip those connections instead.
    /// Settable for tests.</summary>
    internal TimeSpan HealthyIdle { get; set; } = TimeSpan.FromSeconds(10);

    private readonly Lock _idleLock = new();
    private readonly List<Http1Connection> _idleHttp1 = [];
    private readonly List<Http2Connection> _retiredHttp2 = [];
    private readonly ConcurrentDictionary<Route, Http2Connection> _http2 = new();
    private readonly Dictionary<Route, PendingConnect> _pending = [];

    /// <summary>Origins that chose HTTP/1.1 when offered HTTP/2: their requests don't wait to see what a connect negotiates.</summary>
    private readonly ConcurrentDictionary<Origin, bool> _http1Origins = new();
    private readonly ConnectionSlots? _http1Slots;

    /// <summary>Canceled by Dispose. Never disposed itself: connects in progress may still link to it, and it holds no timer.</summary>
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Timer _cleanup;
    private readonly IProfileSelector _profileSelector;
    private readonly ITlsConnectionFactory _tlsConnectionFactory;
    private readonly ProxyRouting _routing;
    private readonly TimeSpan _connectTimeout;
    private readonly ILogger _logger;
    private volatile bool _disposed;

    /// <param name="maxHttp1Connections">In use at once, per route. <see cref="int.MaxValue"/>: no limit.</param>
    public ConnectionPool(
        IProfileSelector profileSelector, ITlsConnectionFactory tlsConnectionFactory, ProxyRouting routing, TimeSpan connectTimeout, ILogger logger,
        int maxHttp1Connections = int.MaxValue)
    {
        _http1Slots = maxHttp1Connections == int.MaxValue ? null : new ConnectionSlots(maxHttp1Connections);
        _profileSelector = profileSelector;
        _tlsConnectionFactory = tlsConnectionFactory;
        _routing = routing;
        _connectTimeout = connectTimeout;
        _logger = logger;
        // Weakly: an undisposed handler and its pool must stay collectable (the Timer then closes itself when it is collected).
        _cleanup = new Timer(
            static state =>
            {
                if (((WeakReference<ConnectionPool>)state!).TryGetTarget(out var pool))
                {
                    pool.Cleanup();
                }
            },
            new WeakReference<ConnectionPool>(this),
            CleanupInterval,
            CleanupInterval);
    }

    /// <param name="http2PriorKnowledge">Cleartext only: speak HTTP/2 without negotiation (h2c).</param>
    /// <param name="replayable">False when the request body can't be sent again: a stale connection can't be retried away then.</param>
    public async Task<IHttpConnection> RentAsync(Route route, bool http2PriorKnowledge, bool replayable, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var secure = HttpUris.IsSecure(route.Origin.Scheme);

        if ((secure || http2PriorKnowledge) && _http2.TryGetValue(route, out var shared))
        {
            if (shared.IsReusable)
            {
                return shared;
            }

            // Going away: in-flight streams finish on their own, new ones go elsewhere; cleanup closes it once idle.
            _http2.TryRemove(new KeyValuePair<Route, Http2Connection>(route, shared));
            lock (_idleLock)
            {
                _retiredHttp2.Add(shared);
            }
        }

        ClientProfile? profile = null;
        if (http2PriorKnowledge || (secure && !_http1Origins.ContainsKey(route.Origin) && !HasIdle(route)))
        {
            var pending = JoinPending(route);
            if (pending is null)
            {
                profile = SelectProfile(route);
                if (!profile.Http2.ParallelConnects && (http2PriorKnowledge || OffersHttp2(profile)))
                {
                    pending = JoinOrStartPending(route, profile, secure, http2PriorKnowledge);
                }
            }

            if (pending is not null && await WaitForAsync(route, pending, cancellationToken).ConfigureAwait(false) is Http2Connection negotiated)
            {
                return negotiated;
            }
        }

        if (http2PriorKnowledge)
        {
            return await ConnectAsync(route, profile ?? SelectProfile(route), secure, http2PriorKnowledge, cancellationToken).ConfigureAwait(false);
        }

        return await RentHttp1Async(route, profile, secure, replayable, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>An open HTTP/2 connection that a WebSocket of this profile can use (RFC 8441): one opened for requests that asked for the
    /// profile, or one the profile selector gave the same profile. The server must have announced extended CONNECT.</summary>
    public Http2Connection? FindForWebSocket(Origin origin, ProxyServer? proxy, ClientProfile profile)
    {
        foreach (var route in (ReadOnlySpan<Route>)[new Route(origin, proxy, profile), new Route(origin, proxy)])
        {
            if (_http2.TryGetValue(route, out var connection) && connection is { IsReusable: true, SupportsExtendedConnect: true } && connection.Profile == profile)
            {
                return connection;
            }
        }

        return null;
    }

    public void Dispose()
    {
        _cleanup.Dispose();

        List<IDisposable> connections;
        lock (_idleLock)
        {
            // Under the lock, so a Release racing with Dispose either lands before the snapshot or sees the flag.
            _disposed = true;
            connections = [.. _idleHttp1, .. _retiredHttp2, .. _http2.Values];
            _idleHttp1.Clear();
            _retiredHttp2.Clear();
            _http2.Clear();
        }

        foreach (var connection in connections)
        {
            connection.Dispose();
        }

        // After the flag: a connect that finishes anyway finds it set and closes its connection.
        _shutdown.Cancel();
    }

    /// <summary>An idle connection, or a new one, once the route is under its connection limit.</summary>
    /// <param name="profile">Already selected for this request, if it was; otherwise selected when a connection has to be opened.</param>
    private async Task<IHttpConnection> RentHttp1Async(Route route, ClientProfile? profile, bool secure, bool replayable, CancellationToken cancellationToken)
    {
        var slot = _http1Slots is null ? null : await AcquireSlotAsync(_http1Slots, route, cancellationToken).ConfigureAwait(false);
        try
        {
            IHttpConnection connection = TakeIdle(route, replayable ? null : HealthyIdle)
                ?? await ConnectAsync(route, profile ?? SelectProfile(route), secure, http2PriorKnowledge: false, cancellationToken).ConfigureAwait(false);
            if (connection is Http1Connection http1 && slot is not null)
            {
                http1.HoldSlot(slot);
                slot = null;
            }

            return connection;
        }
        finally
        {
            slot?.Dispose();
        }
    }

    private async Task<IDisposable> AcquireSlotAsync(ConnectionSlots slots, Route route, CancellationToken cancellationToken)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdown.Token);
        try
        {
            return await slots.AcquireAsync(route, cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw Disposed(exception);
        }
    }

    private ClientProfile SelectProfile(Route route) => route.Profile ?? _profileSelector.SelectForConnection(route.Origin);

    private static bool OffersHttp2(ClientProfile profile) => profile.Tls.Extensions.OfType<AlpnExtension>().Any(static alpn => alpn.Protocols.Contains("h2"));

    private PendingConnect? JoinPending(Route route)
    {
        lock (_idleLock)
        {
            if (_pending.TryGetValue(route, out var pending))
            {
                pending.Waiters++;
            }

            return pending;
        }
    }

    private PendingConnect JoinOrStartPending(Route route, ClientProfile profile, bool secure, bool http2PriorKnowledge)
    {
        lock (_idleLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_pending.TryGetValue(route, out var pending))
            {
                _pending[route] = pending = new PendingConnect();
                var started = pending;
                // Task.Run: connecting runs code that isn't ours (transports, factories), which must not happen under the lock.
                pending.Connected = Task.Run(() => RunPendingAsync(route, started, profile, secure, http2PriorKnowledge), CancellationToken.None);
                // When every request gave up, nobody else looks at the failure.
                _ = pending.Connected.ContinueWith(
                    static task => _ = task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }

            pending.Waiters++;
            return pending;
        }
    }

    private async Task<IHttpConnection> RunPendingAsync(Route route, PendingConnect pending, ClientProfile profile, bool secure, bool http2PriorKnowledge)
    {
        try
        {
            var connection = await ConnectAsync(route, profile, secure, http2PriorKnowledge, pending.Abandoned.Token).ConfigureAwait(false);
            if (connection is Http1Connection http1)
            {
                // It can only serve one request: whichever takes it from the pool first. The others open their own.
                http1.ReportIdle(true);
                Pool(http1);
            }

            return connection;
        }
        finally
        {
            RemovePending(route, pending);
        }
    }

    /// <summary>Waits for the shared connect. A request that is canceled leaves the others waiting; the last one to leave stops the connect.</summary>
    private async Task<IHttpConnection> WaitForAsync(Route route, PendingConnect pending, CancellationToken cancellationToken)
    {
        try
        {
            return await pending.Connected.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            bool abandoned;
            lock (_idleLock)
            {
                abandoned = --pending.Waiters == 0 && !pending.Connected.IsCompleted;
                if (abandoned)
                {
                    // Under the lock, so nobody joins a connect that is about to be canceled.
                    RemovePending(route, pending);
                }
            }

            if (abandoned)
            {
                await pending.Abandoned.CancelAsync().ConfigureAwait(false);
            }
        }
    }

    private void RemovePending(Route route, PendingConnect pending)
    {
        lock (_idleLock)
        {
            if (_pending.TryGetValue(route, out var current) && current == pending)
            {
                _pending.Remove(route);
            }
        }
    }

    private bool HasIdle(Route route)
    {
        lock (_idleLock)
        {
            return _idleHttp1.Exists(connection => connection.Route == route);
        }
    }

    /// <summary>Most recently used first, like OkHttp.</summary>
    /// <param name="maxIdle">Skip (but keep) connections idle for this long or more.</param>
    private Http1Connection? TakeIdle(Route route, TimeSpan? maxIdle)
    {
        List<Http1Connection> broken = [];
        Http1Connection? found = null;
        lock (_idleLock)
        {
            for (var i = _idleHttp1.Count - 1; i >= 0 && found is null; i--)
            {
                var candidate = _idleHttp1[i];
                if (candidate.Route != route || candidate.IdleTime >= maxIdle)
                {
                    continue;
                }

                _idleHttp1.RemoveAt(i);
                if (candidate.IsReusable)
                {
                    found = candidate;
                }
                else
                {
                    broken.Add(candidate);
                }
            }
        }

        broken.ForEach(static connection => connection.Dispose());
        // One that a shared connect left here has carried no request: its failures aren't those of a stale connection.
        if (found is { HasServed: true })
        {
            found.MarkReused();
        }
        else
        {
            found?.ReportIdle(false);
        }

        return found;
    }

    private void Release(Http1Connection connection)
    {
        connection.MarkIdle();
        // Given back once the connection can be found, since the request waiting for the slot looks for an idle one first; but taken from it
        // before, as whoever finds it brings a slot of its own.
        var slot = connection.TakeSlot();
        Pool(connection);
        slot?.Dispose();
    }

    private void Pool(Http1Connection connection)
    {
        bool pooled;
        var overLimit = false;
        lock (_idleLock)
        {
            // Checked under the lock Dispose takes, so a connection released mid-Dispose is never pooled after the final snapshot.
            pooled = !_disposed;
            if (pooled)
            {
                _idleHttp1.Add(connection);
                overLimit = _idleHttp1.Count + _http2.Count > MaxIdleConnections;
            }
        }

        if (!pooled)
        {
            connection.Dispose();
            return;
        }

        // Expiry is the timer's job; only the idle limit needs enforcing right away.
        if (overLimit)
        {
            Cleanup();
        }
    }

    /// <summary>OkHttp's <c>RealConnectionPool.cleanup</c>: close connections idle for the keep-alive duration, then the longest-idle ones
    /// beyond the idle limit. Evicted sockets are closed quietly, without GOAWAY.</summary>
    private void Cleanup()
    {
        var evicted = new List<IDisposable>();
        lock (_idleLock)
        {
            evicted.AddRange(_idleHttp1.Where(static c => !c.IsReusable || c.IdleTime >= KeepAlive));
            _idleHttp1.RemoveAll(evicted.Contains);

            foreach (var retired in _retiredHttp2.Where(static c => c.IdleTime is not null || c.IsClosed).ToList())
            {
                _retiredHttp2.Remove(retired);
                evicted.Add(retired);
            }

            foreach (var (route, connection) in _http2)
            {
                if (connection.IsClosed || connection.TryRetire(KeepAlive))
                {
                    _http2.TryRemove(new KeyValuePair<Route, Http2Connection>(route, connection));
                    evicted.Add(connection);
                }
            }

            var idle = _idleHttp1.Select(static c => (Connection: (IHttpConnection)c, Idle: c.IdleTime))
                .Concat(_http2.Values.Where(static c => c.IdleTime is not null).Select(static c => (Connection: (IHttpConnection)c, Idle: c.IdleTime!.Value)))
                .OrderByDescending(static entry => entry.Idle)
                .ToList();
            for (var excess = idle.Count - MaxIdleConnections; excess > 0 && idle.Count > 0; idle.RemoveAt(0))
            {
                switch (idle[0].Connection)
                {
                    case Http1Connection http1:
                        _idleHttp1.Remove(http1);
                        evicted.Add(http1);
                        excess--;
                        break;
                    case Http2Connection http2 when http2.TryRetire(TimeSpan.Zero):
                        _http2.TryRemove(new KeyValuePair<Route, Http2Connection>(http2.Route, http2));
                        evicted.Add(http2);
                        excess--;
                        break;
                }
            }
        }

        foreach (var connection in evicted)
        {
            connection.Dispose();
        }
    }

    private async Task<IHttpConnection> ConnectAsync(Route route, ClientProfile profile, bool secure, bool http2PriorKnowledge, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _shutdown.Token);
        timeout.CancelAfter(_connectTimeout);

        var origin = route.Origin;
        var forwardProxy = secure || http2PriorKnowledge ? null : _routing.ForwardProxyFor(route.Proxy, profile);
        var transport = _routing.TransportThrough(route.Proxy, profile);
        Stream? stream = null;
        try
        {
            string? protocol;
            var resumed = false;
            if (secure)
            {
                var tls = await _tlsConnectionFactory.ConnectAsync(transport, origin.Host, origin.Port, profile.SessionTls(), timeout.Token).ConfigureAwait(false);
                stream = tls.Stream;
                protocol = tls.NegotiatedProtocol;
                resumed = tls.SessionResumed;
                RememberProtocol(origin, profile, protocol);
            }
            else
            {
                stream = forwardProxy is null
                    ? await transport.ConnectAsync(new DnsEndPoint(origin.Host, origin.Port), timeout.Token).ConfigureAwait(false)
                    : await forwardProxy.Transport.ConnectAsync(forwardProxy.Endpoint, timeout.Token).ConfigureAwait(false);
                protocol = http2PriorKnowledge ? "h2" : null;
            }

            IHttpConnection connection = protocol switch
            {
                "h2" => Share(route, await Http2Connection.OpenAsync(route, profile, stream, _logger, timeout.Token).ConfigureAwait(false)),
                null or "http/1.1" => new Http1Connection(route, profile, stream, Release, forwardProxy),
                _ => throw new HttpRequestException(HttpRequestError.SecureConnectionError, $"{origin.Host} negotiated unsupported protocol '{protocol}'."),
            };
            Log.Connected(_logger, origin.Host, origin.Port, profile.Identity.Name, protocol ?? "http/1.1", resumed);
            return connection;
        }
        catch (Exception exception)
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw exception as OperationCanceledException ?? new OperationCanceledException("Connecting was canceled.", exception, cancellationToken);
            }

            if (_shutdown.IsCancellationRequested)
            {
                throw Disposed(exception);
            }

            Log.ConnectFailed(_logger, origin.Host, origin.Port, exception);

            // A timed-out TLS handshake surfaces as an I/O error from the aborted stream, not as a cancellation.
            if (timeout.IsCancellationRequested)
            {
                throw new HttpRequestException(HttpRequestError.ConnectionError,
                    $"Connecting to {origin.Host}:{origin.Port} timed out after {_connectTimeout}.", new TimeoutException(exception.Message, exception));
            }

            if (exception is SocketException)
            {
                throw new HttpRequestException(HttpRequestError.ConnectionError, $"Connecting to {origin.Host}:{origin.Port} failed.", exception);
            }

            if (exception is IOException && secure)
            {
                throw new HttpRequestException(HttpRequestError.SecureConnectionError, $"The TLS handshake with {origin.Host} failed.", exception);
            }

            throw;
        }
    }

    private void RememberProtocol(Origin origin, ClientProfile profile, string? protocol)
    {
        if (protocol == "h2")
        {
            _http1Origins.TryRemove(origin, out _);
        }
        else if (OffersHttp2(profile))
        {
            // Only a hint, so forgetting them all now and then costs little.
            if (_http1Origins.Count >= MaxHttp1Origins)
            {
                _http1Origins.Clear();
            }

            _http1Origins[origin] = true;
        }
    }

    private static ObjectDisposedException Disposed(Exception reason) => new("The handler was disposed while the request waited for a connection.", reason);

    /// <summary>With <see cref="Http2Profile.ParallelConnects"/> requests race to connect; the first HTTP/2 connection wins and the others are closed.</summary>
    private Http2Connection Share(Route route, Http2Connection connection)
    {
        Http2Connection? shared;
        lock (_idleLock)
        {
            if (_disposed)
            {
                shared = null;
            }
            else if (_http2.TryGetValue(route, out shared) && shared.IsReusable)
            {
                // Lost the race.
            }
            else
            {
                if (shared is not null)
                {
                    // The one it displaces is going away: keep tracking it so cleanup (or Dispose) closes it.
                    _retiredHttp2.Add(shared);
                }

                _http2[route] = shared = connection;
            }
        }

        if (shared != connection)
        {
            connection.Dispose();
        }

        return shared ?? throw new ObjectDisposedException(nameof(ConnectionPool));
    }

    /// <summary>A connect that every request finding no connection to the route waits for, until it's known whether they can share it.</summary>
    private sealed class PendingConnect
    {
        public Task<IHttpConnection> Connected { get; set; } = null!;

        /// <summary>Canceled when no request waits for the connection any more.</summary>
        public CancellationTokenSource Abandoned { get; } = new();

        /// <summary>Guarded by the pool's lock.</summary>
        public int Waiters { get; set; }
    }
}
