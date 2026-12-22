using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Http.Http1;
using Chameleon.Net.Http.Http2;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Http.Http3;

/// <summary>Puts HTTP/3 in front of the connection pool: origins that announced it with Alt-Svc get one shared HTTP/3 connection, and TCP
/// takes over quickly where UDP doesn't get through, as in Chromium.</summary>
internal sealed class Http3Pool : IDisposable
{
    /// <summary>What Chromium assumes a QUIC handshake takes (<c>QuicSessionPool::GetTimeDelayForWaitingJob</c>): TCP starts after it.</summary>
    private static readonly TimeSpan HeadStart = TimeSpan.FromMilliseconds(300);

    private static readonly TimeSpan MaxHandshake = TimeSpan.FromSeconds(10);

    private static readonly TimeSpan KeepAlive = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan CleanupInterval = TimeSpan.FromSeconds(10);

    private readonly Lock _lock = new();
    private readonly Dictionary<Route, Http3Connection> _connections = [];
    private readonly Dictionary<Route, Attempt> _attempts = [];
    private readonly List<Http3Connection> _retired = [];
    private readonly CancellationTokenSource _disposal = new();
    private readonly ConnectionPool _tcp;
    private readonly IProfileSelector _profileSelector;
    private readonly Http3Connector _connector;
    private readonly TimeSpan _handshakeTimeout;
    private readonly ILogger _logger;
    private readonly Timer _cleanup;
    private bool _disposed;

    public Http3Pool(ConnectionPool tcp, IProfileSelector profileSelector, Http3Connector connector, TimeSpan connectTimeout, ILogger logger)
    {
        _tcp = tcp;
        _profileSelector = profileSelector;
        _connector = connector;
        _handshakeTimeout = connectTimeout != Timeout.InfiniteTimeSpan && connectTimeout < MaxHandshake ? connectTimeout : MaxHandshake;
        _logger = logger;
        // Weakly, as in ConnectionPool.
        _cleanup = new Timer(
            static state =>
            {
                if (((WeakReference<Http3Pool>)state!).TryGetTarget(out var pool))
                {
                    pool.Cleanup();
                }
            },
            new WeakReference<Http3Pool>(this),
            CleanupInterval,
            CleanupInterval);
    }

    /// <summary>For tests.</summary>
    internal AltSvcCache AltSvc { get; } = new();

    /// <summary>Whether the request insists on HTTP/3: exactly version 3.0.</summary>
    public static bool IsRequired(HttpRequestMessage request) =>
        request.RequestUri!.Scheme == "https" && request.Version.Major == 3 && request.VersionPolicy == HttpVersionPolicy.RequestVersionExact;

    /// <param name="required">HTTP/3 or nothing, whether the origin announced it or not.</param>
    /// <param name="replayable">As for <see cref="ConnectionPool.RentAsync"/>.</param>
    public async Task<IHttpConnection> RentAsync(Route route, bool required, bool replayable, CancellationToken cancellationToken)
    {
        // Checked before anything else: UDP goes around the proxy, and would show the server the address it hides.
        if (route.Proxy is not null || route.Origin.Scheme != "https")
        {
            return !required
                ? await _tcp.RentAsync(route, http2PriorKnowledge: false, replayable, cancellationToken).ConfigureAwait(false)
                : throw new HttpRequestException(HttpRequestError.VersionNegotiationError, "HTTP/3 can't be used through a proxy.");
        }

        if (Shared(route) is { } shared)
        {
            return shared;
        }

        if (AttemptFor(route, required) is not { } attempt)
        {
            return !required
                ? await _tcp.RentAsync(route, http2PriorKnowledge: false, replayable, cancellationToken).ConfigureAwait(false)
                : throw new HttpRequestException(HttpRequestError.VersionNegotiationError, "The profile has no HTTP/3 section.");
        }

        if (required)
        {
            try
            {
                return await attempt.Connection.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or SocketException or TimeoutException)
            {
                throw new HttpRequestException(
                    exception is QuicConnectionException { Code: >= QuicErrorCode.CryptoError and < QuicErrorCode.CryptoError + 0x100 }
                        ? HttpRequestError.SecureConnectionError
                        : HttpRequestError.ConnectionError,
                    $"Connecting to {route.Origin.Host} over HTTP/3 failed.",
                    exception);
            }
        }

        // A later request joining the attempt doesn't wait all over again.
        var headStart = HeadStart - Stopwatch.GetElapsedTime(attempt.StartedAt);
        if (headStart > TimeSpan.Zero)
        {
            await Task.WhenAny(attempt.Connection, Task.Delay(headStart, cancellationToken)).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }

        if (attempt.Connection.IsCompletedSuccessfully)
        {
            return await attempt.Connection.ConfigureAwait(false);
        }

        return await RaceTcpAsync(route, attempt, replayable, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Takes what a response says about HTTP/3.</summary>
    public void Learn(Route route, IHttpConnection connection, HttpResponseMessage response)
    {
        // Through a proxy it would be about the proxy's view of the network; over http anyone could have written it.
        if (route.Proxy is not null || route.Origin.Scheme != "https" || !response.Headers.TryGetValues("Alt-Svc", out var values))
        {
            return;
        }

        var profile = connection switch
        {
            Http1Connection http1 => http1.Profile,
            Http2Connection http2 => http2.Profile,
            Http3Connection http3 => http3.Profile,
            _ => null,
        };
        if (profile?.Http3 is not null)
        {
            AltSvc.Learn(route.Origin, profile, values);
        }
    }

    public void Dispose()
    {
        _cleanup.Dispose();
        List<Http3Connection> connections;
        lock (_lock)
        {
            _disposed = true;
            connections = [.. _connections.Values, .. _retired];
            _connections.Clear();
            _retired.Clear();
        }

        _disposal.Cancel();
        foreach (var connection in connections)
        {
            connection.Dispose();
        }
    }

    private Http3Connection? Shared(Route route)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_connections.TryGetValue(route, out var connection))
            {
                return null;
            }

            if (connection.IsReusable)
            {
                return connection;
            }

            RetireLocked(connection);
            return null;
        }
    }

    private void RetireLocked(Http3Connection connection)
    {
        _connections.Remove(connection.Route);
        if (connection.WantsFallback || connection.Failed)
        {
            AltSvc.MarkBroken(connection.Route.Origin);
        }

        if (!connection.IsClosed)
        {
            _retired.Add(connection);
        }
    }

    /// <summary>The connection attempt under way, or a new one if HTTP/3 may be used.</summary>
    private Attempt? AttemptFor(Route route, bool required)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_attempts.TryGetValue(route, out var running))
            {
                return running;
            }
        }

        // The selector picks a profile per connection: ask it only when there may be one to open.
        if (!required && !AltSvc.Knows(route.Origin))
        {
            return null;
        }

        var profile = route.Profile ?? _profileSelector.SelectForConnection(route.Origin);
        AlternativeService? service = profile.Http3 is null
            ? null
            : AltSvc.Find(route.Origin, profile) ?? (required ? new AlternativeService(route.Origin.Host, route.Origin.Port) : null);
        if (service is not { } alternative)
        {
            return null;
        }

        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_attempts.TryGetValue(route, out var running))
            {
                return running;
            }

            // Not the request's: others share the outcome, and it outlives the one that started it.
            using (ExecutionContext.SuppressFlow())
            {
                var attempt = new Attempt(Task.Run(() => ConnectAsync(route, profile, alternative), CancellationToken.None));
                _attempts.Add(route, attempt);
                _ = FinishAsync(route, attempt);
                return attempt;
            }
        }
    }

    private async Task<Http3Connection> ConnectAsync(Route route, ClientProfile profile, AlternativeService service)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_disposal.Token);
        timeout.CancelAfter(_handshakeTimeout);
        try
        {
            return await _connector.ConnectAsync(route, profile, service, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException exception) when (!_disposal.IsCancellationRequested)
        {
            throw new TimeoutException($"No HTTP/3 connection to {service.Host}:{service.Port} within {_handshakeTimeout}.", exception);
        }
    }

    private async Task FinishAsync(Route route, Attempt attempt)
    {
        try
        {
            var connection = await attempt.Connection.ConfigureAwait(false);
            bool disposed;
            lock (_lock)
            {
                _attempts.Remove(route);
                disposed = _disposed;
                if (!disposed)
                {
                    _connections[route] = connection;
                }
            }

            if (disposed)
            {
                connection.Dispose();
                return;
            }

            AltSvc.MarkWorking(route.Origin);
        }
        catch (Exception exception)
        {
            lock (_lock)
            {
                _attempts.Remove(route);
                if (_disposed)
                {
                    return;
                }
            }

            Log.Http3ConnectFailed(_logger, route.Origin.Host, exception);
            if (attempt.Fail())
            {
                AltSvc.MarkBroken(route.Origin);
            }
        }
    }

    private async Task<IHttpConnection> RaceTcpAsync(Route route, Attempt attempt, bool replayable, CancellationToken cancellationToken)
    {
        using var cancelTcp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var tcp = _tcp.RentAsync(route, http2PriorKnowledge: false, replayable, cancelTcp.Token);
        if (!attempt.Connection.IsCompleted && await Task.WhenAny(tcp, attempt.Connection).ConfigureAwait(false) != tcp && attempt.Connection.IsCompletedSuccessfully)
        {
            await cancelTcp.CancelAsync().ConfigureAwait(false);
            _ = DropAsync(tcp);
            return await attempt.Connection.ConfigureAwait(false);
        }

        try
        {
            var connection = await tcp.ConfigureAwait(false);
            if (attempt.TcpWorked())
            {
                AltSvc.MarkBroken(route.Origin);
            }

            return connection;
        }
        catch (Exception exception) when (exception is HttpRequestException && !attempt.Connection.IsFaulted)
        {
            // TCP lost by failing: what is left is HTTP/3.
            try
            {
                return await attempt.Connection.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception http3) when (http3 is IOException or SocketException or TimeoutException)
            {
                // Both failed, and the caller knows TCP's errors.
            }

            throw;
        }
    }

    /// <summary>Gives back the TCP connection nobody waits for any more.</summary>
    private static async Task DropAsync(Task<IHttpConnection> tcp)
    {
        try
        {
            // HTTP/2 connections stay in the pool; an HTTP/1.1 one is out of it until a response is read.
            if (await tcp.ConfigureAwait(false) is Http1Connection http1)
            {
                http1.Dispose();
            }
        }
        catch (Exception)
        {
            // Cancelled, or it failed by itself: HTTP/3 worked.
        }
    }

    private void Cleanup()
    {
        List<Http3Connection> evicted = [];
        lock (_lock)
        {
            foreach (var connection in _connections.Values.ToList())
            {
                if (connection.IsClosed)
                {
                    RetireLocked(connection);
                }
                else if (connection.TryRetire(KeepAlive))
                {
                    _connections.Remove(connection.Route);
                    evicted.Add(connection);
                }
            }

            evicted.AddRange(_retired.Where(static connection => connection.IdleTime is not null || connection.IsClosed));
            _retired.RemoveAll(evicted.Contains);
        }

        foreach (var connection in evicted)
        {
            connection.Dispose();
        }
    }

    /// <summary>One attempt at HTTP/3, shared by the requests that want it.</summary>
    private sealed class Attempt(Task<Http3Connection> connection)
    {
        private readonly Lock _lock = new();
        private bool _failed;
        private bool _tcpWorked;

        public Task<Http3Connection> Connection => connection;

        public long StartedAt { get; } = Stopwatch.GetTimestamp();

        /// <summary>HTTP/3 only counts as broken once TCP gets through: with no network at all both fail, and that says nothing.</summary>
        /// <returns>Whether that is known now.</returns>
        public bool Fail()
        {
            lock (_lock)
            {
                _failed = true;
                return _tcpWorked;
            }
        }

        /// <inheritdoc cref="Fail"/>
        public bool TcpWorked()
        {
            lock (_lock)
            {
                var first = !_tcpWorked;
                _tcpWorked = true;
                return first && _failed;
            }
        }
    }
}
