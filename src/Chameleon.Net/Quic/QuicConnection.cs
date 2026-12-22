using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;
using Org.BouncyCastle.Security;

namespace Chameleon.Net.Quic;

/// <summary>Everything a new connection needs besides its address.</summary>
/// <param name="ServerName">SNI, and the name the certificate must match.</param>
/// <param name="Resumption">A ticket from an earlier QUIC connection to the same server.</param>
internal sealed record QuicConnectionOptions(
    string ServerName,
    TlsProfile Tls,
    QuicProfile Quic,
    IClientHelloEncoder Encoder,
    IServerCertificateValidator CertificateValidator,
    SecureRandom Random,
    SessionTicket? Resumption = null,
    Action<SessionTicket>? OnTicket = null)
{
    /// <summary>Answers the server's CertificateRequest; null sends no certificate.</summary>
    public ClientCertificateAnswer? ClientCertificates { get; init; }

    /// <summary>The address to send from; the OS picks one when null.</summary>
    public IPAddress? LocalAddress { get; init; }

    /// <summary>Packets sent under one 1-RTT key before updating it. Null: half of what RFC 9001 §6.6 allows. For tests.</summary>
    public long? KeyUpdateAfter { get; init; }

    /// <summary>Silence, with several probes unanswered, after which the path counts as dead: the idle timeout alone would keep requests
    /// waiting for up to 30 seconds more.</summary>
    public TimeSpan BlackholeDelay { get; init; } = TimeSpan.FromSeconds(10);
}

/// <summary>A QUIC v1 client connection (RFC 9000, 9001, 9002) whose first packets follow the profile. No 0-RTT and no migration.</summary>
/// <remarks>One lock guards all state. Three things take it: datagrams arriving, the one timer firing, and callers reading or writing
/// streams; each ends by sending whatever became possible (<see cref="FlushLocked"/>). UDP sends don't wait, so they happen under it.</remarks>
internal sealed partial class QuicConnection : IQuicTlsSink, IDisposable
{
    /// <summary>Datagrams handled before answering, when several are waiting.</summary>
    private const int ReceiveBurst = 32;

    private const int SocketBufferSize = 2 * 1024 * 1024;

    /// <summary>Packets that arrived before their keys did (reordering), kept until they can be read.</summary>
    private const int MaxUndecryptable = 16;

    private readonly Lock _lock = new();
    private readonly Socket _socket;
    private readonly QuicConnectionOptions _options;
    private readonly QuicLocalParameters _local;
    private readonly QuicTlsHandshake _tls;
    private readonly QuicPacketSpace[] _spaces;
    private readonly QuicLevelKeys?[] _levelKeys = new QuicLevelKeys?[2];
    private readonly List<(QuicEncryptionLevel Level, byte[] Datagram)> _undecryptable = [];
    private readonly byte[] _sourceConnectionId;
    private readonly int _maxDatagramSize;
    private readonly byte[] _sendBuffer;
    private readonly byte[] _plaintext;
    private readonly Timer _timer;
    private readonly TaskCompletionSource _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<Exception> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Channel<QuicStream> _incomingStreams = Channel.CreateUnbounded<QuicStream>();
    private readonly QuicRoundTripTime _rtt;
    private readonly QuicCongestionController _congestion;

    private QuicApplicationKeys? _applicationKeys;
    private QuicPeerParameters _peer = new();
    private byte[] _originalDestinationConnectionId;
    private byte[] _token = [];
    private byte[]? _retrySourceConnectionId;
    private byte[]? _serverConnectionId;
    private bool _serverPacketProcessed;
    private bool _handshakeComplete;
    private bool _handshakeConfirmed;
    private bool _handshakeAcknowledged;
    private QuicConnectionException? _closeReason;

    private QuicConnection(Socket socket, QuicConnectionOptions options)
    {
        _socket = socket;
        _options = options;
        _local = new QuicLocalParameters(options.Quic);
        _maxDatagramSize = Math.Clamp(options.Quic.InitialPacket.DatagramSize, MinimumInitialDatagram, 65527);
        _sendBuffer = new byte[_maxDatagramSize];
        _plaintext = new byte[_local.MaxUdpPayloadSize];
        _congestion = new QuicCongestionController(_maxDatagramSize);
        _rtt = new QuicRoundTripTime(options.Quic.InitialRoundTripMilliseconds * 1000L);
        _spaces =
        [
            new(QuicEncryptionLevel.Initial, options.Quic.FirstPacketNumber),
            new(QuicEncryptionLevel.Handshake, options.Quic.FirstPacketNumber),
            new(QuicEncryptionLevel.Application, options.Quic.FirstPacketNumber),
        ];

        _sourceConnectionId = RandomNumberGenerator.GetBytes(Math.Clamp(options.Quic.SourceConnectionIdLength, 0, QuicPacketHeader.MaxConnectionIdLength));
        var minimum = Math.Clamp(options.Quic.MinimumDestinationConnectionIdLength, 8, QuicPacketHeader.MaxConnectionIdLength);
        var maximum = Math.Clamp(options.Quic.MaximumDestinationConnectionIdLength, minimum, QuicPacketHeader.MaxConnectionIdLength);
        _originalDestinationConnectionId = RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(minimum, maximum + 1));
        _destinationConnectionId = _originalDestinationConnectionId;
        _levelKeys[0] = QuicLevelKeys.Initial(_destinationConnectionId);

        _receiveLimit = _local.InitialMaxData;
        _peerUnidirectionalLimit = _local.InitialMaxStreamsUni;

        _tls = new QuicTlsHandshake(
            options.Tls,
            options.ServerName,
            QuicTransportParameterEncoder.Encode(options.Quic, _sourceConnectionId),
            options.Encoder,
            options.CertificateValidator,
            options.Random,
            options.Resumption,
            options.OnTicket,
            options.ClientCertificates,
            this);

        // Weakly, as in the connection pool: a connection nobody closed must stay collectable.
        _timer = new Timer(
            static state =>
            {
                if (((WeakReference<QuicConnection>)state!).TryGetTarget(out var connection))
                {
                    connection.OnTimer();
                }
            },
            new WeakReference<QuicConnection>(this),
            Timeout.Infinite,
            Timeout.Infinite);
    }

    public string? ApplicationProtocol { get; private set; }

    public bool SessionResumed { get; private set; }

    /// <summary>Completes when the connection is gone, with the reason.</summary>
    public Task<Exception> Closed => _closed.Task;

    /// <summary>Unidirectional streams the server opened. Completes when the connection closes.</summary>
    public ChannelReader<QuicStream> IncomingStreams => _incomingStreams.Reader;

    /// <summary>For tests.</summary>
    internal int KeyUpdates { get; private set; }

    /// <summary>For tests.</summary>
    internal long PacketsLost { get; private set; }

    /// <summary>Completes once the handshake has, i.e. once the server is authenticated and requests can go out.</summary>
    /// <exception cref="QuicConnectionException">The handshake failed.</exception>
    /// <exception cref="SocketException">UDP isn't available.</exception>
    public static async Task<QuicConnection> ConnectAsync(IPEndPoint endpoint, QuicConnectionOptions options, CancellationToken cancellationToken)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        QuicConnection? connection = null;
        try
        {
            Configure(socket);
            if (options.LocalAddress is not null)
            {
                socket.Bind(new IPEndPoint(options.LocalAddress, 0));
            }

            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
            connection = new QuicConnection(socket, options);
            connection.Start();
            await connection._connected.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            if (connection is null)
            {
                socket.Dispose();
            }
            else
            {
                // Not here: certificate validation may hold the lock for a while, and the caller is done waiting.
                _ = Task.Run(connection.Dispose, CancellationToken.None);
            }

            throw;
        }
    }

    /// <summary>Tells the server and closes.</summary>
    /// <param name="code">The application's error code.</param>
    public void Close(long code, string reason = "")
    {
        lock (_lock)
        {
            CloseLocked(code, application: true, reason, new QuicConnectionException($"The QUIC connection was closed: {reason}", code, application: true));
        }
    }

    public void Dispose() => Close(QuicErrorCode.NoError);

    void IQuicTlsSink.OnCryptoData(QuicEncryptionLevel level, ReadOnlySpan<byte> message) => _spaces[(int)level].CryptoSend.Append(message);

    void IQuicTlsSink.OnSecrets(QuicEncryptionLevel level, QuicCipherSuite suite, byte[] clientSecret, byte[] serverSecret)
    {
        if (level == QuicEncryptionLevel.Handshake)
        {
            _levelKeys[1] = new QuicLevelKeys(suite, clientSecret, serverSecret);
        }
        else
        {
            _applicationKeys = new QuicApplicationKeys(suite, clientSecret, serverSecret);
        }
    }

    /// <summary>Microseconds on a clock that never goes back.</summary>
    private static long Now() => (long)(Stopwatch.GetTimestamp() * (1_000_000.0 / Stopwatch.Frequency));

    private static void Configure(Socket socket)
    {
        socket.ReceiveBufferSize = SocketBufferSize;
        try
        {
            // RFC 9000 §14: datagrams must not be fragmented.
            socket.DontFragment = true;
        }
        catch (SocketException)
        {
            // Not every platform lets IPv6 sockets say so; IPv6 routers don't fragment anyway.
        }
    }

    private void Start()
    {
        lock (_lock)
        {
            var now = Now();
            _idleSince = now;
            _tls.Start();
            FlushLocked(now);
        }

        _ = Task.Run(ReceiveLoopAsync);
    }

    private async Task ReceiveLoopAsync()
    {
        var buffer = new byte[_local.MaxUdpPayloadSize];
        while (_closeReason is null)
        {
            try
            {
                var received = await _socket.ReceiveAsync(buffer, SocketFlags.None).ConfigureAwait(false);
                lock (_lock)
                {
                    OnDatagramsLocked(buffer, received);
                }
            }
            catch (SocketException exception)
            {
                if (!OnSocketError(exception))
                {
                    return;
                }
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (Exception exception)
            {
                // A bug, but the requests waiting on this connection must hear about it.
                lock (_lock)
                {
                    FailLocked(new QuicTransportException(QuicErrorCode.InternalError, "Processing a QUIC packet failed.", exception));
                }

                return;
            }
        }
    }

    private void OnDatagramsLocked(byte[] buffer, int received)
    {
        try
        {
            for (var handled = 1; _closeReason is null; handled++)
            {
                ProcessDatagramLocked(buffer.AsSpan(0, received), Now());
                if (handled == ReceiveBurst || _closeReason is not null || _socket.Available == 0)
                {
                    break;
                }

                received = _socket.Receive(buffer);
            }
        }
        finally
        {
            // Even when reading the next datagram fails.
            FlushLocked(Now());
        }
    }

    /// <returns>Whether to go on receiving.</returns>
    private bool OnSocketError(SocketException exception)
    {
        lock (_lock)
        {
            if (_closeReason is not null)
            {
                return false;
            }

            // Port or host unreachable (ICMP). Before the handshake is done nothing is lost by believing it, and the caller falls back to
            // TCP sooner; later it may be forged or temporary, and loss recovery decides. An oversized datagram is dropped.
            if (_handshakeComplete || exception.SocketErrorCode == SocketError.MessageSize)
            {
                return exception.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.MessageSize
                    or SocketError.HostUnreachable or SocketError.NetworkUnreachable or SocketError.NetworkReset;
            }

            TerminateLocked(new QuicConnectionException("The server can't be reached over UDP.", inner: exception));
            return false;
        }
    }

    private void OnHandshakeCompleteLocked(long now)
    {
        var parameters = QuicPeerParameters.Parse(_tls.PeerTransportParameters);

        // RFC 9000 §7.3: the connection IDs of the unauthenticated packets, now confirmed.
        if (!Matches(parameters.OriginalDestinationConnectionId, _originalDestinationConnectionId)
            || !Matches(parameters.InitialSourceConnectionId, _serverConnectionId)
            || !Matches(parameters.RetrySourceConnectionId, _retrySourceConnectionId))
        {
            throw new QuicTransportException(QuicErrorCode.TransportParameterError, "The server's connection IDs don't match the handshake.");
        }

        _peer = parameters;
        _handshakeComplete = true;
        ApplicationProtocol = _tls.ApplicationProtocol;
        SessionResumed = _tls.SessionResumed;
        if (ApplicationProtocol is null)
        {
            throw new QuicTransportException(QuicErrorCode.CryptoError + 120, "The server negotiated no application protocol.");
        }

        _sendLimit = parameters.InitialMaxData;
        _bidirectionalLimit = parameters.InitialMaxStreamsBidi;
        _unidirectionalLimit = parameters.InitialMaxStreamsUni;
        _peerConnectionIds[0] = new PeerConnectionId(_destinationConnectionId, parameters.StatelessResetToken?.ToArray());
        _idleSince = now;
        _connected.TrySetResult();
    }

    private static bool Matches(ReadOnlyMemory<byte>? declared, byte[]? seen) =>
        declared is null ? seen is null : seen is not null && declared.Value.Span.SequenceEqual(seen);

    private void FailLocked(QuicTransportException exception) => CloseLocked(
        exception.Code,
        application: false,
        exception.Message,
        new QuicConnectionException($"The QUIC connection failed: {exception.Message}", exception.Code, inner: exception));

    private void CloseLocked(long code, bool application, string reason, QuicConnectionException error)
    {
        if (_closeReason is not null)
        {
            return;
        }

        try
        {
            SendCloseLocked(code, application, reason);
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // Best effort: the server times out otherwise.
        }

        TerminateLocked(error);
    }

    /// <summary>Closing the socket ends the closing or draining period at once, as RFC 9000 §10.2 allows.</summary>
    private void TerminateLocked(QuicConnectionException error)
    {
        if (_closeReason is not null)
        {
            return;
        }

        _closeReason = error;
        _timer.Dispose();
        _socket.Dispose();
        foreach (var stream in _streams.Values)
        {
            stream.Fail(error);
        }

        _streams.Clear();
        _sendQueue.Clear();
        while (_openWaiters.TryDequeue(out var waiter))
        {
            waiter.TrySetException(error);
        }

        _levelKeys[0]?.Dispose();
        _levelKeys[1]?.Dispose();
        _applicationKeys?.Dispose();
        _undecryptable.Clear();
        _incomingStreams.Writer.TryComplete();
        _connected.TrySetException(error);
        _ = _connected.Task.Exception;
        _closed.TrySetResult(error);
    }
}
