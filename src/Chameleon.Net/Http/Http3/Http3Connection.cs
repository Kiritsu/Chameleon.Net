using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Chameleon.Net.Http.Http2;
using Chameleon.Net.Http.Http3.Qpack;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Http.Http3;

/// <summary>HTTP/3 client connection (RFC 9114) whose observable behaviour — its streams, SETTINGS and pseudo-header order — follows the profile.</summary>
internal sealed class Http3Connection : IHttpConnection
{
    public const string Alpn = "h3";

    private const int MaxSettingsFrame = 16 * 1024;

    /// <summary>Instructions waiting for the server to let them out. Honest servers need a handful.</summary>
    private const int MaxQueuedInstructions = 10_000;

    private static readonly PseudoHeader[] AllPseudoHeaders = [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path];

    private readonly QuicConnection _quic;
    private readonly Http3Profile _http3;
    private readonly ILogger _logger;
    private readonly ConnectionTelemetry? _telemetry;
    private readonly ConcurrentDictionary<long, Http3Exchange> _exchanges = new();
    private readonly Channel<byte[]> _decoderInstructions = Channel.CreateBounded<byte[]>(
        new BoundedChannelOptions(MaxQueuedInstructions) { SingleReader = true });

    private readonly Lock _lock = new();
    private QuicStream? _controlStream;
    private QuicStream? _decoderStream;
    private int _active;
    private long _idleSince = Stopwatch.GetTimestamp();
    private bool _retired;
    private bool _goingAway;

    /// <summary>Requests from this stream on won't be processed.</summary>
    private long _goAwayId = long.MaxValue;

    private long _peerMaxFieldSectionSize = long.MaxValue;
    private int _peerStreams;

    private Http3Connection(Route route, ClientProfile profile, QuicConnection quic, ILogger logger)
    {
        Route = route;
        Profile = profile;
        _http3 = profile.Http3 ?? throw new InvalidOperationException("The profile has no HTTP/3 section.");
        _quic = quic;
        _logger = logger;
        _telemetry = ConnectionTelemetry.Open(route.Origin, "3", idle: true);
        Decoder = new QpackDecoder(Setting(Http3SettingId.QpackMaxTableCapacity), Setting(Http3SettingId.QpackBlockedStreams), QueueDecoderInstruction);
    }

    public Route Route { get; }

    public ClientProfile Profile { get; }

    public QpackDecoder Decoder { get; }

    public bool IsReusable => !Volatile.Read(ref _goingAway) && !Volatile.Read(ref _retired) && !IsClosed;

    public bool IsClosed => _quic.Closed.IsCompleted;

    /// <summary>The server asked for this origin's requests to use another version (H3_VERSION_FALLBACK).</summary>
    public bool WantsFallback { get; private set; }

    /// <summary>It broke down with requests on it: the path stopped working, or the server's HTTP/3 doesn't.</summary>
    public bool Failed { get; private set; }

    /// <summary>How long the connection has had no open request, or null while it is in use.</summary>
    public TimeSpan? IdleTime
    {
        get
        {
            lock (_lock)
            {
                return _active == 0 ? Stopwatch.GetElapsedTime(_idleSince) : null;
            }
        }
    }

    /// <summary>Atomically stops accepting requests if the connection has been idle for at least <paramref name="minimumIdle"/>.</summary>
    public bool TryRetire(TimeSpan minimumIdle)
    {
        lock (_lock)
        {
            if (_active != 0 || Stopwatch.GetElapsedTime(_idleSince) < minimumIdle)
            {
                return false;
            }

            Volatile.Write(ref _retired, true);
            return true;
        }
    }

    /// <summary>Starts HTTP/3 on a connection whose handshake is done. Owns it from here on, whatever happens.</summary>
    public static async Task<Http3Connection> OpenAsync(Route route, ClientProfile profile, QuicConnection quic, ILogger logger, CancellationToken cancellationToken)
    {
        try
        {
            if (quic.ApplicationProtocol != Alpn)
            {
                throw new IOException($"The server chose '{quic.ApplicationProtocol}' instead of HTTP/3.");
            }

            var connection = new Http3Connection(route, profile, quic, logger);
            _ = connection.WatchCloseAsync();
            await connection.OpenStreamsAsync(cancellationToken).ConfigureAwait(false);
            _ = Task.Run(connection.AcceptStreamsAsync, CancellationToken.None);
            _ = Task.Run(connection.SendDecoderInstructionsAsync, CancellationToken.None);
            return connection;
        }
        catch (QuicTransportException exception)
        {
            quic.Close(Http3ErrorCode.InternalError);
            throw new IOException("The server doesn't allow the streams HTTP/3 needs.", exception);
        }
        catch
        {
            quic.Close(Http3ErrorCode.NoError);
            throw;
        }
    }

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, RequestKind kind, string? cookieHeader, CancellationToken cancellationToken)
    {
        var plan = RequestHeaderBuilder.Build(request, Profile, kind, cookieHeader, http2: true);
        var headers = RequestHeaders(request, plan);
        HeaderValidation.Validate(headers.Where(static header => !header.Key.StartsWith(':')));
        if (headers.Sum(static header => header.Key.Length + header.Value.Length + 32L) > Volatile.Read(ref _peerMaxFieldSectionSize))
        {
            throw new HttpRequestException(HttpRequestError.ConfigurationLimitExceeded, "The request headers are larger than the server accepts.");
        }

        var exchange = await OpenExchangeAsync(request, cancellationToken).ConfigureAwait(false);
        await using (cancellationToken.Register(static state => ((Http3Exchange)state!).Abort(Http3ErrorCode.RequestCancelled), exchange).ConfigureAwait(false))
        {
            try
            {
                AnnouncePriority(exchange, headers);
                var (responseHeaders, status) = await ExchangeAsync(exchange, request, headers, cancellationToken).ConfigureAwait(false);
                var hasBody = exchange.HasBody(status);
                var response = ResponseFactory.Create(
                    request,
                    int.Parse(status, NumberStyles.None, CultureInfo.InvariantCulture),
                    HttpVersion.Version30,
                    null,
                    responseHeaders.Skip(1),
                    hasBody ? new Http3ResponseBodyStream(exchange) : null,
                    plan.TransparentDecompression);
                exchange.Response = response;
                if (!hasBody)
                {
                    _ = exchange.DrainAsync();
                }

                return response;
            }
            catch (Exception exception) when (cancellationToken.IsCancellationRequested)
            {
                exchange.Abort(Http3ErrorCode.RequestCancelled);
                if (exception is OperationCanceledException)
                {
                    throw;
                }

                throw new OperationCanceledException("The request was canceled.", exception, cancellationToken);
            }
            catch (Exception exception)
            {
                var protocolError = OnProtocolError(exception);
                WantsFallback |= exception is QuicStreamException { ByPeer: true, Code: Http3ErrorCode.VersionFallback };
                exchange.Abort(exception is Http3MalformedException ? Http3ErrorCode.MessageError : Http3ErrorCode.RequestCancelled);
                if (HttpContentReplay.IsReplayable(request.Content) && IsUnprocessed(exchange, request, exception))
                {
                    throw new StaleConnectionException(exception);
                }

                if (!protocolError && exception is not IOException)
                {
                    throw;
                }

                throw new HttpRequestException(
                    exception is HttpIOException http ? http.HttpRequestError : HttpRequestError.HttpProtocolError,
                    $"The HTTP/3 exchange with {Route.Origin.Host} failed.",
                    exception);
            }
        }
    }

    public void Dispose() => _quic.Close(Http3ErrorCode.NoError);

    /// <summary>Closes the connection if the exception means the server broke the protocol for all of it.</summary>
    /// <returns>Whether it did.</returns>
    internal bool OnProtocolError(Exception exception)
    {
        var code = exception switch
        {
            Http3ConnectionException http3 => http3.Code,
            QpackException qpack => qpack.Code,
            _ => -1,
        };
        if (code < 0)
        {
            return false;
        }

        Failed = true;
        // The reason stays here: it would tell this client from the one it imitates.
        Log.Http3ProtocolError(_logger, Route.Origin.Host, exception);
        _quic.Close(code);
        return true;
    }

    internal void Release(Http3Exchange exchange, bool abandoned)
    {
        _exchanges.TryRemove(exchange.Id, out _);
        if (abandoned)
        {
            Decoder.CancelStream(exchange.Id);
        }

        ReleaseSlot();
    }

    private static async Task SendBodyAsync(Http3Exchange exchange, HttpContent content, CancellationToken cancellationToken)
    {
        try
        {
            var body = new Http3RequestBodyStream(exchange);
            await content.CopyToAsync(body, cancellationToken).ConfigureAwait(false);
            await body.CompleteAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (StoppedByServer(exception) is not null)
        {
            // The server needs no more of the body (RFC 9114 §4.1.1): what it says, or doesn't, comes on the response's side.
        }
        catch
        {
            // Ends the wait for the response.
            exchange.Abort(Http3ErrorCode.RequestCancelled);
            throw;
        }
    }

    /// <summary>Content wraps what its stream throws.</summary>
    private static QuicStreamException? StoppedByServer(Exception? exception)
    {
        for (; exception is not null; exception = exception.InnerException)
        {
            if (exception is QuicStreamException { ByPeer: true } stopped)
            {
                return stopped;
            }
        }

        return null;
    }

    /// <summary>Whether the request can go out again without the server acting on it twice.</summary>
    private static bool IsUnprocessed(Http3Exchange exchange, HttpRequestMessage request, Exception exception) =>
        !exchange.Responded
        && (exchange.Rejected
            || exception is QuicStreamException { ByPeer: true, Code: Http3ErrorCode.RequestRejected or Http3ErrorCode.VersionFallback }
            || (exception is QuicConnectionException && (!exchange.HeadersSent || IsSafe(request.Method))));

    private static bool IsSafe(HttpMethod method) => method == HttpMethod.Get || method == HttpMethod.Head || method == HttpMethod.Options || method == HttpMethod.Trace;

    private async Task<Http3Exchange> OpenExchangeAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (!IsReusable)
            {
                throw new StaleConnectionException(new IOException("The HTTP/3 connection is closing."));
            }

            _active++;
            _telemetry?.SetIdle(false);
        }

        Http3Exchange exchange;
        try
        {
            var stream = await _quic.OpenBidirectionalStreamAsync(cancellationToken).ConfigureAwait(false);
            exchange = new Http3Exchange(this, stream, request);
        }
        catch (QuicConnectionException exception)
        {
            ReleaseSlot();
            throw new StaleConnectionException(exception);
        }
        catch
        {
            ReleaseSlot();
            throw;
        }

        // Before looking at the GOAWAY, which looks at the exchanges after it is set: one of them sees the other.
        _exchanges[exchange.Id] = exchange;
        if (exchange.Id >= Interlocked.Read(ref _goAwayId))
        {
            exchange.Reject();
            throw new StaleConnectionException(new IOException("The HTTP/3 connection is going away."));
        }

        return exchange;
    }

    private static async Task<(List<KeyValuePair<string, string>> Headers, string Status)> ExchangeAsync(
        Http3Exchange exchange, HttpRequestMessage request, List<KeyValuePair<string, string>> headers, CancellationToken cancellationToken)
    {
        await exchange.SendHeadersAsync(QpackEncoder.Encode(headers), finish: request.Content is null, cancellationToken).ConfigureAwait(false);
        if (request.Content is null)
        {
            var response = await exchange.ReadResponseHeadersAsync(cancellationToken).ConfigureAwait(false);
            return (response, response[0].Value);
        }

        using var abandonBody = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var body = SendBodyAsync(exchange, request.Content, abandonBody.Token);
        try
        {
            // At the same time: the server may answer, or refuse, before the body is through.
            var response = await exchange.ReadResponseHeadersAsync(cancellationToken).ConfigureAwait(false);
            await body.ConfigureAwait(false);
            return (response, response[0].Value);
        }
        catch (Exception exception)
        {
            var bodyFailedFirst = body.IsFaulted;
            exchange.Abort(Http3ErrorCode.RequestCancelled);
            await abandonBody.CancelAsync().ConfigureAwait(false);
            await body.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (bodyFailedFirst && !exchange.Rejected && exception is QuicStreamException { ByPeer: false })
            {
                await body.ConfigureAwait(false);
            }

            throw;
        }
    }

    private List<KeyValuePair<string, string>> RequestHeaders(HttpRequestMessage request, RequestHeaderPlan plan)
    {
        var uri = request.RequestUri!;
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var pseudo in _http3.PseudoHeaderOrder.Concat(AllPseudoHeaders).Distinct())
        {
            headers.Add(pseudo switch
            {
                PseudoHeader.Method => new(":method", request.Method.Method),
                PseudoHeader.Authority => new(":authority", RequestHeaderBuilder.Authority(request)),
                PseudoHeader.Scheme => new(":scheme", uri.Scheme),
                PseudoHeader.Path => new(":path", uri.PathAndQuery),
                _ => throw new InvalidOperationException($"Unknown pseudo-header {pseudo}."),
            });
        }

        foreach (var (name, value) in plan.Headers)
        {
            var isTeTrailers = string.Equals(name, "TE", StringComparison.OrdinalIgnoreCase) && value == "trailers";
            if (_http3.SplitCookies && string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase))
            {
                headers.AddRange(Http2Connection.CookieCrumbs(value).Select(static crumb => new KeyValuePair<string, string>("cookie", crumb)));
            }
            else if (!Http2Connection.ConnectionSpecific.Contains(name) || isTeTrailers)
            {
                headers.Add(new(name.ToLowerInvariant(), value));
            }
        }

        return headers;
    }

    private long Setting(long id)
    {
        foreach (var setting in _http3.Settings)
        {
            if (setting.Id == (ulong)id)
            {
                return (long)Math.Min(setting.Value, long.MaxValue);
            }
        }

        return 0;
    }

    private void ReleaseSlot()
    {
        lock (_lock)
        {
            _idleSince = Stopwatch.GetTimestamp();
            if (--_active == 0)
            {
                _telemetry?.SetIdle(true);
            }
        }

        CloseIfDone();
    }

    /// <summary>After a GOAWAY nothing keeps the connection but its last requests.</summary>
    private void CloseIfDone()
    {
        lock (_lock)
        {
            if (_active != 0 || !Volatile.Read(ref _goingAway))
            {
                return;
            }
        }

        _quic.Close(Http3ErrorCode.NoError);
    }

    private async Task OpenStreamsAsync(CancellationToken cancellationToken)
    {
        foreach (var type in _http3.Streams)
        {
            await OpenStreamAsync(type, cancellationToken).ConfigureAwait(false);
        }

        if (!_http3.Streams.Contains(Http3StreamType.Control))
        {
            // Not optional (RFC 9114 §6.2.1).
            await OpenStreamAsync(Http3StreamType.Control, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task OpenStreamAsync(Http3StreamType type, CancellationToken cancellationToken)
    {
        var stream = _quic.OpenUnidirectionalStream();
        var preamble = new List<byte>();
        QuicVarInt.Write(preamble, (long)type);
        if (type == Http3StreamType.Control)
        {
            _controlStream = stream;
            preamble.AddRange(Http3Frame.Create(Http3FrameType.Settings, EncodeSettings()));
            if (_http3.GreaseFrame is { } grease)
            {
                var length = RandomNumberGenerator.GetInt32(grease.MinimumLength, grease.MaximumLength + 1);
                preamble.AddRange(Http3Frame.Create(ReservedId(), RandomNumberGenerator.GetBytes(length)));
            }
        }
        else if (type == Http3StreamType.QpackDecoder)
        {
            _decoderStream = stream;
        }

        await stream.WriteAsync(preamble.ToArray(), finish: false, cancellationToken).ConfigureAwait(false);
    }

    private byte[] EncodeSettings()
    {
        var payload = new List<byte>();
        foreach (var setting in _http3.Settings)
        {
            var isGrease = setting == Http3Setting.Grease;
            QuicVarInt.Write(payload, isGrease ? ReservedId() : (long)setting.Id);
            QuicVarInt.Write(payload, isGrease ? RandomUInt32() : (long)setting.Value);
        }

        return [.. payload];
    }

    /// <summary>0x1F * N + 0x21 with a 32-bit N, as quiche draws it.</summary>
    private static long ReservedId() => (0x1FL * RandomUInt32()) + 0x21;

    private static uint RandomUInt32() => BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));

    /// <summary>Leaves in the same packet as the headers that follow.</summary>
    private void AnnouncePriority(Http3Exchange exchange, List<KeyValuePair<string, string>> headers)
    {
        if (_http3.SendPriorityUpdates && headers.Find(static header => header.Key == "priority").Value is { Length: > 0 } priority)
        {
            var payload = new List<byte>();
            QuicVarInt.Write(payload, exchange.Id);
            payload.AddRange(Encoding.ASCII.GetBytes(priority));
            _controlStream!.Enqueue(Http3Frame.Create(Http3FrameType.PriorityUpdate, payload.ToArray()));
        }
    }

    private void QueueDecoderInstruction(byte[] instruction)
    {
        if (!_decoderInstructions.Writer.TryWrite(instruction) && !IsClosed)
        {
            // Not from here: the decoder's lock is held.
            _ = Task.Run(() => _quic.Close(Http3ErrorCode.ExcessiveLoad), CancellationToken.None);
        }
    }

    private async Task SendDecoderInstructionsAsync()
    {
        try
        {
            await foreach (var instruction in _decoderInstructions.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                if (_decoderStream is null)
                {
                    await OpenStreamAsync(Http3StreamType.QpackDecoder, CancellationToken.None).ConfigureAwait(false);
                }

                await _decoderStream!.WriteAsync(instruction, finish: false, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception exception)
        {
            OnCriticalStreamFailure(exception);
        }
    }

    private async Task WatchCloseAsync()
    {
        var reason = await _quic.Closed.ConfigureAwait(false);
        lock (_lock)
        {
            // Without a code: timed out or unreachable, rather than closed by anyone.
            Failed |= _active > 0 && reason is QuicConnectionException { Code: null };
        }

        _telemetry?.Closed();
        Log.Http3Closed(_logger, Route.Origin.Host, reason);
        _decoderInstructions.Writer.TryComplete();
        Decoder.Fail(reason);
    }

    private async Task AcceptStreamsAsync()
    {
        // Completes when the connection closes.
        await foreach (var stream in _quic.IncomingStreams.ReadAllAsync().ConfigureAwait(false))
        {
            _ = ServeStreamAsync(stream);
        }
    }

    private async Task ServeStreamAsync(QuicStream stream)
    {
        try
        {
            var reader = new Http3FrameReader(stream);
            long? type;
            try
            {
                type = await reader.ReadVarIntAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is QuicStreamException or Http3ConnectionException)
            {
                // Ended before saying what it was, which is allowed (RFC 9114 §6.2).
                return;
            }

            switch (type)
            {
                case Http3StreamTypeId.Control:
                    RequireOnlyOne(type.Value);
                    await ServeControlStreamAsync(reader).ConfigureAwait(false);
                    break;
                case Http3StreamTypeId.QpackEncoder:
                    RequireOnlyOne(type.Value);
                    await ServeEncoderStreamAsync(reader).ConfigureAwait(false);
                    break;
                case Http3StreamTypeId.QpackDecoder:
                    RequireOnlyOne(type.Value);
                    await ServeDecoderStreamAsync(reader).ConfigureAwait(false);
                    break;
                case Http3StreamTypeId.Push:
                    throw new Http3ConnectionException(Http3ErrorCode.IdError, "The server pushed, which was never allowed.");
                case not null:
                    // Unknown, or GREASE.
                    stream.StopReceiving(Http3ErrorCode.StreamCreationError);
                    return;
                default:
                    return;
            }

            throw new Http3ConnectionException(Http3ErrorCode.ClosedCriticalStream, $"The server ended stream type {type}.");
        }
        catch (Exception exception)
        {
            OnCriticalStreamFailure(exception);
        }
    }

    private void RequireOnlyOne(long type)
    {
        var flag = 1 << (int)type;
        if ((Interlocked.Or(ref _peerStreams, flag) & flag) != 0)
        {
            throw new Http3ConnectionException(Http3ErrorCode.StreamCreationError, $"The server opened stream type {type} twice.");
        }
    }

    private void OnCriticalStreamFailure(Exception exception)
    {
        if (exception is QuicConnectionException)
        {
            // Closed already.
            return;
        }

        OnProtocolError(exception switch
        {
            Http3ConnectionException or QpackException => exception,
            QuicStreamException => new Http3ConnectionException(Http3ErrorCode.ClosedCriticalStream, exception.Message),
            _ => new Http3ConnectionException(Http3ErrorCode.InternalError, exception.Message),
        });
    }

    private async Task ServeControlStreamAsync(Http3FrameReader reader)
    {
        if (await reader.ReadHeaderAsync(CancellationToken.None).ConfigureAwait(false) is not { } first)
        {
            return;
        }

        if (first != Http3FrameType.Settings)
        {
            throw new Http3ConnectionException(Http3ErrorCode.MissingSettings, "The control stream doesn't start with SETTINGS.");
        }

        OnSettings(await reader.ReadWholePayloadAsync(MaxSettingsFrame, CancellationToken.None).ConfigureAwait(false));
        while (await reader.ReadHeaderAsync(CancellationToken.None).ConfigureAwait(false) is { } type)
        {
            switch (type)
            {
                case Http3FrameType.GoAway:
                    OnGoAway(await reader.ReadWholePayloadAsync(8, CancellationToken.None).ConfigureAwait(false));
                    break;
                case Http3FrameType.CancelPush:
                    throw new Http3ConnectionException(Http3ErrorCode.IdError, "CANCEL_PUSH without pushes.");
                case Http3FrameType.Data or Http3FrameType.Headers or Http3FrameType.PushPromise or Http3FrameType.Settings or Http3FrameType.MaxPushId:
                case var _ when Http3FrameType.IsReservedHttp2(type):
                    throw new Http3ConnectionException(Http3ErrorCode.FrameUnexpected, $"Frame 0x{type:x} on the control stream.");
                default:
                    await reader.SkipPayloadAsync(CancellationToken.None).ConfigureAwait(false);
                    break;
            }
        }
    }

    private void OnSettings(ReadOnlySpan<byte> payload)
    {
        var seen = new HashSet<long>();
        while (!payload.IsEmpty)
        {
            if (!QuicVarInt.TryRead(payload, out var id, out var length) || !QuicVarInt.TryRead(payload[length..], out var value, out var valueLength))
            {
                throw new Http3ConnectionException(Http3ErrorCode.FrameError, "Truncated SETTINGS.");
            }

            payload = payload[(length + valueLength)..];
            if (!seen.Add(id) || Http3SettingId.IsReservedHttp2(id))
            {
                throw new Http3ConnectionException(Http3ErrorCode.SettingsError, $"Invalid or repeated setting 0x{id:x}.");
            }

            if (id == Http3SettingId.MaxFieldSectionSize)
            {
                Volatile.Write(ref _peerMaxFieldSectionSize, value);
            }
        }
    }

    private void OnGoAway(ReadOnlySpan<byte> payload)
    {
        if (!QuicVarInt.TryRead(payload, out var id, out var length) || length != payload.Length)
        {
            throw new Http3ConnectionException(Http3ErrorCode.FrameError, "Invalid GOAWAY.");
        }

        // Kestrel says "no limit yet" with the largest integer, which isn't a request stream's.
        if (((id & 3) != 0 && id != QuicVarInt.MaxValue) || id > Interlocked.Read(ref _goAwayId))
        {
            throw new Http3ConnectionException(Http3ErrorCode.IdError, $"Invalid stream {id} in GOAWAY.");
        }

        Log.Http3GoAway(_logger, Route.Origin.Host, id);
        Volatile.Write(ref _goingAway, true);
        Interlocked.Exchange(ref _goAwayId, id);
        foreach (var exchange in _exchanges.Values)
        {
            if (exchange.Id >= id)
            {
                exchange.Reject();
            }
        }

        CloseIfDone();
    }

    private async Task ServeEncoderStreamAsync(Http3FrameReader reader)
    {
        var buffer = new byte[4096];
        while (await reader.ReadRawAsync(buffer, CancellationToken.None).ConfigureAwait(false) is > 0 and var read)
        {
            Decoder.OnEncoderStream(buffer.AsSpan(0, read));
        }
    }

    /// <summary>With no dynamic table on this side, only stream cancellations make sense.</summary>
    private static async Task ServeDecoderStreamAsync(Http3FrameReader reader)
    {
        var buffer = new byte[256];
        var inInteger = false;
        while (await reader.ReadRawAsync(buffer, CancellationToken.None).ConfigureAwait(false) is > 0 and var read)
        {
            for (var i = 0; i < read; i++)
            {
                if (inInteger)
                {
                    inInteger = (buffer[i] & 0x80) != 0;
                }
                else if ((buffer[i] & 0xC0) == 0x40)
                {
                    inInteger = (buffer[i] & 0x3F) == 0x3F;
                }
                else
                {
                    throw new QpackException(Http3ErrorCode.QpackDecoderStreamError, "An acknowledgement of inserts never made.");
                }
            }
        }
    }
}
