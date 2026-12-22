namespace Chameleon.Net.Quic;

/// <summary>Streams and flow control (RFC 9000 §2 to §4).</summary>
internal sealed partial class QuicConnection
{
    /// <summary>Less connection window than this can't be used well.</summary>
    private const int StarvedWindow = 4096;

    private readonly Dictionary<long, QuicStream> _streams = [];
    private readonly Queue<QuicStream> _sendQueue = new();
    private readonly List<QuicStream> _connectionBlocked = [];
    private readonly Queue<TaskCompletionSource> _openWaiters = new();

    // Sending: what the server allows.
    private long _sendLimit;
    private long _sentData;
    private long _bidirectionalLimit;
    private long _unidirectionalLimit;
    private long _bidirectionalOpened;
    private long _unidirectionalOpened;

    // Receiving: what this side allows.
    private long _receiveLimit;
    private long _receivedData;
    private long _consumedData;
    private bool _maxDataPending;
    private long _peerUnidirectionalLimit;
    private long _peerUnidirectionalOpened;
    private long _peerUnidirectionalClosed;
    private bool _maxStreamsPending;

    /// <summary>Opens a request stream, waiting while the server's stream limit is reached.</summary>
    public async Task<QuicStream> OpenBidirectionalStreamAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task available;
            lock (_lock)
            {
                ThrowIfClosed();
                if (_bidirectionalOpened < _bidirectionalLimit)
                {
                    var stream = new QuicStream(this, _bidirectionalOpened++ * 4, _peer.InitialMaxStreamDataBidiRemote, _local.InitialMaxStreamDataBidiLocal);
                    _streams.Add(stream.Id, stream);
                    return stream;
                }

                var waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _openWaiters.Enqueue(waiter);
                available = waiter.Task;
            }

            await available.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <exception cref="QuicTransportException">The server doesn't allow it: HTTP/3 needs three and no server allows fewer.</exception>
    public QuicStream OpenUnidirectionalStream()
    {
        lock (_lock)
        {
            ThrowIfClosed();
            if (_unidirectionalOpened >= _unidirectionalLimit)
            {
                throw new QuicTransportException(QuicErrorCode.StreamLimitError, "The server allows no more unidirectional streams.");
            }

            var stream = new QuicStream(this, (_unidirectionalOpened++ * 4) + 2, _peer.InitialMaxStreamDataUni, 0);
            _streams.Add(stream.Id, stream);
            return stream;
        }
    }

    internal async ValueTask<int> ReadAsync(QuicStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task available;
            lock (_lock)
            {
                if (stream.Receive.Available > 0)
                {
                    var read = stream.Receive.Read(buffer.Span);
                    if (_closeReason is null)
                    {
                        OnConsumedLocked(stream, read);
                        RemoveIfFinishedLocked(stream);
                        if (_maxDataPending || stream.MaxStreamDataPending || _maxStreamsPending)
                        {
                            FlushLocked(Now());
                        }
                    }

                    return read;
                }

                if (stream.ReceiveFinished && !stream.Discarding)
                {
                    return 0;
                }

                if (stream.ReadError is { } error)
                {
                    throw Rethrow(error);
                }

                stream.Reader ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                available = stream.Reader.Task;
            }

            await available.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    internal void Enqueue(QuicStream stream, ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            if (stream.WriteError is null && data.Length <= QuicStream.MaxBufferedSend - stream.Send.Buffered)
            {
                stream.Send.Append(data);
                EnqueueLocked(stream);
            }
        }
    }

    internal async ValueTask WriteAsync(QuicStream stream, ReadOnlyMemory<byte> data, bool finish, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task drained;
            lock (_lock)
            {
                if (stream.WriteError is { } error)
                {
                    throw Rethrow(error);
                }

                var count = Math.Min(data.Length, QuicStream.MaxBufferedSend - stream.Send.Buffered);
                if (count > 0 || data.IsEmpty)
                {
                    stream.Send.Append(data.Span[..Math.Max(count, 0)]);
                    data = data[Math.Max(count, 0)..];
                    if (data.IsEmpty && finish)
                    {
                        stream.Send.Finish();
                    }

                    EnqueueLocked(stream);
                    FlushLocked(Now());
                }

                if (data.IsEmpty)
                {
                    return;
                }

                stream.Writer ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                drained = stream.Writer.Task;
            }

            await drained.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    internal void ResetStream(QuicStream stream, long code)
    {
        lock (_lock)
        {
            if (_closeReason is null && ResetLocked(stream, code, new QuicStreamException("The stream was reset.", code, byPeer: false)))
            {
                FlushLocked(Now());
            }
        }
    }

    internal void StopReceiving(QuicStream stream, long code)
    {
        lock (_lock)
        {
            if (_closeReason is not null || stream.Discarding || stream.ReceiveFinished)
            {
                return;
            }

            stream.ReadError ??= new QuicStreamException("Reading the stream was given up.", code, byPeer: false);
            stream.SignalReader();
            DiscardLocked(stream);
            if (stream.FinalSize is null)
            {
                stream.StopSendingCode = code;
                stream.StopSendingPending = true;
                EnqueueLocked(stream);
            }

            RemoveIfFinishedLocked(stream);
            FlushLocked(Now());
        }
    }

    /// <returns>False when there was nothing left to reset.</returns>
    private bool ResetLocked(QuicStream stream, long code, Exception error)
    {
        if (!stream.CanSend || stream.ResetCode is not null || stream.Send.IsAcknowledged)
        {
            return false;
        }

        stream.ResetCode = code;
        stream.ResetPending = true;
        stream.WriteError ??= error;
        stream.ResetFinalSize = stream.Send.NextOffset;
        stream.Send.Abandon();
        stream.SignalWriter();
        EnqueueLocked(stream);
        return true;
    }

    private void DiscardLocked(QuicStream stream)
    {
        // Whatever arrived and nobody will read counts as consumed, or the connection's window would leak.
        var unread = stream.Highest - stream.Receive.ReadOffset;
        stream.Receive.Discard();
        stream.Discarding = true;
        CreditConnectionLocked(unread);
    }

    private void OnConsumedLocked(QuicStream stream, int bytes)
    {
        CreditConnectionLocked(bytes);
        if (stream.FinalSize is null && !stream.MaxStreamDataPending
            && stream.ReceiveLimit - stream.Receive.ReadOffset <= stream.ReceiveWindow / 2)
        {
            stream.MaxStreamDataPending = true;
            EnqueueLocked(stream);
        }
    }

    private void CreditConnectionLocked(long bytes)
    {
        _consumedData += bytes;
        UpdateMaxDataLocked();
    }

    /// <summary>MAX_DATA is due once half the window is consumed, or sooner when streams nobody reads yet fill the rest of it: a reader of
    /// another stream would wait forever otherwise.</summary>
    private void UpdateMaxDataLocked() => _maxDataPending |= _receiveLimit - _consumedData <= _local.InitialMaxData / 2
        || (_receiveLimit - _receivedData < StarvedWindow && _consumedData + _local.InitialMaxData > _receiveLimit);

    private void OnStreamFrameLocked(long id, long offset, ReadOnlySpan<byte> data, bool fin)
    {
        var end = offset + data.Length;
        if (end > QuicVarInt.MaxValue)
        {
            throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "Stream data past the largest offset.");
        }

        if (FindReceivingLocked(id) is not { } stream)
        {
            return;
        }

        OnReceivedUpToLocked(stream, end, fin ? end : null);
        if (!stream.Discarding)
        {
            stream.Receive.Write(offset, data);
            if (stream.Receive.Available > 0 || stream.ReceiveFinished)
            {
                stream.SignalReader();
            }
        }

        RemoveIfFinishedLocked(stream);
    }

    private void OnResetStreamLocked(long id, long code, long finalSize)
    {
        if (FindReceivingLocked(id) is not { } stream)
        {
            return;
        }

        var complete = stream.FinalSize is { } size && stream.Receive.ReadOffset + stream.Receive.Available == size;
        OnReceivedUpToLocked(stream, finalSize, finalSize);
        if (!stream.Discarding && !complete)
        {
            stream.ReadError ??= new QuicStreamException($"The server reset the stream (0x{code:x}).", code, byPeer: true);
            DiscardLocked(stream);
            stream.SignalReader();
        }

        RemoveIfFinishedLocked(stream);
    }

    /// <summary>Checks and accounts for the stream reaching <paramref name="end"/> (RFC 9000 §4.1, §4.5).</summary>
    private void OnReceivedUpToLocked(QuicStream stream, long end, long? finalSize)
    {
        if ((stream.FinalSize is { } known && (end > known || (finalSize is not null && finalSize != known)))
            || (finalSize is { } final && final < stream.Highest))
        {
            throw new QuicTransportException(QuicErrorCode.FinalSizeError, "The stream's final size changed.");
        }

        stream.FinalSize ??= finalSize;
        if (end <= stream.Highest)
        {
            return;
        }

        var added = end - stream.Highest;
        if (end > stream.ReceiveLimit || added > _receiveLimit - _receivedData)
        {
            throw new QuicTransportException(QuicErrorCode.FlowControlError, "The server sent more than it was allowed.");
        }

        stream.Highest = end;
        _receivedData += added;
        if (stream.Discarding)
        {
            CreditConnectionLocked(added);
        }
        else
        {
            UpdateMaxDataLocked();
        }
    }

    /// <summary>The stream a frame carrying data to this side names, opened now if the server just did. Null: closed already.</summary>
    private QuicStream? FindReceivingLocked(long id)
    {
        if ((id & 3) == 2)
        {
            throw new QuicTransportException(QuicErrorCode.StreamStateError, "Data on a send-only stream.");
        }

        return FindLocked(id);
    }

    private QuicStream? FindSendingLocked(long id)
    {
        if ((id & 3) == 3)
        {
            throw new QuicTransportException(QuicErrorCode.StreamStateError, "Control for a receive-only stream.");
        }

        return FindLocked(id);
    }

    private QuicStream? FindLocked(long id)
    {
        if (_streams.TryGetValue(id, out var stream))
        {
            return stream;
        }

        var index = id >> 2;
        switch (id & 3)
        {
            case 0 when index >= _bidirectionalOpened:
            case 2 when index >= _unidirectionalOpened:
                throw new QuicTransportException(QuicErrorCode.StreamStateError, "The server used a stream this client never opened.");
            case 1:
                // HTTP/3 has no server-initiated bidirectional streams (RFC 9114 §6.1), whatever the profile had to advertise.
                throw new QuicTransportException(QuicErrorCode.StreamLimitError, "The server opened a bidirectional stream.");
            case 3 when index >= _peerUnidirectionalLimit:
                throw new QuicTransportException(QuicErrorCode.StreamLimitError, "The server opened too many streams.");
            case 3 when index >= _peerUnidirectionalOpened:
                // Opening a stream opens those before it (RFC 9000 §3.2).
                while (_peerUnidirectionalOpened <= index)
                {
                    stream = new QuicStream(this, (_peerUnidirectionalOpened++ * 4) + 3, 0, _local.InitialMaxStreamDataUni);
                    _streams.Add(stream.Id, stream);
                    _incomingStreams.Writer.TryWrite(stream);
                }

                return stream;
            default:
                return null;
        }
    }

    private void RemoveIfFinishedLocked(QuicStream stream)
    {
        if (!stream.SendFinished || !stream.ReceiveFinished || !_streams.Remove(stream.Id))
        {
            return;
        }

        if (stream.IsServerInitiated)
        {
            _peerUnidirectionalClosed++;
            _maxStreamsPending |= _peerUnidirectionalLimit - _peerUnidirectionalClosed <= _local.InitialMaxStreamsUni / 2;
        }
    }

    private void OnMaxStreamsLocked(bool bidirectional, long limit)
    {
        if (limit > 1L << 60)
        {
            throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "MAX_STREAMS is too large.");
        }

        if (!bidirectional)
        {
            _unidirectionalLimit = Math.Max(_unidirectionalLimit, limit);
            return;
        }

        if (limit <= _bidirectionalLimit)
        {
            return;
        }

        _bidirectionalLimit = limit;
        while (_openWaiters.TryDequeue(out var waiter))
        {
            // All of them: some may have been cancelled, and those that find no room wait again.
            waiter.TrySetResult();
        }
    }

    private void OnMaxDataLocked(long limit)
    {
        if (limit <= _sendLimit)
        {
            return;
        }

        _sendLimit = limit;
        foreach (var stream in _connectionBlocked)
        {
            EnqueueLocked(stream);
        }

        _connectionBlocked.Clear();
    }

    private void OnMaxStreamDataLocked(long id, long limit)
    {
        if (FindSendingLocked(id) is { } stream && limit > stream.SendLimit)
        {
            stream.SendLimit = limit;
            EnqueueLocked(stream);
        }
    }

    private void OnStopSendingLocked(long id, long code)
    {
        if (FindSendingLocked(id) is { } stream)
        {
            // RFC 9000 §3.5: answer with a RESET_STREAM carrying the same code.
            ResetLocked(stream, code, new QuicStreamException($"The server stopped reading the stream (0x{code:x}).", code, byPeer: true));
        }
    }

    private void EnqueueLocked(QuicStream stream)
    {
        if (!stream.Queued)
        {
            stream.Queued = true;
            _sendQueue.Enqueue(stream);
        }
    }

    private void ThrowIfClosed()
    {
        if (_closeReason is { } reason)
        {
            throw Rethrow(reason);
        }
    }

    /// <summary>One error reaches many callers; each gets its own exception, so stack traces don't pile up in a shared one.</summary>
    private static Exception Rethrow(Exception error) => error switch
    {
        QuicConnectionException e => new QuicConnectionException(e.Message, e.Code, e.IsApplicationError, e.ByPeer, e.InnerException ?? e),
        QuicStreamException e => new QuicStreamException(e.Message, e.Code, e.ByPeer),
        _ => error,
    };
}
