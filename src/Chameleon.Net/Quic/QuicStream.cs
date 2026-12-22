namespace Chameleon.Net.Quic;

/// <summary>One stream. All state is guarded by the connection's lock; the connection moves the bytes.</summary>
internal sealed class QuicStream(QuicConnection connection, long id, long sendLimit, long receiveWindow)
{
    /// <summary>Written bytes a stream holds before writers wait.</summary>
    internal const int MaxBufferedSend = 1024 * 1024;

    public long Id => id;

    public bool IsServerInitiated => (id & 1) != 0;

    public bool IsUnidirectional => (id & 2) != 0;

    public bool CanSend => !IsUnidirectional || !IsServerInitiated;

    public bool CanReceive => !IsUnidirectional || IsServerInitiated;

    // Sending.
    internal QuicSendBuffer Send { get; } = new();

    internal long SendLimit { get; set; } = sendLimit;

    internal long? ResetCode { get; set; }

    /// <summary>Bytes sent before the reset.</summary>
    internal long ResetFinalSize { get; set; }

    internal bool ResetPending { get; set; }

    internal bool ResetAcknowledged { get; set; }

    internal bool SendFinished => !CanSend || Send.IsAcknowledged || (ResetCode is not null && ResetAcknowledged);

    // Receiving.
    internal QuicReceiveBuffer Receive { get; } = new();

    /// <summary>What the server may send up to.</summary>
    internal long ReceiveLimit { get; set; } = receiveWindow;

    internal long ReceiveWindow { get; } = receiveWindow;

    internal bool MaxStreamDataPending { get; set; }

    internal long? FinalSize { get; set; }

    /// <summary>Everything that arrives is dropped: the reader gave up, or the server reset the stream.</summary>
    internal bool Discarding { get; set; }

    internal long? StopSendingCode { get; set; }

    internal bool StopSendingPending { get; set; }

    /// <summary>One past the highest offset received, dropped bytes included: what flow control counts.</summary>
    internal long Highest { get; set; }

    internal bool ReceiveFinished => !CanReceive || (FinalSize is { } size && (Discarding || Receive.ReadOffset == size));

    // Both.
    internal Exception? ReadError { get; set; }

    internal Exception? WriteError { get; set; }

    internal TaskCompletionSource? Reader { get; set; }

    internal TaskCompletionSource? Writer { get; set; }

    /// <summary>In the connection's queue of streams with something to send.</summary>
    internal bool Queued { get; set; }

    /// <returns>0 once the server finished the stream and everything was read.</returns>
    /// <exception cref="QuicStreamException">The server, or <see cref="StopReceiving"/>, cut it short.</exception>
    /// <exception cref="QuicConnectionException">The connection closed.</exception>
    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken) => connection.ReadAsync(this, buffer, cancellationToken);

    /// <summary>Queues bytes to send, waiting while too many are unacknowledged.</summary>
    /// <param name="finish">Ends the stream after them.</param>
    public ValueTask WriteAsync(ReadOnlyMemory<byte> data, bool finish, CancellationToken cancellationToken) =>
        connection.WriteAsync(this, data, finish, cancellationToken);

    /// <summary>Queues bytes to go out along with the next ones written to any stream. Dropped if too many are unacknowledged.</summary>
    public void Enqueue(ReadOnlySpan<byte> data) => connection.Enqueue(this, data);

    /// <summary>RESET_STREAM: gives up sending, unless everything was sent and acknowledged.</summary>
    public void Reset(long code) => connection.ResetStream(this, code);

    /// <summary>STOP_SENDING: gives up reading, unless everything was received.</summary>
    public void StopReceiving(long code) => connection.StopReceiving(this, code);

    internal void SignalReader()
    {
        Reader?.TrySetResult();
        Reader = null;
    }

    internal void SignalWriter()
    {
        Writer?.TrySetResult();
        Writer = null;
    }

    internal void Fail(Exception error)
    {
        ReadError ??= error;
        WriteError ??= error;
        SignalReader();
        SignalWriter();
    }
}
