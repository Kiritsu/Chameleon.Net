namespace Chameleon.Net.Quic;

/// <summary>A window over a byte stream that slides forward: bytes are addressed by stream offset and released from the front.</summary>
internal sealed class QuicSlidingBuffer
{
    /// <summary>A drained buffer larger than this is given back.</summary>
    private const int RetainedCapacity = 64 * 1024;

    private byte[] _data = [];
    private int _head;

    /// <summary>Stream offset of the first byte still held.</summary>
    public long Start { get; private set; }

    /// <summary>A span over [<paramref name="offset"/>, offset + length), which must not start before <see cref="Start"/>.</summary>
    /// <param name="used">Bytes from <see cref="Start"/> already holding data, which must survive a move.</param>
    public Span<byte> Reserve(long offset, int length, int used)
    {
        var needed = checked((int)(offset - Start) + length);
        if (_head + needed > _data.Length)
        {
            // Moving only when it frees at least half keeps the copying proportional to the bytes that pass through.
            var target = needed <= _data.Length / 2 ? _data : new byte[Math.Max(needed, Math.Min(needed * 2L, Array.MaxLength))];
            _data.AsSpan(_head, Math.Min(used, _data.Length - _head)).CopyTo(target);
            _data = target;
            _head = 0;
        }

        return _data.AsSpan(_head + (int)(offset - Start), length);
    }

    public ReadOnlySpan<byte> Slice(long offset, int length) => _data.AsSpan(_head + (int)(offset - Start), length);

    /// <param name="empty">Nothing is left after this, so the memory can go.</param>
    public void Release(long upTo, bool empty)
    {
        _head += (int)(upTo - Start);
        Start = upTo;
        if (empty)
        {
            _head = 0;
            if (_data.Length > RetainedCapacity)
            {
                _data = [];
            }
        }
    }
}

/// <summary>Bytes written to a stream (or to a CRYPTO stream) until the peer acknowledges them: what was never sent, what was lost.</summary>
internal sealed class QuicSendBuffer
{
    private readonly QuicSlidingBuffer _buffer = new();
    private readonly QuicRangeSet _acknowledged = new();
    private readonly QuicRangeSet _lost = new();
    private bool _finSent;
    private bool _finAcknowledged;

    /// <summary>Everything written so far.</summary>
    public long Length { get; private set; }

    /// <summary>The first byte never sent.</summary>
    public long NextOffset { get; private set; }

    public bool Finished { get; private set; }

    /// <summary>Bytes held for a first transmission or a retransmission.</summary>
    public int Buffered => (int)(Length - _buffer.Start);

    public bool IsAcknowledged => Finished && _finAcknowledged && Buffered == 0;

    public void Append(ReadOnlySpan<byte> data)
    {
        data.CopyTo(_buffer.Reserve(Length, data.Length, Buffered));
        Length += data.Length;
    }

    public void Finish() => Finished = true;

    /// <param name="limit">The peer's flow-control limit; retransmissions are below it already.</param>
    public bool HasPending(long limit) => !_lost.IsEmpty || NextOffset < Math.Min(Length, limit) || FinPending;

    /// <summary>Where the data <see cref="TryTake"/> picks starts.</summary>
    public long PendingOffset => _lost.IsEmpty ? NextOffset : _lost[0].Start;

    public bool HasRetransmission => !_lost.IsEmpty;

    private bool FinPending => Finished && !_finSent && NextOffset == Length;

    /// <summary>Picks what to send next, lost bytes first, and counts it as sent.</summary>
    public bool TryTake(int maxLength, long limit, out long offset, out int length, out bool fin)
    {
        if (!_lost.IsEmpty)
        {
            if (maxLength <= 0)
            {
                (offset, length, fin) = (0, 0, false);
                return false;
            }

            var (start, end) = _lost[0];
            offset = start;
            length = (int)Math.Min(maxLength, end - start);
            _lost.Remove(offset, offset + length);
        }
        else
        {
            offset = NextOffset;
            length = (int)Math.Max(0, Math.Min(maxLength, Math.Min(Length, limit) - NextOffset));
            NextOffset += length;
        }

        fin = Finished && !_finSent && offset + length == Length;
        _finSent |= fin;
        return length > 0 || fin;
    }

    /// <summary>Counts everything as sent but the middle, which is next in line.</summary>
    public void TakeEnds(int first, int last)
    {
        NextOffset = Length;
        _lost.Add(first, Length - last);
    }

    public void CopyTo(long offset, Span<byte> destination) => _buffer.Slice(offset, destination.Length).CopyTo(destination);

    public void OnAcknowledged(long offset, int length, bool fin)
    {
        _finAcknowledged |= fin;
        _lost.Remove(offset, offset + length);
        _acknowledged.Add(Math.Max(offset, _buffer.Start), offset + length);
        var start = _acknowledged.EndOfRangeAt(_buffer.Start);
        if (start > _buffer.Start)
        {
            _acknowledged.Remove(0, start);
            _buffer.Release(start, empty: start == Length);
        }
    }

    public void OnLost(long offset, int length, bool fin)
    {
        if (fin && !_finAcknowledged)
        {
            _finSent = false;
        }

        offset = Math.Max(offset, _buffer.Start);
        var end = Math.Max(offset, Math.Min(NextOffset, offset + length));
        while (offset < end)
        {
            var acknowledged = _acknowledged.EndOfRangeAt(offset);
            if (acknowledged > offset)
            {
                offset = acknowledged;
                continue;
            }

            var gapEnd = end;
            for (var i = 0; i < _acknowledged.Count; i++)
            {
                if (_acknowledged[i].Start > offset)
                {
                    gapEnd = Math.Min(end, _acknowledged[i].Start);
                    break;
                }
            }

            _lost.Add(offset, gapEnd);
            offset = gapEnd;
        }
    }

    /// <summary>After a Retry the server has seen none of it.</summary>
    public void Rewind()
    {
        _lost.Clear();
        NextOffset = _buffer.Start;
    }

    /// <summary>The stream was reset: nothing more will be sent.</summary>
    public void Abandon()
    {
        _lost.Clear();
        _acknowledged.Clear();
        _buffer.Release(Length, empty: true);
        NextOffset = Length;
        _finSent = true;
    }
}

/// <summary>Puts a stream back in order. The caller bounds offsets by flow control, which bounds the memory.</summary>
internal sealed class QuicReceiveBuffer
{
    /// <summary>Each gap costs time and memory out of proportion to the bytes sent; no honest peer leaves this many.</summary>
    private const int MaxRanges = 4096;

    private readonly QuicSlidingBuffer _buffer = new();
    private readonly QuicRangeSet _received = new();

    /// <summary>Next byte to read.</summary>
    public long ReadOffset => _buffer.Start;

    /// <summary>One past the highest byte received.</summary>
    public long Highest { get; private set; }

    public int Available => (int)(_received.EndOfRangeAt(ReadOffset) - ReadOffset);

    public void Write(long offset, ReadOnlySpan<byte> data)
    {
        var end = offset + data.Length;
        if (end <= ReadOffset || data.IsEmpty)
        {
            return;
        }

        if (offset < ReadOffset)
        {
            data = data[(int)(ReadOffset - offset)..];
            offset = ReadOffset;
        }

        data.CopyTo(_buffer.Reserve(offset, data.Length, (int)Math.Max(0, Highest - ReadOffset)));
        Highest = Math.Max(Highest, end);
        _received.Add(offset, end);
        if (_received.Count > MaxRanges)
        {
            throw new QuicTransportException(QuicErrorCode.InternalError, "The stream arrives in too many pieces.");
        }
    }

    public int Read(Span<byte> destination)
    {
        var count = Math.Min(destination.Length, Available);
        if (count > 0)
        {
            _buffer.Slice(ReadOffset, count).CopyTo(destination);
            Skip(count);
        }

        return count;
    }

    /// <summary>Drops everything received.</summary>
    public void Discard()
    {
        _received.Clear();
        _buffer.Release(Highest, empty: true);
    }

    private void Skip(int count)
    {
        var offset = ReadOffset + count;
        _received.Remove(0, offset);
        _buffer.Release(offset, empty: offset == Highest);
    }
}
