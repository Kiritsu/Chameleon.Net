namespace Chameleon.Net.Quic;

internal enum QuicSentFrameKind
{
    Ack,
    Crypto,
    Stream,
    MaxData,
    MaxStreamData,
    MaxStreams,
    ResetStream,
    StopSending,
    RetireConnectionId,
}

/// <summary>What a packet carried, to release or repeat it once the packet's fate is known. Frames that aren't repeated (PING, PADDING,
/// PATH_RESPONSE, the BLOCKED ones) are not recorded.</summary>
/// <param name="Offset">Of the data; the largest packet number of an ACK; the sequence number of a RETIRE_CONNECTION_ID.</param>
internal readonly record struct QuicSentFrame(QuicSentFrameKind Kind, QuicStream? Stream = null, long Offset = 0, int Length = 0, bool Fin = false);

internal sealed record QuicSentPacket(long Number, long Time, int Size, bool AckEliciting, bool InFlight, List<QuicSentFrame> Frames)
{
    /// <summary>Its contents went out again in a probe, which is the one to repeat next.</summary>
    public bool Probed { get; set; }
}

/// <summary>One packet number space (RFC 9000 §12.3): what was sent and received in it, and its CRYPTO stream.</summary>
internal sealed class QuicPacketSpace(QuicEncryptionLevel level, long firstPacketNumber)
{
    /// <summary>Older ranges are forgotten: the server has long stopped caring.</summary>
    private const int MaxReceivedRanges = 64;

    private readonly List<QuicSentPacket?> _sent = [];
    private int _sentHead;
    private long _forgottenBelow;

    public QuicEncryptionLevel Level => level;

    public QuicSendBuffer CryptoSend { get; } = new();

    public QuicReceiveBuffer CryptoReceive { get; } = new();

    public long NextPacketNumber { get; private set; } = firstPacketNumber;

    public long LargestAcknowledged { get; set; } = -1;

    /// <summary>When the earliest packet not yet acknowledged but overtaken counts as lost; null when there is none.</summary>
    public long? LossTime { get; set; }

    public long LastAckElicitingTime { get; private set; }

    public int AckElicitingInFlight { get; private set; }

    /// <summary>Ack-eliciting packets to send whatever the congestion window says.</summary>
    public int Probes { get; set; }

    public QuicRangeSet Received { get; } = new();

    public long LargestReceived { get; private set; } = -1;

    public long LargestReceivedTime { get; private set; }

    /// <summary>Ack-eliciting packets received since the last ACK was sent.</summary>
    public int Unacknowledged { get; set; }

    /// <summary>When an ACK is due at the latest; null when none is.</summary>
    public long? AckDeadline { get; set; }

    /// <summary>Oldest first.</summary>
    public IEnumerable<QuicSentPacket> Outstanding
    {
        get
        {
            for (var i = _sentHead; i < _sent.Count; i++)
            {
                if (_sent[i] is { } packet)
                {
                    yield return packet;
                }
            }
        }
    }

    public bool AlreadyReceived(long packetNumber) => packetNumber < _forgottenBelow || Received.Contains(packetNumber);

    /// <returns>Whether the packet came out of order, i.e. is to be acknowledged at once.</returns>
    public bool OnReceived(long packetNumber, long now)
    {
        var inOrder = packetNumber == LargestReceived + 1 || LargestReceived < 0;
        Received.Add(packetNumber, packetNumber + 1);
        _forgottenBelow = Math.Max(_forgottenBelow, Received.TrimTo(MaxReceivedRanges) + 1);
        if (packetNumber > LargestReceived)
        {
            LargestReceived = packetNumber;
            LargestReceivedTime = now;
        }

        return !inOrder;
    }

    /// <summary>The server knows which packets we got up to <paramref name="packetNumber"/>, so later ACKs needn't repeat it.</summary>
    public void ForgetReceivedUpTo(long packetNumber)
    {
        Received.Remove(0, packetNumber);
        _forgottenBelow = Math.Max(_forgottenBelow, packetNumber);
    }

    /// <summary>Passes over packet numbers that went to another space, or to none.</summary>
    public void SkipTo(long packetNumber)
    {
        for (; NextPacketNumber < packetNumber; NextPacketNumber++)
        {
            _sent.Add(null);
        }
    }

    public void OnSent(QuicSentPacket packet)
    {
        SkipTo(packet.Number);
        NextPacketNumber = packet.Number + 1;
        _sent.Add(packet);
        if (packet.AckEliciting)
        {
            AckElicitingInFlight++;
            LastAckElicitingTime = packet.Time;
        }
    }

    /// <summary>Removes and returns outstanding packets numbered from <paramref name="first"/> to <paramref name="last"/>.</summary>
    public void Take(long first, long last, List<QuicSentPacket> taken)
    {
        // Packet numbers are consecutive, so a packet's index follows from its number.
        var baseNumber = NextPacketNumber - _sent.Count;
        var from = (int)Math.Max(_sentHead, first - baseNumber);
        var to = (int)Math.Min(_sent.Count - 1, last - baseNumber);
        for (var i = from; i <= to; i++)
        {
            if (_sent[i] is { } packet)
            {
                taken.Add(packet);
                Remove(i, packet);
            }
        }

        Compact();
    }

    /// <summary>Removes and returns the packets that count as lost, given that <see cref="LargestAcknowledged"/> arrived.</summary>
    public void TakeLost(long sentBefore, long packetThreshold, long lossDelay, List<QuicSentPacket> lost)
    {
        LossTime = null;
        for (var i = _sentHead; i < _sent.Count; i++)
        {
            if (_sent[i] is not { } packet)
            {
                continue;
            }

            if (packet.Number > LargestAcknowledged)
            {
                break;
            }

            if (packet.Time <= sentBefore || LargestAcknowledged >= packet.Number + packetThreshold)
            {
                lost.Add(packet);
                Remove(i, packet);
            }
            else
            {
                LossTime = Math.Min(LossTime ?? long.MaxValue, packet.Time + lossDelay);
            }
        }

        Compact();
    }

    private void Remove(int index, QuicSentPacket packet)
    {
        _sent[index] = null;
        if (packet.AckEliciting)
        {
            AckElicitingInFlight--;
        }
    }

    private void Compact()
    {
        while (_sentHead < _sent.Count && _sent[_sentHead] is null)
        {
            _sentHead++;
        }

        if (_sentHead > 64 && _sentHead > _sent.Count / 2)
        {
            _sent.RemoveRange(0, _sentHead);
            _sentHead = 0;
        }
    }
}

/// <summary>RFC 9002 §5: smoothed round-trip time, in microseconds.</summary>
/// <param name="initial">kInitialRtt.</param>
internal sealed class QuicRoundTripTime(long initial)
{
    /// <summary>kGranularity.</summary>
    public const long Granularity = 1_000;

    private long _minimum;

    public bool HasSample { get; private set; }

    public long FirstSampleTime { get; private set; }

    public long Latest { get; private set; }

    public long Smoothed { get; private set; } = initial;

    public long Variation { get; private set; } = initial / 2;

    /// <summary>Probe timeout, without the peer's acknowledgement delay and before backoff.</summary>
    public long ProbeTimeout => Smoothed + Math.Max(4 * Variation, Granularity);

    /// <summary>How long after a later packet was acknowledged an earlier one counts as lost (kTimeThreshold, 9/8).</summary>
    public long LossDelay => Math.Max(Math.Max(Latest, Smoothed) * 9 / 8, Granularity);

    public void Update(long sample, long ackDelay, long now)
    {
        Latest = Math.Max(sample, 1);
        if (!HasSample)
        {
            HasSample = true;
            FirstSampleTime = now;
            _minimum = Latest;
            Smoothed = Latest;
            Variation = Latest / 2;
            return;
        }

        _minimum = Math.Min(_minimum, Latest);
        var adjusted = Latest >= _minimum + ackDelay ? Latest - ackDelay : Latest;
        Variation = ((3 * Variation) + Math.Abs(Smoothed - adjusted)) / 4;
        Smoothed = ((7 * Smoothed) + adjusted) / 8;
    }
}

/// <summary>NewReno (RFC 9002 §7) with a token-bucket pacer.</summary>
internal sealed class QuicCongestionController(int maxDatagramSize)
{
    /// <summary>Timers fire about every 16 ms on Windows: a pacer that allows less than one tick's worth at once would halve the rate.</summary>
    private const long PacingQuantum = 20_000;

    private long _slowStartThreshold = long.MaxValue;
    private long _recoveryStart = long.MinValue;
    private long _avoidanceCredit;
    private double _tokens = 10 * maxDatagramSize;
    private long _lastRefill;

    /// <summary>kInitialWindow.</summary>
    public long Window { get; private set; } = Math.Min(10 * maxDatagramSize, Math.Max(2 * maxDatagramSize, 14720));

    public long BytesInFlight { get; private set; }

    public bool HasRoom => BytesInFlight + maxDatagramSize <= Window;

    private int MinimumWindow => 2 * maxDatagramSize;

    /// <summary>How long until the pacer lets another datagram go; 0 for now.</summary>
    public long PacingDelay(long now, long smoothedRtt)
    {
        // RFC 9002 §7.7 suggests 1.25; slow start needs room to double every round trip.
        var rate = (Window < _slowStartThreshold ? 2.0 : 1.25) * Window / Math.Max(smoothedRtt, 1);
        var capacity = Math.Max(10 * maxDatagramSize, rate * PacingQuantum);
        _tokens = Math.Min(capacity, _tokens + ((now - _lastRefill) * rate));
        _lastRefill = now;
        return _tokens >= maxDatagramSize ? 0 : (long)((maxDatagramSize - _tokens) / rate) + 1;
    }

    public void OnSent(int bytes)
    {
        BytesInFlight += bytes;
        _tokens -= bytes;
    }

    public void OnDiscarded(int bytes) => BytesInFlight -= bytes;

    /// <param name="limited">Whether the window, not the application, held the sender back.</param>
    public void OnAcknowledged(QuicSentPacket packet, bool limited)
    {
        BytesInFlight -= packet.Size;
        if (packet.Time <= _recoveryStart || !limited)
        {
            return;
        }

        if (Window < _slowStartThreshold)
        {
            Window += packet.Size;
            return;
        }

        _avoidanceCredit += packet.Size;
        if (_avoidanceCredit >= Window)
        {
            _avoidanceCredit -= Window;
            Window += maxDatagramSize;
        }
    }

    public void OnLost(long bytes, long latestSentTime, bool persistentCongestion, long now)
    {
        BytesInFlight -= bytes;
        if (latestSentTime > _recoveryStart)
        {
            _recoveryStart = now;
            _slowStartThreshold = Math.Max(Window / 2, MinimumWindow);
            Window = _slowStartThreshold;
            _avoidanceCredit = 0;
        }

        if (persistentCongestion)
        {
            Window = MinimumWindow;
            _recoveryStart = long.MinValue;
        }
    }
}
