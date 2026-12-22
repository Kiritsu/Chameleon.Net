using System.Net.Sockets;
using System.Text;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Quic;

/// <summary>Packets going out, loss recovery and timers (RFC 9000 §13, RFC 9002).</summary>
internal sealed partial class QuicConnection
{
    /// <summary>RFC 9000 §14.1: every datagram with an Initial packet, and the least any path must carry.</summary>
    private const int MinimumInitialDatagram = 1200;

    private const int MaxCryptoBuffer = 256 * 1024;
    private const int MaxPathResponses = 4;
    private const int MaxPendingRetirements = 256;
    private const int MaxAckRanges = 32;

    /// <summary>kPacketThreshold.</summary>
    private const int PacketThreshold = 3;

    /// <summary>kPersistentCongestionThreshold.</summary>
    private const int PersistentCongestionThreshold = 3;

    /// <summary>Below this a packet isn't worth its header.</summary>
    private const int MinimumPacketRoom = 48;

    /// <summary>Unanswered probes before the path can count as dead.</summary>
    private const int BlackholeProbeTimeouts = 5;

    /// <summary>With streams open, silence this long gets a PING, as in quiche (<c>kPingTimeoutSecs</c>).</summary>
    private const long KeepAliveDelay = 15_000_000;

    private readonly List<PendingPacket> _pendingPackets = [];
    private QuicEncryptionLevel _tlsLevelReached;
    private int _probeTimeouts;
    private long? _pacingDeadline;
    private bool _windowLimited;

    private long _idleSince;
    private bool _elicitingSinceReceive;
    private bool _keepAliveSent;
    private bool _pingPending;

    private long _phaseFirstSent;
    private long _phasePacketsSent;

    /// <summary>A packet written into the datagram being built, still in the clear.</summary>
    private sealed class PendingPacket
    {
        public required QuicEncryptionLevel Level { get; init; }

        public required int Start { get; set; }

        /// <summary>From <see cref="Start"/>; the packet number is right before the payload.</summary>
        public required int HeaderLength { get; init; }

        public required long Number { get; init; }

        public required int PacketNumberLength { get; init; }

        public int PayloadLength { get; set; }

        public bool AckEliciting { get; set; }

        public bool InFlight { get; set; }

        /// <summary>Where the STREAM frame written last starts in the payload, if its length can go should nothing follow it.</summary>
        public int? LastStreamFrame { get; set; }

        /// <summary>Its last frame has no length, so nothing can follow.</summary>
        public bool IsFull { get; set; }

        public List<QuicSentFrame> Frames { get; } = [];

        public int End => Start + HeaderLength + PayloadLength + QuicPacketKey.TagLength;
    }

    private static long Microseconds(TimeSpan time) => time.Ticks / TimeSpan.TicksPerMicrosecond;

    /// <summary>Sends everything that can go now, then sets the timer for the rest.</summary>
    private void FlushLocked(long now)
    {
        if (_closeReason is not null)
        {
            return;
        }

        try
        {
            MaybeUpdateKeysLocked();
            while (BuildDatagramLocked(now) is var length and > 0)
            {
                Transmit(_sendBuffer.AsSpan(0, length));
            }

            ArmTimerLocked(now);
        }
        catch (QuicTransportException exception)
        {
            FailLocked(exception);
        }
    }

    private void Transmit(ReadOnlySpan<byte> datagram)
    {
        try
        {
            _socket.Send(datagram);
        }
        catch (SocketException exception) when (_handshakeComplete || exception.SocketErrorCode is SocketError.WouldBlock or SocketError.MessageSize
            or SocketError.NoBufferSpaceAvailable or SocketError.ConnectionReset or SocketError.ConnectionRefused)
        {
            // Like a datagram lost on the way; an unreachable port also fails the receive loop.
        }
        catch (SocketException exception)
        {
            TerminateLocked(new QuicConnectionException("The server can't be reached over UDP.", inner: exception));
        }
    }

    /// <summary>Fills <see cref="_sendBuffer"/> with up to one packet per encryption level.</summary>
    /// <returns>Its length; 0 when there is nothing to send now.</returns>
    private int BuildDatagramLocked(long now)
    {
        if (_closeReason is not null)
        {
            return 0;
        }

        var packets = _pendingPackets;
        packets.Clear();
        _pacingDeadline = null;
        var limit = (int)Math.Min(_maxDatagramSize, _peer.MaxUdpPayloadSize);
        var hasRoom = _congestion.HasRoom;
        var pacingDelay = hasRoom && _handshakeComplete ? _congestion.PacingDelay(now, _rtt.Smoothed) : 0;
        var expand = false;
        var used = 0;

        foreach (var space in _spaces)
        {
            if (!HasSendKeys(space.Level) || limit - used < MinimumPacketRoom + HeaderLength(space))
            {
                continue;
            }

            var probing = space.Probes > 0;
            var packet = new PendingPacket
            {
                Level = space.Level,
                Start = used,
                HeaderLength = HeaderLength(space),
                Number = NextPacketNumber(space),
                PacketNumberLength = PacketNumberLength(space),
            };
            var writer = new QuicWriter(_sendBuffer.AsSpan(used + packet.HeaderLength, limit - used - packet.HeaderLength - QuicPacketKey.TagLength));
            var mayElicit = probing || (hasRoom && pacingDelay == 0);
            if (space.Level == QuicEncryptionLevel.Application)
            {
                if (!mayElicit && HasApplicationDataLocked())
                {
                    _windowLimited |= !hasRoom;
                    _pacingDeadline = hasRoom ? now + pacingDelay : null;
                }

                expand |= WriteApplicationFrames(space, ref writer, packet, mayElicit, now);
            }
            else
            {
                WriteHandshakeFrames(space, ref writer, packet, mayElicit, now);
            }

            if (probing && !packet.AckEliciting && writer.Remaining > 0)
            {
                writer.WriteByte(0x01); // PING
                packet.AckEliciting = true;
            }

            if (writer.Position == 0)
            {
                continue;
            }

            packet.PayloadLength = writer.Position;
            if (!expand)
            {
                DropLastStreamLength(packet);
            }

            // Header protection samples 16 bytes from 4 after the packet number's start.
            var shortfall = QuicHeaderKey.SampleOffset - packet.PacketNumberLength - packet.PayloadLength;
            if (shortfall > 0)
            {
                writer.WriteZeros(shortfall);
                packet.PayloadLength += shortfall;
                packet.InFlight = true;
            }

            packet.InFlight |= packet.AckEliciting;
            packets.Add(packet);
            used = packet.End;
        }

        if (packets.Count == 0)
        {
            return 0;
        }

        // RFC 9000 §14.1: even datagrams that only acknowledge the server's Initial.
        var target = packets[0].Level == QuicEncryptionLevel.Initial ? Math.Min(limit, _maxDatagramSize) : expand ? MinimumInitialDatagram : 0;
        if (used < target)
        {
            Pad(packets, used, target);
            used = target;
        }

        foreach (var packet in packets)
        {
            SealLocked(packet, now);
        }

        if (packets.Exists(static packet => packet.Level == QuicEncryptionLevel.Handshake) && _levelKeys[0] is not null)
        {
            // RFC 9001 §4.9.1.
            DiscardLevelLocked(QuicEncryptionLevel.Initial);
        }

        return used;
    }

    /// <summary>Extends the first packet with PADDING, as quiche does, moving up those behind it.</summary>
    private void Pad(List<PendingPacket> packets, int used, int target)
    {
        var first = packets[0];
        var added = target - used;
        _sendBuffer.AsSpan(first.End, used - first.End).CopyTo(_sendBuffer.AsSpan(first.End + added));
        _sendBuffer.AsSpan(first.End - QuicPacketKey.TagLength, added).Clear();
        first.PayloadLength += added;
        first.InFlight = true;
        foreach (var packet in packets.Skip(1))
        {
            packet.Start += added;
        }
    }

    /// <summary>Takes the length out of the packet's last frame if that is a STREAM frame, which then runs to the packet's end.</summary>
    private void DropLastStreamLength(PendingPacket packet)
    {
        if (packet.LastStreamFrame is not { } start || packet.IsFull)
        {
            return;
        }

        var frame = _sendBuffer.AsSpan(packet.Start + packet.HeaderLength + start, packet.PayloadLength - start);
        var reader = new QuicReader(frame);
        var type = reader.ReadByte();
        reader.ReadVarInt();
        if ((type & 0x04) != 0)
        {
            reader.ReadVarInt();
        }

        var lengthStart = reader.Position;
        reader.ReadVarInt();
        var lengthLength = reader.Position - lengthStart;
        if (packet.PacketNumberLength + packet.PayloadLength - lengthLength < QuicHeaderKey.SampleOffset)
        {
            // Would need padding, which the frame would swallow.
            return;
        }

        frame[0] = (byte)(type & ~0x02);
        frame[reader.Position..].CopyTo(frame[lengthStart..]);
        packet.PayloadLength -= lengthLength;
    }

    private bool HasSendKeys(QuicEncryptionLevel level) =>
        level == QuicEncryptionLevel.Application ? _handshakeComplete : _levelKeys[(int)level] is not null;

    /// <summary>The number of the packet to be built next, those already waiting in the datagram counted in.</summary>
    private long NextPacketNumber(QuicPacketSpace space) => UnusedPacketNumber(space) + (_options.Quic.SharePacketNumbers ? _pendingPackets.Count : 0);

    private long UnusedPacketNumber(QuicPacketSpace space) =>
        _options.Quic.SharePacketNumbers ? _spaces.Max(static other => other.NextPacketNumber) : space.NextPacketNumber;

    private int PacketNumberLength(QuicPacketSpace space)
    {
        var number = NextPacketNumber(space);
        var minimum = _options.Quic.MinimumPacketNumberLength;
        if (space.Level == QuicEncryptionLevel.Initial
            && _options.Quic.InitialPacket.PacketNumberLengths is { } lengths
            && number - _options.Quic.FirstPacketNumber < lengths.Count)
        {
            minimum = lengths[(int)(number - _options.Quic.FirstPacketNumber)];
        }

        return Math.Clamp(QuicPacketHeader.PacketNumberLength(number, space.LargestAcknowledged), Math.Clamp(minimum, 1, 4), 4);
    }

    private int HeaderLength(QuicPacketSpace space)
    {
        if (space.Level == QuicEncryptionLevel.Application)
        {
            return 1 + _destinationConnectionId.Length + PacketNumberLength(space);
        }

        var token = space.Level == QuicEncryptionLevel.Initial ? QuicVarInt.Length(_token.Length) + _token.Length : 0;
        return 1 + 4 + 1 + _destinationConnectionId.Length + 1 + _sourceConnectionId.Length + token + 2 + PacketNumberLength(space);
    }

    /// <summary>Writes the header, encrypts, and records the packet as sent.</summary>
    private void SealLocked(PendingPacket packet, long now)
    {
        var space = _spaces[(int)packet.Level];
        var number = packet.Number;
        var bytes = _sendBuffer.AsSpan(packet.Start, packet.End - packet.Start);
        var writer = new QuicWriter(bytes);
        var lowBits = packet.PacketNumberLength - 1;
        if (packet.Level == QuicEncryptionLevel.Application)
        {
            writer.WriteByte((byte)(QuicPacketHeader.FixedBit | (_applicationKeys!.Phase ? 0x04 : 0) | lowBits));
            writer.WriteBytes(_destinationConnectionId);
        }
        else
        {
            writer.WriteByte((byte)(0x80 | QuicPacketHeader.FixedBit | (packet.Level == QuicEncryptionLevel.Handshake ? 0x20 : 0) | lowBits));
            writer.WriteUInt32(QuicPacketHeader.Version1);
            writer.WriteByte((byte)_destinationConnectionId.Length);
            writer.WriteBytes(_destinationConnectionId);
            writer.WriteByte((byte)_sourceConnectionId.Length);
            writer.WriteBytes(_sourceConnectionId);
            if (packet.Level == QuicEncryptionLevel.Initial)
            {
                writer.WriteVarInt(_token.Length);
                writer.WriteBytes(_token);
            }

            // Always two bytes, as quiche and neqo write it.
            var length = packet.PacketNumberLength + packet.PayloadLength + QuicPacketKey.TagLength;
            writer.WriteByte((byte)(0x40 | (length >> 8)));
            writer.WriteByte((byte)length);
        }

        for (var i = packet.PacketNumberLength - 1; i >= 0; i--)
        {
            writer.WriteByte((byte)(number >> (8 * i)));
        }

        var key = packet.Level == QuicEncryptionLevel.Application ? _applicationKeys!.Send : _levelKeys[(int)packet.Level]!.Send;
        var headerKey = packet.Level == QuicEncryptionLevel.Application ? _applicationKeys!.SendHeader : _levelKeys[(int)packet.Level]!.SendHeader;
        key.Seal(number, bytes, packet.HeaderLength);
        headerKey.Protect(bytes, packet.HeaderLength - packet.PacketNumberLength, packet.PacketNumberLength);

        space.OnSent(new QuicSentPacket(number, now, bytes.Length, packet.AckEliciting, packet.InFlight, packet.Frames));
        if (packet.Level == QuicEncryptionLevel.Application)
        {
            _phasePacketsSent++;
        }

        if (packet.InFlight)
        {
            _congestion.OnSent(bytes.Length);
        }

        if (packet.AckEliciting)
        {
            space.Probes = Math.Max(0, space.Probes - 1);
            if (!_elicitingSinceReceive)
            {
                // RFC 9000 §10.1: the first one after hearing from the server restarts the idle timer.
                _elicitingSinceReceive = true;
                _idleSince = now;
            }
        }
    }

    private void WriteHandshakeFrames(QuicPacketSpace space, ref QuicWriter writer, PendingPacket packet, bool mayElicit, long now)
    {
        if (space.AckDeadline is not null)
        {
            WriteAck(space, ref writer, packet, now);
        }

        if (!mayElicit || writer.Remaining <= 16 || !space.CryptoSend.HasPending(long.MaxValue))
        {
            return;
        }

        var pieces = TakeCrypto(space, writer.Remaining, whole: writer.Position == 0);
        packet.Frames.AddRange(pieces.Select(static piece => new QuicSentFrame(QuicSentFrameKind.Crypto, null, piece.Offset, piece.Length)));
        packet.AckEliciting = true;

        // The profile's layout covers packets with nothing but CRYPTO frames, repeated ones included.
        if (space.Level == QuicEncryptionLevel.Initial && writer.Position == 0)
        {
            WriteLayout(space, ref writer, pieces);
            return;
        }

        foreach (var (offset, length) in pieces)
        {
            WriteCrypto(space, ref writer, offset, length);
        }
    }

    /// <summary>Picks what a packet carries of the CRYPTO stream.</summary>
    /// <param name="whole">Whether the packet has nothing else.</param>
    private List<(long Offset, int Length)> TakeCrypto(QuicPacketSpace space, int room, bool whole)
    {
        var crypto = space.CryptoSend;
        if (whole
            && space.Level == QuicEncryptionLevel.Initial
            && crypto.NextOffset == 0
            && _options.Quic.InitialPacket.Crypto == QuicCryptoLayout.ChromiumChaos
            && QuicInitialLayout.SplitAcrossPackets((int)crypto.Length, room) is var (start, end))
        {
            crypto.TakeEnds(start, end);
            return [(0, start), (crypto.Length - end, end)];
        }

        var pieces = new List<(long Offset, int Length)>();
        while (room > 16 && crypto.HasPending(long.MaxValue))
        {
            crypto.TryTake(room - 9, long.MaxValue, out var offset, out var length, out _);
            pieces.Add((offset, length));
            room -= QuicInitialLayout.CryptoOverhead(offset, length) + length;
        }

        return pieces;
    }

    private void WriteLayout(QuicPacketSpace space, ref QuicWriter writer, IEnumerable<(long Offset, int Length)> pieces)
    {
        foreach (var item in QuicInitialLayout.Arrange(_options.Quic.InitialPacket.Crypto, pieces, writer.Remaining))
        {
            switch (item.Kind)
            {
                case QuicLayoutKind.Crypto:
                    WriteCrypto(space, ref writer, item.Offset, item.Length);
                    break;
                case QuicLayoutKind.Ping:
                    writer.WriteByte(0x01);
                    break;
                default:
                    writer.WriteZeros(item.Length);
                    break;
            }
        }
    }

    private static void WriteCrypto(QuicPacketSpace space, ref QuicWriter writer, long offset, int length)
    {
        writer.WriteByte(0x06);
        writer.WriteVarInt(offset);
        writer.WriteVarInt(length);
        space.CryptoSend.CopyTo(offset, writer.Take(length));
    }

    private bool HasApplicationDataLocked() => _pathResponses.Count > 0 || _retireConnectionIds.Count > 0 || _maxDataPending || _maxStreamsPending
        || _pingPending || _sendQueue.Count > 0;

    /// <returns>Whether the datagram must be expanded.</returns>
    private bool WriteApplicationFrames(QuicPacketSpace space, ref QuicWriter writer, PendingPacket packet, bool mayElicit, long now)
    {
        var hasData = mayElicit && HasApplicationDataLocked();
        if (space.AckDeadline <= now || (hasData && space.Unacknowledged > 0))
        {
            WriteAck(space, ref writer, packet, now);
        }

        if (!hasData)
        {
            return false;
        }

        var expand = false;
        while (writer.Remaining >= 9 && _pathResponses.TryDequeue(out var challenge))
        {
            writer.WriteByte(0x1B);
            writer.WriteBytes(challenge);
            packet.AckEliciting = true;
            expand = true;
        }

        while (writer.Remaining >= 9 && _retireConnectionIds.TryDequeue(out var sequence))
        {
            writer.WriteByte(0x19);
            writer.WriteVarInt(sequence);
            Sent(new(QuicSentFrameKind.RetireConnectionId, null, sequence));
        }

        if (_maxDataPending && writer.Remaining >= 9)
        {
            _maxDataPending = false;
            _receiveLimit = Math.Min(QuicVarInt.MaxValue, _consumedData + _local.InitialMaxData);
            writer.WriteByte(0x10);
            writer.WriteVarInt(_receiveLimit);
            Sent(new(QuicSentFrameKind.MaxData));
        }

        if (_maxStreamsPending && writer.Remaining >= 9)
        {
            _maxStreamsPending = false;
            _peerUnidirectionalLimit = _peerUnidirectionalClosed + _local.InitialMaxStreamsUni;
            writer.WriteByte(0x13);
            writer.WriteVarInt(_peerUnidirectionalLimit);
            Sent(new(QuicSentFrameKind.MaxStreams));
        }

        // Streams take turns, one packet each.
        for (var turns = _sendQueue.Count; turns > 0 && !packet.IsFull && writer.Remaining >= MinimumPacketRoom; turns--)
        {
            var stream = _sendQueue.Dequeue();
            stream.Queued = false;
            if (WriteStream(stream, ref writer, packet))
            {
                EnqueueLocked(stream);
            }
        }

        if (_pingPending)
        {
            _pingPending = false;
            if (!packet.AckEliciting && !packet.IsFull && writer.Remaining > 0)
            {
                writer.WriteByte(0x01);
                packet.AckEliciting = true;
            }
        }

        return expand;

        void Sent(QuicSentFrame frame)
        {
            packet.Frames.Add(frame);
            packet.AckEliciting = true;
        }
    }

    /// <returns>Whether the stream has more to send right away.</returns>
    private bool WriteStream(QuicStream stream, ref QuicWriter writer, PendingPacket packet)
    {
        // The largest control frame is a type and three integers.
        const int controlLength = 25;
        if (stream.StopSendingPending)
        {
            if (writer.Remaining < controlLength)
            {
                return true;
            }

            stream.StopSendingPending = false;
            if (stream.FinalSize is null)
            {
                writer.WriteByte(0x05);
                writer.WriteVarInt(stream.Id);
                writer.WriteVarInt(stream.StopSendingCode!.Value);
                Sent(new(QuicSentFrameKind.StopSending, stream));
            }
        }

        if (stream.MaxStreamDataPending)
        {
            if (writer.Remaining < controlLength)
            {
                return true;
            }

            stream.MaxStreamDataPending = false;
            if (stream.FinalSize is null && !stream.Discarding)
            {
                stream.ReceiveLimit = Math.Min(QuicVarInt.MaxValue, stream.Receive.ReadOffset + stream.ReceiveWindow);
                writer.WriteByte(0x11);
                writer.WriteVarInt(stream.Id);
                writer.WriteVarInt(stream.ReceiveLimit);
                Sent(new(QuicSentFrameKind.MaxStreamData, stream));
            }
        }

        if (stream.ResetPending)
        {
            if (writer.Remaining < controlLength)
            {
                return true;
            }

            stream.ResetPending = false;
            writer.WriteByte(0x04);
            writer.WriteVarInt(stream.Id);
            writer.WriteVarInt(stream.ResetCode!.Value);
            writer.WriteVarInt(stream.ResetFinalSize);
            Sent(new(QuicSentFrameKind.ResetStream, stream));
        }

        if (!stream.CanSend || stream.ResetCode is not null)
        {
            return false;
        }

        while (stream.Send.HasPending(stream.SendLimit))
        {
            var limit = Math.Min(stream.SendLimit, stream.Send.NextOffset + (_sendLimit - _sentData));
            // Datagrams are below 16 KiB, so a length never takes more than two bytes; one that need not be there makes room for data.
            var mayRunToEnd = _options.Quic.OmitLastStreamLength && _pathResponses.Count == 0 && packet.Level == QuicEncryptionLevel.Application;
            var lengthRoom = mayRunToEnd ? 0 : _maxDatagramSize < 16384 ? 2 : 4;
            var overhead = 1 + QuicVarInt.Length(stream.Id) + (stream.Send.PendingOffset > 0 ? QuicVarInt.Length(stream.Send.PendingOffset) : 0) + lengthRoom;
            if (writer.Remaining <= overhead)
            {
                return true;
            }

            var sentBefore = stream.Send.NextOffset;
            if (!stream.Send.TryTake(writer.Remaining - overhead, limit, out var offset, out var length, out var fin))
            {
                // The connection's limit, not the stream's.
                _connectionBlocked.Add(stream);
                return false;
            }

            _sentData += stream.Send.NextOffset - sentBefore;
            var hasLength = 1 + QuicVarInt.Length(stream.Id) + (offset > 0 ? QuicVarInt.Length(offset) : 0) + QuicVarInt.Length(length) + length
                <= writer.Remaining;
            packet.LastStreamFrame = mayRunToEnd ? writer.Position : null;
            packet.IsFull = !hasLength;
            writer.WriteByte((byte)(0x08 | (hasLength ? 0x02 : 0) | (offset > 0 ? 0x04 : 0) | (fin ? 0x01 : 0)));
            writer.WriteVarInt(stream.Id);
            if (offset > 0)
            {
                writer.WriteVarInt(offset);
            }

            if (hasLength)
            {
                writer.WriteVarInt(length);
            }

            stream.Send.CopyTo(offset, writer.Take(length));
            Sent(new(QuicSentFrameKind.Stream, stream, offset, length, fin));
            if (packet.IsFull)
            {
                return stream.Send.HasPending(stream.SendLimit);
            }
        }

        return false;

        void Sent(QuicSentFrame frame)
        {
            packet.LastStreamFrame = frame.Kind == QuicSentFrameKind.Stream ? packet.LastStreamFrame : null;
            packet.Frames.Add(frame);
            packet.AckEliciting = true;
        }
    }

    private void WriteAck(QuicPacketSpace space, ref QuicWriter writer, PendingPacket packet, long now)
    {
        var received = space.Received;
        if (received.IsEmpty || writer.Remaining < 40)
        {
            return;
        }

        var ranges = 1;
        while (ranges < Math.Min(MaxAckRanges, received.Count) && 40 + (ranges * 16) <= writer.Remaining)
        {
            ranges++;
        }

        // Always the exponent the profile advertises, except before the server knows it (RFC 9000 §19.3).
        var delay = space.Level == QuicEncryptionLevel.Application ? Math.Max(0, now - space.LargestReceivedTime) >> _local.AckDelayExponent : 0;
        var (start, end) = received[received.Count - 1];
        writer.WriteByte(0x02);
        writer.WriteVarInt(end - 1);
        writer.WriteVarInt(delay);
        writer.WriteVarInt(ranges - 1);
        writer.WriteVarInt(end - 1 - start);
        for (var i = 1; i < ranges; i++)
        {
            var next = received[received.Count - 1 - i];
            writer.WriteVarInt(start - next.End - 1);
            writer.WriteVarInt(next.End - 1 - next.Start);
            start = next.Start;
        }

        // Once this ACK is itself acknowledged, the ranges it carried need no repeating.
        packet.Frames.Add(new(QuicSentFrameKind.Ack, null, end - 1));
        space.Unacknowledged = 0;
        space.AckDeadline = null;
    }

    private void SendCloseLocked(long code, bool application, string reason)
    {
        // The highest level both sides surely have keys for; before that is certain, the one below as well (RFC 9000 §10.2.3).
        var packets = _pendingPackets;
        packets.Clear();
        var used = 0;
        foreach (var space in _spaces)
        {
            if (!HasSendKeys(space.Level) || _maxDatagramSize - used < 256)
            {
                continue;
            }

            var packet = new PendingPacket
            {
                Level = space.Level,
                Start = used,
                HeaderLength = HeaderLength(space),
                Number = NextPacketNumber(space),
                PacketNumberLength = PacketNumberLength(space),
            };
            var writer = new QuicWriter(_sendBuffer.AsSpan(used + packet.HeaderLength, _maxDatagramSize - used - packet.HeaderLength - QuicPacketKey.TagLength));
            if (application && space.Level == QuicEncryptionLevel.Application)
            {
                writer.WriteByte(0x1D);
                writer.WriteVarInt(code);
            }
            else
            {
                // An application code would leak application state before the handshake is confirmed: APPLICATION_ERROR stands for it.
                writer.WriteByte(0x1C);
                writer.WriteVarInt(application ? 0x0C : code);
                writer.WriteVarInt(0);
            }

            // Only this side's own errors: nothing the server could use.
            var text = application && space.Level != QuicEncryptionLevel.Application ? [] : Encoding.UTF8.GetBytes(reason);
            text = text.Length > 100 ? text[..100] : text;
            writer.WriteVarInt(text.Length);
            writer.WriteBytes(text);
            packet.PayloadLength = writer.Position;
            packets.Add(packet);
            used = packet.End;
        }

        if (packets.Count == 0)
        {
            return;
        }

        if (packets[0].Level == QuicEncryptionLevel.Initial && used < _maxDatagramSize)
        {
            Pad(packets, used, _maxDatagramSize);
            used = _maxDatagramSize;
        }

        var now = Now();
        foreach (var packet in packets)
        {
            SealLocked(packet, now);
        }

        _socket.Send(_sendBuffer.AsSpan(0, used));
    }

    private void OnAcknowledgedLocked(QuicPacketSpace space, long largest, long encodedDelay, List<QuicSentPacket> acknowledged, long now)
    {
        if (space.Level == QuicEncryptionLevel.Handshake)
        {
            _handshakeAcknowledged = true;
        }

        if (acknowledged.Count == 0)
        {
            return;
        }

        space.LargestAcknowledged = Math.Max(space.LargestAcknowledged, largest);

        // RFC 9002 §5.1: only the largest, newly acknowledged, and only if something in the frame had to be answered.
        if (acknowledged.Find(packet => packet.Number == largest) is { } newest && acknowledged.Exists(static packet => packet.AckEliciting))
        {
            var delay = 0L;
            if (space.Level == QuicEncryptionLevel.Application)
            {
                delay = encodedDelay > long.MaxValue >> 21 ? long.MaxValue : encodedDelay << _peer.AckDelayExponent;
                delay = _handshakeConfirmed ? Math.Min(delay, Microseconds(_peer.MaxAckDelay)) : delay;
            }

            _rtt.Update(now - newest.Time, delay, now);
        }

        DetectLossLocked(space, now);

        // The window only grows if it was what limited sending.
        var limited = _windowLimited || _congestion.BytesInFlight >= _congestion.Window / 2;
        _windowLimited = false;
        foreach (var packet in acknowledged)
        {
            if (packet.InFlight)
            {
                _congestion.OnAcknowledged(packet, limited);
            }

            foreach (var frame in packet.Frames)
            {
                OnFrameAcknowledgedLocked(space, frame);
            }
        }

        if (_handshakeAcknowledged || _handshakeConfirmed)
        {
            _probeTimeouts = 0;
        }
    }

    private void OnFrameAcknowledgedLocked(QuicPacketSpace space, QuicSentFrame frame)
    {
        switch (frame.Kind)
        {
            case QuicSentFrameKind.Ack:
                space.ForgetReceivedUpTo(frame.Offset);
                break;
            case QuicSentFrameKind.Crypto:
                space.CryptoSend.OnAcknowledged(frame.Offset, frame.Length, fin: false);
                break;
            case QuicSentFrameKind.Stream when frame.Stream!.ResetCode is null:
                frame.Stream.Send.OnAcknowledged(frame.Offset, frame.Length, frame.Fin);
                if (frame.Stream.Send.Buffered <= QuicStream.MaxBufferedSend / 2)
                {
                    frame.Stream.SignalWriter();
                }

                RemoveIfFinishedLocked(frame.Stream);
                break;
            case QuicSentFrameKind.ResetStream:
                frame.Stream!.ResetAcknowledged = true;
                RemoveIfFinishedLocked(frame.Stream);
                break;
        }
    }

    /// <summary>What a lost packet carried goes back to the queue, unless it is out of date.</summary>
    private void OnFrameLostLocked(QuicPacketSpace space, QuicSentFrame frame)
    {
        var stream = frame.Stream;
        switch (frame.Kind)
        {
            case QuicSentFrameKind.Crypto:
                space.CryptoSend.OnLost(frame.Offset, frame.Length, fin: false);
                break;
            case QuicSentFrameKind.Stream when stream!.ResetCode is null:
                stream.Send.OnLost(frame.Offset, frame.Length, frame.Fin);
                EnqueueLocked(stream);
                break;
            case QuicSentFrameKind.MaxData:
                _maxDataPending = true;
                break;
            case QuicSentFrameKind.MaxStreams:
                _maxStreamsPending = true;
                break;
            case QuicSentFrameKind.MaxStreamData when stream!.FinalSize is null:
                stream.MaxStreamDataPending = true;
                EnqueueLocked(stream);
                break;
            case QuicSentFrameKind.ResetStream when !stream!.ResetAcknowledged:
                stream.ResetPending = true;
                EnqueueLocked(stream);
                break;
            case QuicSentFrameKind.StopSending when stream!.FinalSize is null:
                stream.StopSendingPending = true;
                EnqueueLocked(stream);
                break;
            case QuicSentFrameKind.RetireConnectionId:
                _retireConnectionIds.Enqueue(frame.Offset);
                break;
        }
    }

    /// <summary>RFC 9002 §6.1 and §7.</summary>
    private void DetectLossLocked(QuicPacketSpace space, long now)
    {
        var lost = new List<QuicSentPacket>();
        space.TakeLost(now - _rtt.LossDelay, PacketThreshold, _rtt.LossDelay, lost);
        if (lost.Count == 0)
        {
            return;
        }

        PacketsLost += lost.Count;
        foreach (var packet in lost)
        {
            foreach (var frame in packet.Frames)
            {
                OnFrameLostLocked(space, frame);
            }
        }

        var inFlight = lost.Where(static packet => packet.InFlight).ToList();
        if (inFlight.Count > 0)
        {
            _congestion.OnLost(inFlight.Sum(static packet => (long)packet.Size), inFlight[^1].Time, IsPersistentCongestion(lost), now);
        }
    }

    /// <summary>RFC 9002 §7.6: everything sent over several probe timeouts was lost.</summary>
    private bool IsPersistentCongestion(List<QuicSentPacket> lost)
    {
        if (!_rtt.HasSample)
        {
            return false;
        }

        var duration = (_rtt.ProbeTimeout + Microseconds(_peer.MaxAckDelay)) * PersistentCongestionThreshold;
        QuicSentPacket? first = null;
        var previous = -1L;
        foreach (var packet in lost.Where(packet => packet.Time > _rtt.FirstSampleTime))
        {
            if (packet.Number != previous + 1)
            {
                first = null;
            }

            previous = packet.Number;
            if (!packet.AckEliciting)
            {
                continue;
            }

            first ??= packet;
            if (packet.Time - first.Time > duration)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>RFC 9002 §6.4: packets of a level that is over will never be acknowledged.</summary>
    private void DiscardLevelLocked(QuicEncryptionLevel level)
    {
        var space = _spaces[(int)level];
        _levelKeys[(int)level]?.Dispose();
        _levelKeys[(int)level] = null;
        var sent = new List<QuicSentPacket>();
        space.Take(0, long.MaxValue / 2, sent);
        _congestion.OnDiscarded(sent.Where(static packet => packet.InFlight).Sum(static packet => packet.Size));
        space.LossTime = null;
        space.AckDeadline = null;
        space.Probes = 0;
        _probeTimeouts = 0;
    }

    private void MaybeUpdateKeysLocked()
    {
        // RFC 9001 §6.1: only once the server confirmed the handshake and acknowledged something sent with the current keys.
        if (_applicationKeys is { } keys && _handshakeConfirmed && _phasePacketsSent >= (_options.KeyUpdateAfter ?? keys.ConfidentialityLimit / 2)
            && _spaces[2].LargestAcknowledged >= _phaseFirstSent && _previousKeysExpiry is null && _phaseLowestReceived != long.MaxValue)
        {
            UpdateKeysLocked();
            _phaseLowestReceived = long.MaxValue;
        }
        else if (_applicationKeys is { } used && _phasePacketsSent >= used.ConfidentialityLimit)
        {
            throw new QuicTransportException(QuicErrorCode.AeadLimitReached, "The server never acknowledged a key update.");
        }
    }

    /// <summary>Without backoff.</summary>
    private long ProbeTimeoutLocked() => _rtt.ProbeTimeout + (_handshakeComplete ? Microseconds(_peer.MaxAckDelay) : 0);

    private long? IdleDeadlineLocked()
    {
        var local = Microseconds(_local.MaxIdleTimeout);
        var peer = Microseconds(_peer.MaxIdleTimeout);
        var timeout = local == 0 ? peer : peer == 0 ? local : Math.Min(local, peer);
        return timeout == 0 ? null : _idleSince + Math.Max(timeout, 3 * ProbeTimeoutLocked());
    }

    private bool HasOpenRequestsLocked() => _streams.Values.Any(static stream => !stream.IsUnidirectional);

    /// <summary>When a loss is certain (RFC 9002 §6.1.2) or a probe is due (§6.2), and for which space.</summary>
    private (long Time, QuicPacketSpace Space, bool Loss)? LossDetectionDeadlineLocked()
    {
        (long Time, QuicPacketSpace Space, bool Loss)? earliest = null;
        foreach (var space in _spaces)
        {
            if (space.LossTime is { } time && (earliest is null || time < earliest.Value.Time))
            {
                earliest = (time, space, true);
            }
        }

        if (earliest is not null)
        {
            return earliest;
        }

        var backoff = 1L << Math.Min(_probeTimeouts, 10);
        if (_spaces.All(static space => space.AckElicitingInFlight == 0))
        {
            // RFC 9002 §6.2.2.1: the server may be waiting for more bytes from this address before it can answer.
            return _handshakeAcknowledged || _handshakeConfirmed
                ? null
                : (Math.Max(_spaces[0].LastAckElicitingTime, _spaces[1].LastAckElicitingTime) + (_rtt.ProbeTimeout * backoff),
                    _spaces[_levelKeys[1] is null ? 0 : 1], false);
        }

        foreach (var space in _spaces)
        {
            if (space.AckElicitingInFlight == 0 || (space.Level == QuicEncryptionLevel.Application && !_handshakeConfirmed))
            {
                continue;
            }

            var timeout = _rtt.ProbeTimeout + (space.Level == QuicEncryptionLevel.Application ? Microseconds(_peer.MaxAckDelay) : 0);
            var time = space.LastAckElicitingTime + (timeout * backoff);
            if (earliest is null || time < earliest.Value.Time)
            {
                earliest = (time, space, false);
            }
        }

        return earliest;
    }

    private void ArmTimerLocked(long now)
    {
        if (_closeReason is not null)
        {
            return;
        }

        var deadline = LossDetectionDeadlineLocked()?.Time ?? long.MaxValue;
        deadline = Math.Min(deadline, _spaces[2].AckDeadline ?? long.MaxValue);
        deadline = Math.Min(deadline, _pacingDeadline ?? long.MaxValue);
        deadline = Math.Min(deadline, _previousKeysExpiry ?? long.MaxValue);
        deadline = Math.Min(deadline, IdleDeadlineLocked() ?? long.MaxValue);
        if (_handshakeComplete && !_keepAliveSent && HasOpenRequestsLocked())
        {
            deadline = Math.Min(deadline, _idleSince + KeepAliveDelay);
        }

        // Rounded up: firing early would only find nothing to do.
        _timer.Change(deadline == long.MaxValue ? Timeout.Infinite : Math.Clamp((deadline - now + 999) / 1000, 0, int.MaxValue), Timeout.Infinite);
    }

    private void OnTimer()
    {
        lock (_lock)
        {
            if (_closeReason is not null)
            {
                return;
            }

            try
            {
                OnTimerLocked(Now());
            }
            catch (Exception exception)
            {
                // Anything else would take the process down from the timer's thread.
                FailLocked(exception as QuicTransportException
                    ?? new QuicTransportException(QuicErrorCode.InternalError, "Processing a QUIC timer failed.", exception));
            }
        }
    }

    private void OnTimerLocked(long now)
    {
        if (IdleDeadlineLocked() <= now)
        {
            // Silently (RFC 9000 §10.1): the server has given up as well.
            TerminateLocked(new QuicConnectionException("The QUIC connection timed out."));
            return;
        }

        if (_previousKeysExpiry <= now)
        {
            _previousKeysExpiry = null;
            _applicationKeys?.DropPrevious();
        }

        if (_handshakeComplete && !_keepAliveSent && now >= _idleSince + KeepAliveDelay && HasOpenRequestsLocked())
        {
            _keepAliveSent = true;
            _pingPending = true;
        }

        if (LossDetectionDeadlineLocked() is { } deadline && deadline.Time <= now)
        {
            if (deadline.Loss)
            {
                DetectLossLocked(deadline.Space, now);
            }
            else
            {
                OnProbeTimeoutLocked(deadline.Space, now);
            }
        }

        FlushLocked(now);
    }

    /// <summary>RFC 9002 §6.2.4: repeat the oldest data without declaring it lost, or PING.</summary>
    private void OnProbeTimeoutLocked(QuicPacketSpace space, long now)
    {
        _probeTimeouts++;
        if (_handshakeComplete && _probeTimeouts >= BlackholeProbeTimeouts && now - _idleSince >= Microseconds(_options.BlackholeDelay))
        {
            TerminateLocked(new QuicConnectionException("The server stopped answering."));
            return;
        }

        if (_options.Quic.SkipPacketNumberOnProbe)
        {
            space.SkipTo(UnusedPacketNumber(space) + 1);
        }

        // One packet at a time during the handshake, each in turn and with the same bytes: what quiche does, and servers with little room
        // for pieces of a ClientHello (LiteSpeed) give up on more.
        space.Probes = _handshakeComplete ? 2 : 1;
        foreach (var packet in space.Outstanding.Where(packet => packet.AckEliciting && (_handshakeComplete || !packet.Probed)).Take(space.Probes))
        {
            packet.Probed = true;
            foreach (var frame in packet.Frames)
            {
                OnFrameLostLocked(space, frame);
            }
        }
    }
}
