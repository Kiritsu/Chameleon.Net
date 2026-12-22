using System.Security.Cryptography;

namespace Chameleon.Net.Quic;

/// <summary>Packets and frames coming in (RFC 9000 §12, §17, §19).</summary>
internal sealed partial class QuicConnection
{
    private readonly record struct PeerConnectionId(byte[] Value, byte[]? ResetToken);

    private const int StatelessResetTokenLength = 16;

    /// <summary>RFC 9000 §10.3: a shorter packet can't be one.</summary>
    private const int MinimumStatelessReset = 21;

    private readonly Dictionary<long, PeerConnectionId> _peerConnectionIds = [];
    private readonly Queue<long> _retireConnectionIds = new();
    private readonly Queue<byte[]> _pathResponses = new();
    private byte[] _destinationConnectionId;
    private long _destinationSequence;
    private long _retirePriorTo;

    // 1-RTT key phases: the lowest packet number received in the current one, and when to forget the previous one's keys.
    private long _phaseLowestReceived;
    private long? _previousKeysExpiry;
    private long _rejectedPackets;

    // draft-ietf-quic-ack-frequency, for profiles that advertise min_ack_delay.
    private long _ackFrequencySequence = -1;
    private long _ackElicitingThreshold = 1;
    private long? _requestedMaxAckDelay;
    private bool _ignoreOrder;

    private void ProcessDatagramLocked(Span<byte> datagram, long now)
    {
        try
        {
            var first = true;
            ReadOnlySpan<byte> destination = [];
            while (!datagram.IsEmpty && _closeReason is null)
            {
                if (!QuicPacketHeader.TryParse(datagram, _sourceConnectionId.Length, out var header)
                    || (!first && !header.Destination.SequenceEqual(destination)))
                {
                    break;
                }

                // For another connection, or a stateless reset, whose connection ID is random.
                if (!header.Destination.SequenceEqual(_sourceConnectionId) && header.Type != QuicPacketType.OneRtt)
                {
                    break;
                }

                destination = header.Destination;
                first = false;
                ProcessPacketLocked(datagram[..header.Length], header, now);
                datagram = datagram[header.Length..];
            }
        }
        catch (QuicTransportException exception)
        {
            FailLocked(exception);
        }
    }

    private void ProcessPacketLocked(Span<byte> packet, QuicPacketHeader header, long now)
    {
        switch (header.Type)
        {
            case QuicPacketType.VersionNegotiation:
                OnVersionNegotiationLocked(packet, header);
                return;
            case QuicPacketType.Retry:
                OnRetryLocked(packet, header);
                return;
            case QuicPacketType.Initial:
            case QuicPacketType.Handshake:
                // RFC 9000 §7.2: the server sticks to the connection ID of its first packet.
                if (_serverConnectionId is not null && !header.Source.SequenceEqual(_serverConnectionId))
                {
                    return;
                }

                break;
            case QuicPacketType.OneRtt:
                break;
            default:
                return;
        }

        var level = header.Type switch
        {
            QuicPacketType.Initial => QuicEncryptionLevel.Initial,
            QuicPacketType.Handshake => QuicEncryptionLevel.Handshake,
            _ => QuicEncryptionLevel.Application,
        };

        var levelKeys = level == QuicEncryptionLevel.Application ? null : _levelKeys[(int)level];
        var headerKey = level == QuicEncryptionLevel.Application ? _applicationKeys?.ReceiveHeader : levelKeys?.ReceiveHeader;
        if (headerKey is null)
        {
            // Too early (kept for later) or too late (dropped).
            if (_tlsLevelReached < level && _undecryptable.Count < MaxUndecryptable)
            {
                _undecryptable.Add((level, packet.ToArray()));
            }

            return;
        }

        // Taken now: removing header protection scrambles a stateless reset, which is only recognised by its last bytes.
        Span<byte> tail = stackalloc byte[StatelessResetTokenLength];
        tail = level == QuicEncryptionLevel.Application && packet.Length >= MinimumStatelessReset ? tail : [];
        packet[^tail.Length..].CopyTo(tail);

        var firstByte = packet[0];
        var packetNumberLength = headerKey.Unprotect(packet, header.PacketNumberOffset);
        if (packetNumberLength == 0)
        {
            OnRejectedLocked(tail);
            return;
        }

        var space = _spaces[(int)level];
        var headerLength = header.PacketNumberOffset + packetNumberLength;
        var packetNumber = QuicPacketHeader.DecodePacketNumber(
            space.LargestReceived, QuicPacketHeader.ReadPacketNumber(packet[header.PacketNumberOffset..headerLength]), packetNumberLength);
        var protectedPayload = packet[headerLength..];
        var length = protectedPayload.Length - QuicPacketKey.TagLength;
        if (length < 0 || length > _plaintext.Length)
        {
            return;
        }

        var opened = levelKeys is not null
            ? levelKeys.Receive.TryOpen(packetNumber, packet[..headerLength], protectedPayload, _plaintext)
            : TryOpenApplicationLocked(packetNumber, packet[..headerLength], protectedPayload, now);
        if (!opened)
        {
            if (level == QuicEncryptionLevel.Application)
            {
                OnRejectedLocked(tail);
            }

            return;
        }

        // Authentic from here on, so mistakes are the server's.
        if ((firstByte & QuicPacketHeader.FixedBit) == 0 && !_local.AcceptsGreasedQuicBit)
        {
            return;
        }

        if ((packet[0] & (level == QuicEncryptionLevel.Application ? 0x18 : 0x0C)) != 0)
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "Reserved header bits are set.");
        }

        if (level == QuicEncryptionLevel.Initial && !header.Token.IsEmpty)
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "The server sent a token in an Initial packet.");
        }

        if (space.AlreadyReceived(packetNumber))
        {
            return;
        }

        if (length == 0)
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "A packet without frames.");
        }

        if (_serverConnectionId is null)
        {
            _serverConnectionId = header.Source.ToArray();
            _destinationConnectionId = _serverConnectionId;
        }

        _serverPacketProcessed = true;
        _idleSince = now;
        _keepAliveSent = false;
        _elicitingSinceReceive = false;

        var ackEliciting = ProcessFramesLocked(level, _plaintext.AsSpan(0, length), now);
        if (_closeReason is not null)
        {
            return;
        }

        var outOfOrder = space.OnReceived(packetNumber, now);
        if (ackEliciting)
        {
            ScheduleAckLocked(space, outOfOrder, now);
        }

        AdvanceHandshakeLocked(now);
    }

    private void ScheduleAckLocked(QuicPacketSpace space, bool outOfOrder, long now)
    {
        space.Unacknowledged++;
        if (space.Level != QuicEncryptionLevel.Application || space.Unacknowledged > _ackElicitingThreshold || (outOfOrder && !_ignoreOrder))
        {
            space.AckDeadline = now;
        }
        else
        {
            space.AckDeadline ??= now + (_requestedMaxAckDelay ?? Microseconds(_local.MaxAckDelay));
        }
    }

    private bool TryOpenApplicationLocked(long packetNumber, ReadOnlySpan<byte> header, ReadOnlySpan<byte> payload, long now)
    {
        var keys = _applicationKeys!;
        var phase = (header[0] & 0x04) != 0;
        if (phase == keys.Phase)
        {
            if (!keys.Receive.TryOpen(packetNumber, header, payload, _plaintext))
            {
                return false;
            }

            if (_phaseLowestReceived == long.MaxValue)
            {
                // The server followed an update made here.
                _previousKeysExpiry = now + (3 * ProbeTimeoutLocked());
            }

            _phaseLowestReceived = Math.Min(_phaseLowestReceived, packetNumber);
            return true;
        }

        if (packetNumber < _phaseLowestReceived && keys.PreviousReceive is { } previous)
        {
            return previous.TryOpen(packetNumber, header, payload, _plaintext);
        }

        if (!keys.NextReceive.TryOpen(packetNumber, header, payload, _plaintext))
        {
            return false;
        }

        if (packetNumber < _spaces[2].LargestReceived)
        {
            // RFC 9001 §6.4: newer keys never protect older packets than the current ones did.
            throw new QuicTransportException(QuicErrorCode.KeyUpdateError, "A key update went back in time.");
        }

        UpdateKeysLocked();
        _phaseLowestReceived = packetNumber;
        _previousKeysExpiry = now + (3 * ProbeTimeoutLocked());
        return true;
    }

    private void UpdateKeysLocked()
    {
        _applicationKeys!.Update();
        KeyUpdates++;
        _phaseFirstSent = _spaces[2].NextPacketNumber;
        _phasePacketsSent = 0;
    }

    /// <summary>A 1-RTT packet that doesn't authenticate: a stateless reset (RFC 9000 §10.3), or noise.</summary>
    /// <param name="tail">Its last bytes; empty when it is too short for a reset.</param>
    private void OnRejectedLocked(ReadOnlySpan<byte> tail)
    {
        if (!tail.IsEmpty)
        {
            var reset = false;
            foreach (var connectionId in _peerConnectionIds.Values)
            {
                reset |= connectionId.ResetToken is { } expected && CryptographicOperations.FixedTimeEquals(expected, tail);
            }

            if (reset)
            {
                TerminateLocked(new QuicConnectionException("The server lost the connection's state (stateless reset).", byPeer: true));
                return;
            }
        }

        if (_applicationKeys is { } keys && ++_rejectedPackets > keys.IntegrityLimit)
        {
            throw new QuicTransportException(QuicErrorCode.AeadLimitReached, "Too many forged packets.");
        }
    }

    private void OnVersionNegotiationLocked(ReadOnlySpan<byte> packet, QuicPacketHeader header)
    {
        if (_serverPacketProcessed || _retrySourceConnectionId is not null || !header.Source.SequenceEqual(_destinationConnectionId))
        {
            return;
        }

        var versions = packet[header.PacketNumberOffset..];
        if (versions.Length < 4 || versions.Length % 4 != 0)
        {
            return;
        }

        for (var offset = 0; offset < versions.Length; offset += 4)
        {
            if (System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(versions[offset..]) == QuicPacketHeader.Version1)
            {
                // It can't have rejected version 1 and support it too (RFC 9000 §6.2).
                return;
            }
        }

        TerminateLocked(new QuicConnectionException("The server doesn't support QUIC version 1."));
    }

    private void OnRetryLocked(ReadOnlySpan<byte> packet, QuicPacketHeader header)
    {
        // RFC 9000 §17.2.5.2: one at most, before anything else, with a token and a new connection ID.
        if (_serverPacketProcessed || _retrySourceConnectionId is not null || header.Token.IsEmpty
            || header.Source.SequenceEqual(_destinationConnectionId)
            || header.Token.Length > _maxDatagramSize / 2
            || !QuicRetryIntegrity.Verify(_originalDestinationConnectionId, packet))
        {
            return;
        }

        _retrySourceConnectionId = header.Source.ToArray();
        _destinationConnectionId = _retrySourceConnectionId;
        _token = header.Token.ToArray();
        _levelKeys[0]!.Dispose();
        _levelKeys[0] = QuicLevelKeys.Initial(_destinationConnectionId);

        // The server kept nothing: the ClientHello goes out again, under new packet numbers.
        var space = _spaces[0];
        var sent = new List<QuicSentPacket>();
        space.Take(0, long.MaxValue / 2, sent);
        foreach (var lost in sent)
        {
            _congestion.OnDiscarded(lost.InFlight ? lost.Size : 0);
        }

        space.CryptoSend.Rewind();
        _probeTimeouts = 0;
    }

    /// <summary>Feeds in-order CRYPTO data to TLS and acts on what that changes.</summary>
    private void AdvanceHandshakeLocked(long now)
    {
        for (var level = 0; level < _spaces.Length; level++)
        {
            var receive = _spaces[level].CryptoReceive;
            if (receive.Available == 0)
            {
                continue;
            }

            var data = new byte[receive.Available];
            receive.Read(data);
            _tls.Receive((QuicEncryptionLevel)level, data);
        }

        if (_levelKeys[1] is not null && _tlsLevelReached == QuicEncryptionLevel.Initial)
        {
            _tlsLevelReached = QuicEncryptionLevel.Handshake;
            ReplayLocked(QuicEncryptionLevel.Handshake, now);
        }

        if (!_handshakeComplete && _tls.IsComplete)
        {
            OnHandshakeCompleteLocked(now);
            _tlsLevelReached = QuicEncryptionLevel.Application;
            ReplayLocked(QuicEncryptionLevel.Application, now);
        }
    }

    private void ReplayLocked(QuicEncryptionLevel level, long now)
    {
        var waiting = _undecryptable.Where(entry => entry.Level == level).ToList();
        _undecryptable.RemoveAll(entry => entry.Level == level);
        foreach (var (_, packet) in waiting)
        {
            if (_closeReason is null && QuicPacketHeader.TryParse(packet, _sourceConnectionId.Length, out var header))
            {
                ProcessPacketLocked(packet, header, now);
            }
        }
    }

    /// <returns>Whether the packet has to be acknowledged.</returns>
    private bool ProcessFramesLocked(QuicEncryptionLevel level, ReadOnlySpan<byte> payload, long now)
    {
        var reader = new QuicReader(payload);
        var ackEliciting = false;
        while (!reader.IsEmpty && _closeReason is null)
        {
            var type = reader.ReadVarInt();
            if (level != QuicEncryptionLevel.Application && type is not (0x00 or 0x01 or 0x02 or 0x03 or 0x06 or 0x1C))
            {
                throw new QuicTransportException(QuicErrorCode.ProtocolViolation, $"Frame 0x{type:x} is not allowed during the handshake.");
            }

            // Everything but ACK, PADDING and CONNECTION_CLOSE.
            ackEliciting |= type is not (0x00 or 0x02 or 0x03 or 0x1C or 0x1D);
            ProcessFrameLocked(level, type, ref reader, now);
        }

        return ackEliciting;
    }

    private void ProcessFrameLocked(QuicEncryptionLevel level, long type, ref QuicReader reader, long now)
    {
        switch (type)
        {
            case 0x00 or 0x01: // PADDING, PING
                break;
            case 0x02 or 0x03: // ACK
                OnAckLocked(_spaces[(int)level], ref reader, hasEcn: type == 0x03, now);
                break;
            case 0x04: // RESET_STREAM
                OnResetStreamLocked(reader.ReadVarInt(), reader.ReadVarInt(), reader.ReadVarInt());
                break;
            case 0x05: // STOP_SENDING
                OnStopSendingLocked(reader.ReadVarInt(), reader.ReadVarInt());
                break;
            case 0x06: // CRYPTO
                OnCryptoFrameLocked(level, reader.ReadVarInt(), reader.ReadBytes(reader.ReadVarInt()));
                break;
            case 0x07: // NEW_TOKEN, for a later connection: not kept
                if (reader.ReadBytes(reader.ReadVarInt()).IsEmpty)
                {
                    throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "NEW_TOKEN without a token.");
                }

                break;
            case >= 0x08 and <= 0x0F: // STREAM
                var id = reader.ReadVarInt();
                var offset = (type & 0x04) != 0 ? reader.ReadVarInt() : 0;
                OnStreamFrameLocked(id, offset, (type & 0x02) != 0 ? reader.ReadBytes(reader.ReadVarInt()) : reader.ReadToEnd(), fin: (type & 0x01) != 0);
                break;
            case 0x10: // MAX_DATA
                OnMaxDataLocked(reader.ReadVarInt());
                break;
            case 0x11: // MAX_STREAM_DATA
                OnMaxStreamDataLocked(reader.ReadVarInt(), reader.ReadVarInt());
                break;
            case 0x12 or 0x13: // MAX_STREAMS
                OnMaxStreamsLocked(bidirectional: type == 0x12, reader.ReadVarInt());
                break;
            case 0x14: // DATA_BLOCKED: limits grow as data is read, whether or not the server says it waits
                reader.ReadVarInt();
                break;
            case 0x15: // STREAM_DATA_BLOCKED
                FindReceivingLocked(reader.ReadVarInt());
                reader.ReadVarInt();
                break;
            case 0x16 or 0x17: // STREAMS_BLOCKED
                if (reader.ReadVarInt() > 1L << 60)
                {
                    throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "STREAMS_BLOCKED is too large.");
                }

                break;
            case 0x18: // NEW_CONNECTION_ID
                OnNewConnectionIdLocked(ref reader);
                break;
            case 0x19: // RETIRE_CONNECTION_ID: this side only has the one the server uses for this very packet (RFC 9000 §19.16)
                throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "The server retired the connection ID in use.");
            case 0x1A: // PATH_CHALLENGE
                _pathResponses.Enqueue(reader.ReadBytes(8).ToArray());
                if (_pathResponses.Count > MaxPathResponses)
                {
                    _pathResponses.Dequeue();
                }

                break;
            case 0x1B: // PATH_RESPONSE: this side never sends challenges
                throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "PATH_RESPONSE without a challenge.");
            case 0x1C or 0x1D: // CONNECTION_CLOSE
                OnConnectionCloseLocked(ref reader, application: type == 0x1D);
                break;
            case 0x1E: // HANDSHAKE_DONE
                OnHandshakeConfirmedLocked();
                break;
            case 0x1F when _local.AcceptsAckFrequency: // IMMEDIATE_ACK
                _spaces[2].AckDeadline = now;
                break;
            case 0xAF when _local.AcceptsAckFrequency: // ACK_FREQUENCY
                OnAckFrequencyLocked(ref reader);
                break;
            case 0x30 or 0x31 when _local.AcceptsDatagrams: // DATAGRAM: nothing here uses them
                reader.ReadBytes(type == 0x31 ? reader.ReadVarInt() : reader.Remaining);
                break;
            default:
                throw new QuicTransportException(QuicErrorCode.FrameEncodingError, $"Unknown frame 0x{type:x}.");
        }
    }

    private void OnCryptoFrameLocked(QuicEncryptionLevel level, long offset, ReadOnlySpan<byte> data)
    {
        var receive = _spaces[(int)level].CryptoReceive;
        if (offset + data.Length - receive.ReadOffset > MaxCryptoBuffer)
        {
            throw new QuicTransportException(QuicErrorCode.CryptoBufferExceeded, "Too much handshake data out of order.");
        }

        receive.Write(offset, data);
    }

    private void OnAckLocked(QuicPacketSpace space, ref QuicReader reader, bool hasEcn, long now)
    {
        var largest = reader.ReadVarInt();
        var delay = reader.ReadVarInt();
        var count = reader.ReadVarInt();
        if (largest >= space.NextPacketNumber)
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "The server acknowledged a packet never sent.");
        }

        var acknowledged = new List<QuicSentPacket>();
        var last = largest;
        for (var i = 0L; ; i++)
        {
            var first = last - reader.ReadVarInt();
            if (first < 0)
            {
                throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "An ACK range goes below zero.");
            }

            space.Take(first, last, acknowledged);
            if (i == count)
            {
                break;
            }

            last = first - reader.ReadVarInt() - 2;
            if (last < 0)
            {
                throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "An ACK gap goes below zero.");
            }
        }

        if (hasEcn)
        {
            // Nothing sent is marked, so the counts say nothing.
            reader.ReadVarInt();
            reader.ReadVarInt();
            reader.ReadVarInt();
        }

        OnAcknowledgedLocked(space, largest, delay, acknowledged, now);
    }

    private void OnNewConnectionIdLocked(ref QuicReader reader)
    {
        var sequence = reader.ReadVarInt();
        var retirePriorTo = reader.ReadVarInt();
        var length = reader.ReadByte();
        if (length is 0 or > QuicPacketHeader.MaxConnectionIdLength || retirePriorTo > sequence)
        {
            throw new QuicTransportException(QuicErrorCode.FrameEncodingError, "Malformed NEW_CONNECTION_ID.");
        }

        var value = reader.ReadBytes(length).ToArray();
        var token = reader.ReadBytes(16).ToArray();
        if (_serverConnectionId is { Length: 0 })
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "NEW_CONNECTION_ID from a server without connection IDs.");
        }

        if (_peerConnectionIds.TryGetValue(sequence, out var known))
        {
            if (!known.Value.AsSpan().SequenceEqual(value))
            {
                throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "A connection ID changed.");
            }
        }
        else if (sequence < _retirePriorTo)
        {
            // Retired before it got here, or a repeat of one already retired; saying so again is harmless.
            RetireConnectionIdLocked(sequence);
        }
        else
        {
            _peerConnectionIds.Add(sequence, new PeerConnectionId(value, token));
        }

        if (retirePriorTo > _retirePriorTo)
        {
            _retirePriorTo = retirePriorTo;
            foreach (var old in _peerConnectionIds.Keys.Where(key => key < retirePriorTo).ToList())
            {
                _peerConnectionIds.Remove(old);
                RetireConnectionIdLocked(old);
            }

            if (_destinationSequence < retirePriorTo)
            {
                // At least the one that came with this frame is left.
                _destinationSequence = _peerConnectionIds.Keys.Min();
                _destinationConnectionId = _peerConnectionIds[_destinationSequence].Value;
            }
        }

        if (_peerConnectionIds.Count > _local.ActiveConnectionIdLimit)
        {
            throw new QuicTransportException(QuicErrorCode.ConnectionIdLimitError, "Too many connection IDs.");
        }
    }

    private void RetireConnectionIdLocked(long sequence)
    {
        if (_retireConnectionIds.Count >= MaxPendingRetirements)
        {
            throw new QuicTransportException(QuicErrorCode.ConnectionIdLimitError, "Too many connection IDs to retire.");
        }

        _retireConnectionIds.Enqueue(sequence);
    }

    private void OnAckFrequencyLocked(ref QuicReader reader)
    {
        var sequence = reader.ReadVarInt();
        var threshold = reader.ReadVarInt();
        var maxAckDelay = reader.ReadVarInt();
        var reordering = reader.ReadVarInt();
        if (sequence <= _ackFrequencySequence)
        {
            return;
        }

        _ackFrequencySequence = sequence;
        _ackElicitingThreshold = threshold;
        _requestedMaxAckDelay = Math.Min(maxAckDelay, 1L << 24);
        _ignoreOrder = reordering == 0;
    }

    private void OnConnectionCloseLocked(ref QuicReader reader, bool application)
    {
        var code = reader.ReadVarInt();
        if (!application)
        {
            reader.ReadVarInt();
        }

        var reason = System.Text.Encoding.UTF8.GetString(reader.ReadBytes(reader.ReadVarInt()));
        TerminateLocked(new QuicConnectionException(
            $"The server closed the QUIC connection (0x{code:x}{(reason.Length > 0 ? ": " + reason : string.Empty)}).", code, application, byPeer: true));
    }

    private void OnHandshakeConfirmedLocked()
    {
        if (!_handshakeComplete)
        {
            throw new QuicTransportException(QuicErrorCode.ProtocolViolation, "HANDSHAKE_DONE before the handshake was.");
        }

        if (!_handshakeConfirmed)
        {
            _handshakeConfirmed = true;
            DiscardLevelLocked(QuicEncryptionLevel.Handshake);
        }
    }
}
