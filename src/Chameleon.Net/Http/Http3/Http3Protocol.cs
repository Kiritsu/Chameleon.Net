using Chameleon.Net.Quic;

namespace Chameleon.Net.Http.Http3;

/// <summary>RFC 9114 §8.1 and RFC 9204 §8.3.</summary>
internal static class Http3ErrorCode
{
    public const long NoError = 0x100;
    public const long GeneralProtocolError = 0x101;
    public const long InternalError = 0x102;
    public const long StreamCreationError = 0x103;
    public const long ClosedCriticalStream = 0x104;
    public const long FrameUnexpected = 0x105;
    public const long FrameError = 0x106;
    public const long ExcessiveLoad = 0x107;
    public const long IdError = 0x108;
    public const long SettingsError = 0x109;
    public const long MissingSettings = 0x10A;
    public const long RequestRejected = 0x10B;
    public const long RequestCancelled = 0x10C;
    public const long MessageError = 0x10E;
    public const long VersionFallback = 0x110;
    public const long QpackDecompressionFailed = 0x200;
    public const long QpackEncoderStreamError = 0x201;
    public const long QpackDecoderStreamError = 0x202;
}

internal static class Http3FrameType
{
    public const long Data = 0x00;
    public const long Headers = 0x01;
    public const long CancelPush = 0x03;
    public const long Settings = 0x04;
    public const long PushPromise = 0x05;
    public const long GoAway = 0x07;
    public const long MaxPushId = 0x0D;

    /// <summary>For a request (RFC 9218 §7.2).</summary>
    public const long PriorityUpdate = 0xF0700;

    /// <summary>Frame types HTTP/2 has and HTTP/3 reserves (RFC 9114 §7.2.8).</summary>
    public static bool IsReservedHttp2(long type) => type is 0x02 or 0x06 or 0x08 or 0x09;
}

internal static class Http3StreamTypeId
{
    public const long Control = 0x00;
    public const long Push = 0x01;
    public const long QpackEncoder = 0x02;
    public const long QpackDecoder = 0x03;
}

internal static class Http3SettingId
{
    public const long QpackMaxTableCapacity = 0x01;
    public const long MaxFieldSectionSize = 0x06;
    public const long QpackBlockedStreams = 0x07;

    /// <summary>Settings HTTP/2 has and HTTP/3 reserves (RFC 9114 §7.2.4.1).</summary>
    public static bool IsReservedHttp2(long id) => id is 0x00 or 0x02 or 0x03 or 0x04 or 0x05;
}

/// <summary>The server broke HTTP/3: the whole connection closes with this code.</summary>
internal sealed class Http3ConnectionException(long code, string message) : Exception(message)
{
    public long Code => code;
}

/// <summary>Reads frames off a stream, buffering little: DATA goes straight to the caller.</summary>
internal sealed class Http3FrameReader(QuicStream stream)
{
    private readonly byte[] _buffer = new byte[4096];
    private int _start;
    private int _end;

    /// <summary>Payload bytes of the current frame not read yet.</summary>
    public long Remaining { get; private set; }

    /// <returns>The frame's type, or null when the stream ended before another frame.</returns>
    public async ValueTask<long?> ReadHeaderAsync(CancellationToken cancellationToken)
    {
        if (await ReadVarIntAsync(cancellationToken).ConfigureAwait(false) is not { } type)
        {
            return null;
        }

        Remaining = await ReadVarIntAsync(cancellationToken).ConfigureAwait(false) ?? throw Truncated();
        return type;
    }

    /// <summary>Outside frames, e.g. a stream's type.</summary>
    /// <returns>Null when the stream ended instead.</returns>
    public async ValueTask<long?> ReadVarIntAsync(CancellationToken cancellationToken)
    {
        long value;
        int length;
        while (!QuicVarInt.TryRead(_buffer.AsSpan(_start, _end - _start), out value, out length))
        {
            var pending = _end - _start;
            _buffer.AsSpan(_start, pending).CopyTo(_buffer);
            (_start, _end) = (0, pending);
            var read = await stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return pending == 0 ? null : throw Truncated();
            }

            _end += read;
        }

        _start += length;
        return value;
    }

    /// <summary>Some of the current frame's payload; 0 when it was all read.</summary>
    public async ValueTask<int> ReadPayloadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        destination = destination[..(int)Math.Min(destination.Length, Remaining)];
        if (destination.IsEmpty)
        {
            return 0;
        }

        var read = await ReadRawAsync(destination, cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            throw Truncated();
        }

        Remaining -= read;
        return read;
    }

    /// <summary>The whole payload, for frames that must fit in memory.</summary>
    /// <exception cref="Http3ConnectionException">It is larger than <paramref name="limit"/>.</exception>
    public async ValueTask<byte[]> ReadWholePayloadAsync(int limit, CancellationToken cancellationToken)
    {
        if (Remaining > limit)
        {
            throw new Http3ConnectionException(Http3ErrorCode.ExcessiveLoad, $"A frame of {Remaining} bytes is too large.");
        }

        // Grown as bytes arrive: a length is only a claim.
        var payload = new byte[Math.Min(Remaining, 16 * 1024)];
        var count = 0;
        while (Remaining > 0)
        {
            if (count == payload.Length)
            {
                Array.Resize(ref payload, (int)Math.Min(count + Remaining, count * 2L));
            }

            count += await ReadPayloadAsync(payload.AsMemory(count), cancellationToken).ConfigureAwait(false);
        }

        return payload;
    }

    public async ValueTask SkipPayloadAsync(CancellationToken cancellationToken)
    {
        while (Remaining > 0)
        {
            if (_end == _start)
            {
                _start = 0;
                _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                if (_end == 0)
                {
                    throw Truncated();
                }
            }

            var skipped = (int)Math.Min(Remaining, _end - _start);
            _start += skipped;
            Remaining -= skipped;
        }
    }

    /// <summary>Bytes of a stream without frames.</summary>
    public ValueTask<int> ReadRawAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (_end == _start)
        {
            return stream.ReadAsync(destination, cancellationToken);
        }

        var count = Math.Min(destination.Length, _end - _start);
        _buffer.AsSpan(_start, count).CopyTo(destination.Span);
        _start += count;
        return ValueTask.FromResult(count);
    }

    private static Http3ConnectionException Truncated() => new(Http3ErrorCode.FrameError, "The stream ended inside a frame.");
}

internal static class Http3Frame
{
    public static byte[] Create(long type, ReadOnlySpan<byte> payload)
    {
        var frame = new byte[QuicVarInt.Length(type) + QuicVarInt.Length(payload.Length) + payload.Length];
        var writer = new QuicWriter(frame);
        writer.WriteVarInt(type);
        writer.WriteVarInt(payload.Length);
        writer.WriteBytes(payload);
        return frame;
    }
}
