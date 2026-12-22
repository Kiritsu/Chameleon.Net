using Chameleon.Net.Http.Http2.Hpack;

namespace Chameleon.Net.Http.Http3.Qpack;

/// <summary>Decodes field sections, with the dynamic table the server fills through its encoder stream (RFC 9204).</summary>
/// <param name="maxCapacity">SETTINGS_QPACK_MAX_TABLE_CAPACITY as advertised.</param>
/// <param name="maxBlockedStreams">SETTINGS_QPACK_BLOCKED_STREAMS as advertised.</param>
/// <param name="sendInstruction">Queues bytes for this side's decoder stream, without blocking.</param>
internal sealed class QpackDecoder(long maxCapacity, long maxBlockedStreams, Action<byte[]> sendInstruction)
{
    private const int EntryOverhead = 32;

    /// <summary>Guards memory against a hostile field section (sum of name + value lengths).</summary>
    private const int MaxFieldSectionSize = 1024 * 1024;

    private readonly Lock _lock = new();
    private readonly int _maxCapacity = (int)Math.Min(maxCapacity, 16 * 1024 * 1024);
    private readonly Queue<KeyValuePair<string, string>> _evictionOrder = new();
    private readonly Dictionary<long, KeyValuePair<string, string>> _entries = [];
    private readonly List<byte> _instructions = [];
    private TaskCompletionSource _inserted = NewSignal();
    private Exception? _failure;
    private int _capacity;
    private int _size;
    private long _insertCount;
    private int _blocked;

    /// <summary>Takes bytes of the server's encoder stream.</summary>
    /// <exception cref="QpackException">QPACK_ENCODER_STREAM_ERROR.</exception>
    public void OnEncoderStream(ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            _instructions.AddRange(data);
            var source = _instructions.ToArray().AsSpan();
            var consumed = 0;
            var insertedBefore = _insertCount;
            try
            {
                while (consumed < source.Length && TryExecute(source, consumed, out var next))
                {
                    consumed = next;
                }
            }
            catch (Exception exception) when (exception is HpackException or OverflowException)
            {
                throw new QpackException(Http3ErrorCode.QpackEncoderStreamError, exception.Message);
            }

            _instructions.RemoveRange(0, consumed);
            if (_insertCount > insertedBefore)
            {
                // Insert Count Increment. Before anything waiting wakes up: a section acknowledged first would count its inserts twice.
                var instruction = new List<byte>();
                HpackInteger.Write(instruction, (int)(_insertCount - insertedBefore), 6, 0);
                sendInstruction([.. instruction]);

                var signal = _inserted;
                _inserted = NewSignal();
                signal.TrySetResult();
            }
        }
    }

    /// <summary>Wakes field sections waiting for inserts that will never come.</summary>
    public void Fail(Exception exception)
    {
        lock (_lock)
        {
            _failure ??= exception;
            _inserted.TrySetResult();
        }
    }

    /// <summary>Decodes a HEADERS payload, waiting for the dynamic table entries it needs.</summary>
    /// <exception cref="QpackException">QPACK_DECOMPRESSION_FAILED.</exception>
    public async ValueTask<List<KeyValuePair<string, string>>> DecodeAsync(long streamId, byte[] section, CancellationToken cancellationToken)
    {
        try
        {
            var offset = 0;
            if (!QpackPrimitives.TryReadInteger(section, ref offset, 8, out var encodedInsertCount) || offset >= section.Length)
            {
                throw Failed("Truncated field section.");
            }

            var negative = (section[offset] & 0x80) != 0;
            if (!QpackPrimitives.TryReadInteger(section, ref offset, 7, out var deltaBase))
            {
                throw Failed("Truncated field section.");
            }

            long required;
            var counted = false;
            try
            {
                while (true)
                {
                    Task inserted;
                    lock (_lock)
                    {
                        required = RequiredInsertCount(encodedInsertCount);
                        if (_insertCount >= required)
                        {
                            break;
                        }

                        if (_failure is not null)
                        {
                            throw new IOException("The HTTP/3 connection closed.", _failure);
                        }

                        if (!counted && ++_blocked > maxBlockedStreams)
                        {
                            _blocked--;
                            throw Failed("Too many streams wait for the dynamic table.");
                        }

                        counted = true;
                        encodedInsertCount = Pin(encodedInsertCount, required);
                        inserted = _inserted.Task;
                    }

                    await inserted.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                if (counted)
                {
                    lock (_lock)
                    {
                        _blocked--;
                    }
                }
            }

            var @base = negative ? required - deltaBase - 1 : required + deltaBase;
            if (@base < 0)
            {
                throw Failed("Negative Base.");
            }

            List<KeyValuePair<string, string>> headers;
            lock (_lock)
            {
                headers = DecodeLines(section.AsSpan(offset), required, @base);
            }

            if (required > 0)
            {
                // Section Acknowledgment.
                sendInstruction(Instruction(streamId, 7, 0x80));
            }

            return headers;
        }
        catch (Exception exception) when (exception is HpackException or OverflowException)
        {
            throw Failed(exception.Message);
        }
    }

    /// <summary>The stream is abandoned: the server can stop counting on its acknowledgement (RFC 9204 §2.2.2.2).</summary>
    public void CancelStream(long streamId)
    {
        if (_maxCapacity > 0)
        {
            sendInstruction(Instruction(streamId, 6, 0x40));
        }
    }

    private static byte[] Instruction(long streamId, int prefixBits, byte flags)
    {
        var instruction = new List<byte>();
        HpackInteger.Write(instruction, (int)Math.Min(streamId, int.MaxValue), prefixBits, flags);
        return [.. instruction];
    }

    /// <summary>The encoded count is relative to the inserts seen so far, so it must be resolved once: more arrive while waiting.
    /// Negative values stand for resolved ones.</summary>
    private static int Pin(int encoded, long required) => encoded < 0 ? encoded : checked((int)-required);

    /// <summary>RFC 9204 §4.5.1.1.</summary>
    private long RequiredInsertCount(int encoded)
    {
        if (encoded <= 0)
        {
            return -(long)encoded;
        }

        var maxEntries = _maxCapacity / EntryOverhead;
        var fullRange = 2L * maxEntries;
        if (encoded > fullRange)
        {
            throw Failed("Invalid Required Insert Count.");
        }

        var maxValue = _insertCount + maxEntries;
        var required = (maxValue / fullRange * fullRange) + encoded - 1;
        if (required > maxValue)
        {
            if (required <= fullRange)
            {
                throw Failed("Invalid Required Insert Count.");
            }

            required -= fullRange;
        }

        return required > 0 ? required : throw Failed("Invalid Required Insert Count.");
    }

    private bool TryExecute(ReadOnlySpan<byte> source, int offset, out int next)
    {
        next = offset;
        var first = source[offset];
        KeyValuePair<string, string> entry;
        if ((first & 0x80) != 0)
        {
            // Insert with Name Reference.
            if (!QpackPrimitives.TryReadInteger(source, ref offset, 6, out var index)
                || !QpackPrimitives.TryReadString(source, ref offset, 7, _maxCapacity, out var value))
            {
                return false;
            }

            entry = new(((first & 0x40) != 0 ? Static(index) : Relative(index)).Key, value);
        }
        else if ((first & 0x40) != 0)
        {
            // Insert with Literal Name.
            if (!QpackPrimitives.TryReadString(source, ref offset, 5, _maxCapacity, out var name)
                || !QpackPrimitives.TryReadString(source, ref offset, 7, _maxCapacity, out var value))
            {
                return false;
            }

            entry = new(name, value);
        }
        else if ((first & 0x20) != 0)
        {
            // Set Dynamic Table Capacity.
            if (!QpackPrimitives.TryReadInteger(source, ref offset, 5, out var capacity))
            {
                return false;
            }

            if (capacity > _maxCapacity)
            {
                throw new OverflowException("The dynamic table's capacity exceeds what was advertised.");
            }

            _capacity = capacity;
            Evict(0);
            next = offset;
            return true;
        }
        else
        {
            // Duplicate.
            if (!QpackPrimitives.TryReadInteger(source, ref offset, 5, out var index))
            {
                return false;
            }

            entry = Relative(index);
        }

        var size = Size(entry);
        if (size > _capacity)
        {
            throw new OverflowException("An entry is larger than the dynamic table.");
        }

        Evict(size);
        _entries.Add(_insertCount++, entry);
        _evictionOrder.Enqueue(entry);
        _size += size;
        next = offset;
        return true;

        KeyValuePair<string, string> Relative(int index) => Dynamic(_insertCount - 1 - index);
    }

    private void Evict(int needed)
    {
        while (_size + needed > _capacity)
        {
            _entries.Remove(_insertCount - _evictionOrder.Count);
            _size -= Size(_evictionOrder.Dequeue());
        }
    }

    private List<KeyValuePair<string, string>> DecodeLines(ReadOnlySpan<byte> lines, long required, long @base)
    {
        var headers = new List<KeyValuePair<string, string>>();
        var total = 0;
        for (var offset = 0; offset < lines.Length;)
        {
            var first = lines[offset];
            KeyValuePair<string, string> header;
            if ((first & 0x80) != 0)
            {
                // Indexed.
                var index = Integer(lines, ref offset, 6);
                header = (first & 0x40) != 0 ? Static(index) : Referenced(@base - 1 - index, required);
            }
            else if ((first & 0x40) != 0)
            {
                // Literal with Name Reference.
                var index = Integer(lines, ref offset, 4);
                var name = (first & 0x10) != 0 ? Static(index) : Referenced(@base - 1 - index, required);
                header = new(name.Key, Text(lines, ref offset, 7));
            }
            else if ((first & 0x20) != 0)
            {
                // Literal with Literal Name.
                var name = Text(lines, ref offset, 3);
                header = new(name, Text(lines, ref offset, 7));
            }
            else if ((first & 0x10) != 0)
            {
                // Indexed with Post-Base Index.
                header = Referenced(@base + Integer(lines, ref offset, 4), required);
            }
            else
            {
                // Literal with Post-Base Name Reference.
                var name = Referenced(@base + Integer(lines, ref offset, 3), required);
                header = new(name.Key, Text(lines, ref offset, 7));
            }

            total += header.Key.Length + header.Value.Length + EntryOverhead;
            if (total > MaxFieldSectionSize)
            {
                throw Failed("The field section is larger than 1 MiB.");
            }

            headers.Add(header);
        }

        return headers;
    }

    private static int Integer(ReadOnlySpan<byte> lines, ref int offset, int prefixBits) =>
        QpackPrimitives.TryReadInteger(lines, ref offset, prefixBits, out var value) ? value : throw Failed("Truncated integer.");

    private static string Text(ReadOnlySpan<byte> lines, ref int offset, int prefixBits) =>
        QpackPrimitives.TryReadString(lines, ref offset, prefixBits, MaxFieldSectionSize, out var value) ? value : throw Failed("Truncated string.");

    private KeyValuePair<string, string> Referenced(long absoluteIndex, long required) =>
        absoluteIndex < required ? Dynamic(absoluteIndex) : throw Failed("A reference beyond the Required Insert Count.");

    private KeyValuePair<string, string> Dynamic(long absoluteIndex) =>
        _entries.TryGetValue(absoluteIndex, out var entry) ? entry : throw new OverflowException("A reference to a dynamic table entry that isn't there.");

    private static KeyValuePair<string, string> Static(int index) =>
        index < QpackStaticTable.Entries.Length ? QpackStaticTable.Entries[index] : throw new OverflowException("A reference past the static table.");

    private static int Size(KeyValuePair<string, string> entry) => entry.Key.Length + entry.Value.Length + EntryOverhead;

    private static QpackException Failed(string message) => new(Http3ErrorCode.QpackDecompressionFailed, message);

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
