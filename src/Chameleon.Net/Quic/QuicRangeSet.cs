namespace Chameleon.Net.Quic;

/// <summary>Sorted, disjoint, non-adjacent half-open ranges: received packet numbers, and received, acknowledged or lost stream bytes.</summary>
internal sealed class QuicRangeSet
{
    private readonly List<(long Start, long End)> _ranges = [];

    public int Count => _ranges.Count;

    public bool IsEmpty => _ranges.Count == 0;

    /// <summary>Lowest first.</summary>
    public (long Start, long End) this[int index] => _ranges[index];

    public void Clear() => _ranges.Clear();

    public void Add(long start, long end)
    {
        if (start >= end)
        {
            return;
        }

        // The usual case: more at the end.
        if (_ranges.Count > 0 && _ranges[^1] is var last && start >= last.Start)
        {
            if (start > last.End)
            {
                _ranges.Add((start, end));
            }
            else if (end > last.End)
            {
                _ranges[^1] = (last.Start, end);
            }

            return;
        }

        // Merge everything touching [start, end].
        var first = FirstEndingAtOrAfter(start);
        var next = first;
        while (next < _ranges.Count && _ranges[next].Start <= end)
        {
            start = Math.Min(start, _ranges[next].Start);
            end = Math.Max(end, _ranges[next].End);
            next++;
        }

        if (next == first)
        {
            _ranges.Insert(first, (start, end));
            return;
        }

        _ranges[first] = (start, end);
        _ranges.RemoveRange(first + 1, next - first - 1);
    }

    public void Remove(long start, long end)
    {
        if (start >= end)
        {
            return;
        }

        for (var i = FirstEndingAtOrAfter(start + 1); i < _ranges.Count && _ranges[i].Start < end;)
        {
            var (rangeStart, rangeEnd) = _ranges[i];
            _ranges.RemoveAt(i);
            if (rangeStart < start)
            {
                _ranges.Insert(i++, (rangeStart, start));
            }

            if (rangeEnd > end)
            {
                _ranges.Insert(i++, (end, rangeEnd));
            }
        }
    }

    public bool Contains(long value)
    {
        var index = FirstEndingAtOrAfter(value + 1);
        return index < _ranges.Count && _ranges[index].Start <= value;
    }

    /// <summary>The end of the range holding <paramref name="value"/>, or <paramref name="value"/> itself when it is in none.</summary>
    public long EndOfRangeAt(long value)
    {
        var index = FirstEndingAtOrAfter(value + 1);
        return index < _ranges.Count && _ranges[index].Start <= value ? _ranges[index].End : value;
    }

    /// <summary>Forgets the lowest ranges beyond <paramref name="count"/>.</summary>
    /// <returns>The highest value forgotten, or -1.</returns>
    public long TrimTo(int count)
    {
        if (_ranges.Count <= count)
        {
            return -1;
        }

        var excess = _ranges.Count - count;
        var highest = _ranges[excess - 1].End - 1;
        _ranges.RemoveRange(0, excess);
        return highest;
    }

    private int FirstEndingAtOrAfter(long value)
    {
        var low = 0;
        var high = _ranges.Count;
        while (low < high)
        {
            var middle = (low + high) / 2;
            if (_ranges[middle].End < value)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }

        return low;
    }
}
