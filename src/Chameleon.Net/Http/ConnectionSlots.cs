namespace Chameleon.Net.Http;

/// <summary>Limits the HTTP/1.1 connections in use per route. An idle connection is always preferred to a new one, so this also limits how
/// many are open. Requests over the limit wait for a slot in turn.</summary>
internal sealed class ConnectionSlots(int limit)
{
    private readonly Lock _lock = new();
    private readonly Dictionary<Route, Entry> _entries = [];

    /// <summary>Dispose the result to give the slot back; more than once is harmless.</summary>
    public async Task<IDisposable> AcquireAsync(Route route, CancellationToken cancellationToken)
    {
        Entry? entry;
        lock (_lock)
        {
            if (!_entries.TryGetValue(route, out entry))
            {
                _entries[route] = entry = new Entry(limit);
            }

            entry.Users++;
        }

        try
        {
            await entry.Free.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            Leave(route, entry);
            throw;
        }

        return new Slot(this, route, entry);
    }

    /// <summary>Routes nobody uses are forgotten: rotating proxies would otherwise grow the dictionary forever.</summary>
    private void Leave(Route route, Entry entry)
    {
        lock (_lock)
        {
            if (--entry.Users == 0)
            {
                _entries.Remove(route);
            }
        }
    }

    private sealed class Entry(int limit)
    {
        public SemaphoreSlim Free { get; } = new(limit, limit);

        /// <summary>Holders and waiters. Guarded by the lock.</summary>
        public int Users { get; set; }
    }

    private sealed class Slot(ConnectionSlots owner, Route route, Entry entry) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                entry.Free.Release();
                owner.Leave(route, entry);
            }
        }
    }
}
