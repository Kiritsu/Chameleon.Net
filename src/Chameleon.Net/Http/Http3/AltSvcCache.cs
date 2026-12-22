using System.Diagnostics;
using System.Globalization;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http.Http3;

/// <summary>Where an origin says it speaks HTTP/3 (RFC 7838).</summary>
internal readonly record struct AlternativeService(string Host, int Port);

/// <summary>What Alt-Svc headers taught, and which alternatives didn't work. Kept per profile, as each browser only knows what it was told.</summary>
internal sealed class AltSvcCache
{
    /// <summary>Hostile redirects would otherwise grow the cache forever.</summary>
    internal const int MaxEntries = 1024;

    private const int MaxHeaderLength = 8 * 1024;

    private static readonly TimeSpan DefaultMaxAge = TimeSpan.FromHours(24);

    private static readonly TimeSpan LongestMaxAge = TimeSpan.FromDays(365);

    /// <summary>Chromium's <c>kDefaultBrokenAlternativeProtocolDelay</c>, doubled each time the alternative fails again.</summary>
    private static readonly TimeSpan BrokenDelay = TimeSpan.FromMinutes(5);

    private const int MaxDoublings = 9;

    private readonly Lock _lock = new();
    private readonly Dictionary<(Origin Origin, ClientProfile Profile), Entry> _entries = [];
    private readonly Dictionary<Origin, Failure> _failures = [];

    /// <summary>Whether any profile may use HTTP/3 with the origin right now.</summary>
    public bool Knows(Origin origin)
    {
        lock (_lock)
        {
            return !IsBrokenLocked(origin) && _entries.Any(entry => entry.Key.Origin == origin && !entry.Value.IsExpired);
        }
    }

    public AlternativeService? Find(Origin origin, ClientProfile profile)
    {
        lock (_lock)
        {
            if (!_entries.TryGetValue((origin, profile), out var entry) || IsBrokenLocked(origin))
            {
                return null;
            }

            if (entry.IsExpired)
            {
                _entries.Remove((origin, profile));
                return null;
            }

            return entry.Service;
        }
    }

    /// <summary>Takes a response's Alt-Svc: the last one replaces what earlier ones said.</summary>
    public void Learn(Origin origin, ClientProfile profile, IEnumerable<string> values)
    {
        var header = string.Join(',', values);
        if (header.Length > MaxHeaderLength || !TryParse(header, origin, out var service, out var maxAge))
        {
            return;
        }

        lock (_lock)
        {
            if (service is not { } found || maxAge <= TimeSpan.Zero)
            {
                _entries.Remove((origin, profile));
                return;
            }

            if (_entries.Count >= MaxEntries && !_entries.ContainsKey((origin, profile)))
            {
                _entries.Remove(_entries.MinBy(static entry => entry.Value.LearnedAt).Key);
            }

            _entries[(origin, profile)] = new Entry(found, Stopwatch.GetTimestamp(), maxAge);
        }
    }

    /// <summary>HTTP/3 failed where TCP worked: leave it alone for a while.</summary>
    public void MarkBroken(Origin origin)
    {
        lock (_lock)
        {
            var count = _failures.TryGetValue(origin, out var failure) ? Math.Min(failure.Count + 1, MaxDoublings) : 0;
            if (_failures.Count >= MaxEntries && !_failures.ContainsKey(origin))
            {
                _failures.Remove(_failures.MinBy(static entry => entry.Value.At).Key);
            }

            _failures[origin] = new Failure(Stopwatch.GetTimestamp(), BrokenDelay * (1 << count), count);
        }
    }

    public void MarkWorking(Origin origin)
    {
        lock (_lock)
        {
            _failures.Remove(origin);
        }
    }

    /// <summary>Finds the first usable HTTP/3 alternative.</summary>
    /// <param name="service">Null when the header is valid but has none, or says <c>clear</c>.</param>
    /// <returns>False when the header is malformed.</returns>
    internal static bool TryParse(string header, Origin origin, out AlternativeService? service, out TimeSpan maxAge)
    {
        service = null;
        maxAge = DefaultMaxAge;
        var rest = header.AsSpan().Trim();
        if (rest.SequenceEqual("clear"))
        {
            return true;
        }

        while (true)
        {
            rest = rest.TrimStart(" \t,");
            if (rest.IsEmpty)
            {
                return true;
            }

            if (!TryReadParameter(ref rest, out var protocol, out var authority))
            {
                return false;
            }

            var age = DefaultMaxAge;
            while (rest.TrimStart() is [';', .. var parameters])
            {
                rest = parameters.TrimStart();
                if (!TryReadParameter(ref rest, out var name, out var value))
                {
                    return false;
                }

                if (name == "ma" && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
                {
                    age = TimeSpan.FromSeconds(Math.Min(seconds, (long)LongestMaxAge.TotalSeconds));
                }
            }

            rest = rest.TrimStart();
            if (!rest.IsEmpty && rest[0] != ',')
            {
                return false;
            }

            if (service is null && protocol == Http3Connection.Alpn && Parse(authority, origin) is { } found)
            {
                (service, maxAge) = (found, age);
            }
        }
    }

    private static AlternativeService? Parse(string authority, Origin origin)
    {
        var colon = authority.LastIndexOf(':');
        if (colon < 0 || !int.TryParse(authority.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is 0 or > 65535)
        {
            return null;
        }

        // Anyone on a shared host can listen on a high port: not on behalf of a privileged one (Chromium does the same).
        if (port >= 1024 && origin.Port < 1024)
        {
            return null;
        }

        var host = authority[..colon];
        if (host is ['[', .. var address, ']'])
        {
            host = address;
        }

        return host.Length == 0 ? new(origin.Host, port) : Uri.CheckHostName(host) == UriHostNameType.Unknown ? null : new(host, port);
    }

    /// <summary>Reads <c>token=token</c> or <c>token="quoted"</c>.</summary>
    private static bool TryReadParameter(ref ReadOnlySpan<char> rest, out string name, out string value)
    {
        value = string.Empty;
        var equals = rest.IndexOf('=');
        name = equals < 0 ? string.Empty : rest[..equals].Trim().ToString();
        if (name.Length == 0 || name.AsSpan().ContainsAny(" \t,;\""))
        {
            return false;
        }

        rest = rest[(equals + 1)..].TrimStart();
        if (rest is not ['"', ..])
        {
            var end = rest.IndexOfAny(" \t,;");
            value = (end < 0 ? rest : rest[..end]).ToString();
            rest = end < 0 ? [] : rest[end..];
            return value.Length > 0;
        }

        var text = new System.Text.StringBuilder();
        for (var i = 1; i < rest.Length; i++)
        {
            if (rest[i] == '"')
            {
                value = text.ToString();
                rest = rest[(i + 1)..];
                return true;
            }

            if (rest[i] == '\\' && ++i == rest.Length)
            {
                return false;
            }

            text.Append(rest[i]);
        }

        return false;
    }

    private bool IsBrokenLocked(Origin origin) => _failures.TryGetValue(origin, out var failure) && Stopwatch.GetElapsedTime(failure.At) < failure.Delay;

    private sealed record Entry(AlternativeService Service, long LearnedAt, TimeSpan MaxAge)
    {
        public bool IsExpired => Stopwatch.GetElapsedTime(LearnedAt) >= MaxAge;
    }

    private readonly record struct Failure(long At, TimeSpan Delay, int Count);
}
