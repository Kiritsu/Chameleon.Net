using System.Collections.Concurrent;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http;

/// <summary>The client hints each origin asked for with Accept-CH, for as long as the handler lives. Kept per profile: each stands for a
/// browser of its own.</summary>
internal sealed class ClientHintMemory
{
    private readonly ConcurrentDictionary<(ClientProfile Profile, Origin Origin), IReadOnlyList<string>> _asked = new();

    public IReadOnlyList<string> AskedBy(ClientProfile profile, Origin origin) => _asked.TryGetValue((profile, origin), out var hints) ? hints : [];

    /// <summary>Replaces what the origin asked for before. An Accept-CH that is empty or names no known hint forgets it.</summary>
    public void Remember(ClientProfile profile, Origin origin, IReadOnlyList<string> hints)
    {
        if (hints.Count == 0)
        {
            _asked.TryRemove((profile, origin), out _);
        }
        else
        {
            _asked[(profile, origin)] = hints;
        }
    }

    public static IReadOnlyList<string> Parse(IEnumerable<string> headerValues) =>
    [
        .. headerValues
            .SelectMany(static value => value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            .Select(static name => name.ToLowerInvariant())
            .Distinct(),
    ];
}
