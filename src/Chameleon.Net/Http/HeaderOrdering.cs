using System.Globalization;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http;

internal static class HeaderOrdering
{
    /// <param name="callerHeaders">Set by the application, in its order.</param>
    /// <param name="clientHeaders">Added by the emulated client itself (framing, Host, defaults, cookies).</param>
    public static List<KeyValuePair<string, string>> Order(
        IEnumerable<KeyValuePair<string, string>> callerHeaders,
        IEnumerable<KeyValuePair<string, string>> clientHeaders,
        IReadOnlyList<string> order,
        HeaderCasing casing,
        HeaderOrderMode mode)
    {
        if (mode == HeaderOrderMode.ProfileOrder)
        {
            return Order(callerHeaders.Concat(clientHeaders), order, casing);
        }

        var ordered = callerHeaders
            .Select(header =>
            {
                var rank = IndexOf(order, header.Key);
                return new KeyValuePair<string, string>(ApplyCasing(header.Key, rank < 0 ? header.Key : order[rank], casing), header.Value);
            })
            .ToList();
        ordered.AddRange(Order(clientHeaders, order, casing));
        return ordered;
    }

    /// <summary>Headers absent from <paramref name="order"/> come first, or at its <see cref="HeaderProfile.CallerHeaders"/> entry, in their
    /// original order; listed headers are in profile order.
    /// Under <see cref="HeaderCasing.AsSpecified"/> listed names take the profile's spelling.</summary>
    public static List<KeyValuePair<string, string>> Order(
        IEnumerable<KeyValuePair<string, string>> headers, IReadOnlyList<string> order, HeaderCasing casing)
    {
        var unlistedRank = IndexOf(order, HeaderProfile.CallerHeaders);
        var ranked = new List<(int Rank, KeyValuePair<string, string> Header)>();

        foreach (var (name, value) in headers)
        {
            var rank = IndexOf(order, name);
            ranked.Add(rank < 0
                ? (unlistedRank, new(ApplyCasing(name, name, casing), value))
                : (rank, new(ApplyCasing(name, order[rank], casing), value)));
        }

        // Stable: unlisted headers share a rank and keep their order.
        return [.. ranked.OrderBy(static entry => entry.Rank).Select(static entry => entry.Header)];
    }

    private static int IndexOf(IReadOnlyList<string> order, string name)
    {
        for (var i = 0; i < order.Count; i++)
        {
            if (string.Equals(order[i], name, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static string ApplyCasing(string name, string preferredSpelling, HeaderCasing casing) => casing switch
    {
        HeaderCasing.AsSpecified => preferredSpelling,
        HeaderCasing.LowerCase => name.ToLowerInvariant(),
        HeaderCasing.TitleCase => string.Join('-', name.Split('-').Select(static part =>
            part.Length == 0 ? part : char.ToUpperInvariant(part[0]) + part[1..].ToLower(CultureInfo.InvariantCulture))),
        _ => throw new ArgumentOutOfRangeException(nameof(casing), casing, null),
    };
}
