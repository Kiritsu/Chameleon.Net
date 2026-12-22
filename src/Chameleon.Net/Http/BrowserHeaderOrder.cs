using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http;

/// <summary>Where browsers put headers that the profiles' captures didn't contain: those of link clicks and form posts (the captured
/// navigations are address-bar ones) and high-entropy client hints. Seen on Edge 159 and Firefox 162; Safari's are a guess from its fetch().</summary>
internal static class BrowserHeaderOrder
{
    /// <summary>The User-Agent client hints of a navigation, together and in Chromium's own order.</summary>
    private static readonly string[] NavigationHints =
    [
        "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-full-version", "sec-ch-ua-arch", "sec-ch-ua-platform", "sec-ch-ua-platform-version",
        "sec-ch-ua-model", "sec-ch-ua-bitness", "sec-ch-ua-wow64", "sec-ch-ua-full-version-list", "sec-ch-ua-form-factors",
    ];

    /// <summary>The hints a server has to ask for, among those that describe the browser and its system. The others (screen, device memory,
    /// network, user preferences) describe one device at one moment, which no profile does.</summary>
    public static IReadOnlySet<string> HighEntropyHints { get; } =
        NavigationHints.Except(["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"]).ToHashSet();

    /// <summary>The headers Blink keeps in a hash table for a fetch(), as inserted, with their hash modulo 32 (see <see cref="WithFetchHints"/>).</summary>
    private static readonly (string Name, int Hash)[] BlinkHeaders =
    [
        ("Content-Type", 22), ("sec-ch-ua-platform-version", 30), ("sec-ch-ua-full-version", 19), ("sec-ch-ua-full-version-list", 0),
        ("sec-ch-ua-arch", 17), ("sec-ch-ua", 4), ("sec-ch-ua-form-factors", 11), ("sec-ch-ua-bitness", 5), ("sec-ch-ua-mobile", 9),
        ("sec-ch-ua-model", 8), ("sec-ch-ua-wow64", 8), ("sec-ch-ua-platform", 1), ("User-Agent", 19),
    ];

    /// <summary>Places what a navigation started by a page adds: Referer, and a form's Origin and body headers.</summary>
    public static IReadOnlyList<string> ForNavigation(IReadOnlyList<string> order, HeaderProfile headers)
    {
        var names = order.ToList();
        if (headers.DefaultHeaders.Any(static header => Is(header.Key, "sec-ch-ua")))
        {
            Move(names, "Content-Length", after: "Connection");
            Move(names, "Origin", after: "User-Agent");
            Move(names, "Content-Type", after: "Upgrade-Insecure-Requests");
            Move(names, "Referer", after: "Sec-Fetch-Dest");
        }
        else if (headers.DefaultHeaders.Any(static header => Is(header.Key, "User-Agent") && header.Value.Contains("Gecko/", StringComparison.Ordinal)))
        {
            Move(names, "Content-Type", after: "Accept-Encoding");
            Move(names, "Content-Length", after: "Content-Type");
            Move(names, "Origin", after: "Content-Length");
            Move(names, "Referer", after: "Connection");
        }
        else
        {
            Move(names, "Content-Type", after: "Accept");
            Move(names, "Origin", after: "Content-Type");
            Move(names, "Referer", after: "Origin");
            Move(names, "Content-Length", after: "Sec-Fetch-Mode");
        }

        return names;
    }

    public static IReadOnlyList<string> WithNavigationHints(IReadOnlyList<string> order) => Replace(order, NavigationHints);

    /// <summary>A fetch()'s hints, User-Agent and Content-Type come out of Blink's header map in the order of its slots, so they depend on
    /// which others are there: sec-ch-ua-platform, User-Agent, sec-ch-ua, sec-ch-ua-mobile without any high-entropy hint, but User-Agent
    /// near the end with many. This replays that table (open addressing, triangular probing, doubled when half full) with hashes fitted
    /// to the orders Edge 159 sent for each of the 256 combinations of hints, with and without a body. All match but 23 of the 512, where one of
    /// several headers wanting the same slot (sec-ch-ua-wow64, or User-Agent) ends up elsewhere; asking for all eight hints matches. Headers
    /// the caller adds are in Blink's table too and can move things; that isn't reproduced.</summary>
    /// <param name="present">The names of all the headers being sent.</param>
    public static IReadOnlyList<string> WithFetchHints(IReadOnlyList<string> order, IReadOnlyCollection<string> present)
    {
        var slots = new (string Name, int Hash)?[8];
        var count = 0;
        foreach (var header in BlinkHeaders.Where(header => present.Contains(header.Name, StringComparer.OrdinalIgnoreCase)))
        {
            Insert(slots, header);
            if (++count * 2 < slots.Length)
            {
                continue;
            }

            var larger = new (string Name, int Hash)?[slots.Length * 2];
            foreach (var moved in slots)
            {
                if (moved is { } entry)
                {
                    Insert(larger, entry);
                }
            }

            slots = larger;
        }

        return Replace(order, [.. slots.Where(static slot => slot is not null).Select(static slot => slot!.Value.Name)]);

        static void Insert((string Name, int Hash)?[] slots, (string Name, int Hash) header)
        {
            var slot = header.Hash % slots.Length;
            for (var probe = 1; slots[slot] is not null; probe++)
            {
                slot = (slot + probe) % slots.Length;
            }

            slots[slot] = header;
        }
    }

    /// <summary>Puts <paramref name="names"/> together where the first of them is in <paramref name="order"/>.</summary>
    private static List<string> Replace(IReadOnlyList<string> order, IReadOnlyList<string> names)
    {
        var replaced = order.Where(name => !names.Contains(name, StringComparer.OrdinalIgnoreCase)).ToList();
        var first = order.TakeWhile(name => !names.Contains(name, StringComparer.OrdinalIgnoreCase)).Count();
        replaced.InsertRange(first, names);
        return replaced;
    }

    private static void Move(List<string> order, string name, string after)
    {
        order.RemoveAll(entry => Is(entry, name));
        order.Insert(order.FindIndex(entry => Is(entry, after)) + 1, name);
    }

    private static bool Is(string value, string expected) => string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
}
