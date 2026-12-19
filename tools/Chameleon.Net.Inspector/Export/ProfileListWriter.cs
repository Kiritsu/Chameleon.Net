using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Chameleon.Net.Inspector.Analysis;
using Chameleon.Net.Inspector.Reports;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Inspector.Export;

/// <summary>Writes docs/profiles.md from the built-in profiles themselves, so it can't say anything else than the library does.</summary>
internal static class ProfileListWriter
{
    private static readonly ClientPlatform[] Platforms =
        [ClientPlatform.Windows, ClientPlatform.MacOS, ClientPlatform.Linux, ClientPlatform.Android, ClientPlatform.IOS];

    public static async Task<string> WriteAsync()
    {
        var known = await KnownClients.CreateAsync();
        var properties = typeof(BuiltInProfiles).GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Where(static p => p.PropertyType == typeof(ClientProfile))
            .ToLookup(static p => ((ClientProfile)p.GetValue(null)!).Identity.Name);
        var clients = known.Clients
            .Select(c => Entry.Create(c, properties[c.Name]))
            .GroupBy(static e => e.Profile.Identity.ClientFamily)
            .OrderBy(static g => Rank(g.First().Family))
            .ThenBy(static g => Title(g.Key), StringComparer.OrdinalIgnoreCase)
            .ToList();
        var platforms = Platforms.Where(p => clients.Any(c => c.Any(e => e.Profile.Identity.Platform == p))).ToList();

        var text = new StringBuilder();
        text.Append("""
            # Built-in profiles

            <!-- Generated: dotnet run --project tools/Chameleon.Net.Inspector -- --profile-list docs/profiles.md -->

            Every client Chameleon.Net can pass for without a capture of your own. Each one is a property of `BuiltInProfiles`:

            ```csharp
            using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.ChromeWindows));
            ```

            - A **latest** name, such as `ChromeWindows`, moves to each new version of that client on that system.
            - A versioned name, such as `Edge153Windows`, always stays the same.

            [Creating a profile](creating-a-profile.md) covers any other client.

            ## Versions


            """);
        text.Append(CultureInfo.InvariantCulture, $"| Client | {string.Join(" | ", platforms.Select(Name))} |\n|---|{string.Concat(platforms.Select(static _ => "---|"))}\n");
        foreach (var client in clients)
        {
            text.Append(CultureInfo.InvariantCulture, $"| [{Title(client.Key)}](#{Anchor(Title(client.Key))}) |");
            foreach (var platform in platforms)
            {
                var versions = Versions(client.Where(e => e.Profile.Identity.Platform == platform).Select(static e => e.Profile.Identity.Version));
                text.Append(versions.Length == 0 ? " |" : $" {versions} |");
            }

            text.Append('\n');
        }

        text.Append("""

            ## Fingerprints

            What a server sees of each profile, newest version first. JA4 is a new connection's; a resumed one adds an extension.
            The Akamai fingerprint covers HTTP/2. Each name links to its source, which says what was captured, when and how.

            """);
        foreach (var client in clients)
        {
            text.Append(CultureInfo.InvariantCulture, $"\n### {Title(client.Key)}\n\n| Profile | Latest | JA4 | Akamai HTTP/2 |\n|---|---|---|---|\n");
            foreach (var entry in client.OrderByDescending(static e => Comparable(e.Profile.Identity.Version)).ThenBy(static e => Array.IndexOf(Platforms, e.Profile.Identity.Platform)))
            {
                var akamai = entry.SpeaksHttp2 ? $"`{entry.Akamai.Replace("|", @"\|", StringComparison.Ordinal)}`" : "HTTP/1.1 only";
                text.Append(CultureInfo.InvariantCulture, $"| [`{entry.Property}`](../src/Chameleon.Net/Profiles/BuiltIn/{entry.Property}.cs) | {(entry.Alias is null ? "" : $"`{entry.Alias}` ")}| `{entry.Ja4}` | {akamai} |\n");
            }
        }

        return text.ToString().ReplaceLineEndings("\n");
    }

    /// <summary>Consecutive versions as a range: "136–140, 142".</summary>
    internal static string Versions(IEnumerable<string> versions)
    {
        var ranges = new List<(string First, string Last)>();
        foreach (var version in versions.Distinct().OrderBy(Comparable))
        {
            if (ranges.Count > 0 && int.TryParse(ranges[^1].Last, out var last) && int.TryParse(version, out var next) && next == last + 1)
            {
                ranges[^1] = (ranges[^1].First, version);
            }
            else
            {
                ranges.Add((version, version));
            }
        }

        return string.Join(", ", ranges.Select(static r => r.First == r.Last ? r.First : $"{r.First}–{r.Last}"));
    }

    private static Version Comparable(string version) =>
        Version.TryParse(version.Contains('.', StringComparison.Ordinal) ? version : version + ".0", out var parsed) ? parsed : new Version();

    private static int Rank(ClientFamily family) => family switch
    {
        ClientFamily.Chromium or ClientFamily.Firefox or ClientFamily.Safari => 0,
        ClientFamily.Tool => 2,
        _ => 1,
    };

    private static string Title(string family) => family switch
    {
        "Edge" => "Microsoft Edge",
        "Curl" => "curl",
        "DotNet" => ".NET HttpClient",
        "NodeFetch" => "Node.js fetch",
        "NodeHttps" => "Node.js https",
        "PythonAiohttp" => "Python aiohttp",
        "PythonHttpx" => "Python httpx",
        "PythonRequests" => "Python requests",
        "Go" => "Go net/http",
        _ => family,
    };

    private static string Name(ClientPlatform platform) => platform switch
    {
        ClientPlatform.MacOS => "macOS",
        ClientPlatform.IOS => "iOS",
        _ => platform.ToString(),
    };

    /// <summary>GitHub's: lowercase, spaces as hyphens, other punctuation dropped.</summary>
    private static string Anchor(string title) =>
        string.Concat(title.ToLowerInvariant().Replace(' ', '-').Where(static c => char.IsAsciiLetterOrDigit(c) || c == '-'));

    private sealed record Entry(ClientProfile Profile, ClientFamily Family, string Property, string? Alias, string Ja4, string Akamai)
    {
        public bool SpeaksHttp2 => Profile.Tls.Extensions.OfType<AlpnExtension>().Any(static e => e.Protocols.Contains("h2"));

        /// <summary>A profile's own property holds it; a "latest" alias only returns it.</summary>
        public static Entry Create(KnownClient client, IEnumerable<PropertyInfo> properties)
        {
            var names = properties.ToLookup(static p => p.GetMethod!.IsDefined(typeof(CompilerGeneratedAttribute)), static p => p.Name);
            return new Entry(client.Profile, client.Family, names[true].Single(), names[false].SingleOrDefault(), client.Ja4, client.Akamai);
        }
    }
}
