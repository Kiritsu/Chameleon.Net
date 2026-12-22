using System.Text.RegularExpressions;
using Chameleon.Net.Inspector.Analysis;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Inspector.Export;

internal enum VirtualDevice
{
    /// <summary>The Android Emulator.</summary>
    Emulator,

    /// <summary>The iOS Simulator.</summary>
    Simulator,
}

/// <summary>A mobile client captured on a virtual device is only worth a profile when a real device would look the same. Refuses what is
/// known to give an emulator away, and notes on every such export where it came from.</summary>
internal static partial class VirtualDeviceChecks
{
    private const int ChaCha20Poly1305 = 0x1303;

    /// <exception cref="InvalidOperationException">The profile couldn't be a real device's.</exception>
    public static void Run(ClientProfile profile, VirtualDevice device, List<string> notes)
    {
        // BoringSSL (Chrome, Conscrypt, iOS) prefers ChaCha20 on a CPU without AES instructions, which the emulator's default one is.
        // Current phones have them.
        if (profile.Tls.CipherSuites is [ChaCha20Poly1305, ..])
        {
            throw new InvalidOperationException("The ClientHello prefers ChaCha20: the virtual device's CPU has no AES instructions, unlike current phones'. " +
                "Start the emulator with -xts.");
        }

        // Clients send none for an IP address, such as the emulator's alias for its host.
        if (!profile.Tls.Extensions.OfType<ServerNameExtension>().Any())
        {
            throw new InvalidOperationException("The ClientHello has no server_name: open the inspector as https://localhost, not by IP address.");
        }

        foreach (var kind in Enum.GetValues<RequestKind>())
        {
            CheckHeaders(profile.Headers.DefaultsFor(kind, http2: true).Concat(profile.Headers.DefaultsFor(kind, http2: false)));
        }

        notes.Add(device == VirtualDevice.Emulator
            ? "Captured on an Android emulator, not on a phone: compare with a real device before relying on it."
            : "Captured on the iOS Simulator, not on an iPhone: compare with a real device before relying on it.");

        var navigation = profile.Headers.DefaultsFor(RequestKind.Navigate, http2: true).ToDictionary(static h => h.Key, static h => h.Value, StringComparer.OrdinalIgnoreCase);
        if (navigation.TryGetValue("sec-fetch-mode", out var mode) && mode == "navigate")
        {
            notes.Add($"The page was opened by a command, as a link from another app is: Sec-Fetch-Site '{navigation.GetValueOrDefault("sec-fetch-site")}', " +
                $"Sec-Fetch-User {(navigation.TryGetValue("sec-fetch-user", out var user) ? $"'{user}'" : "not sent")}; an address typed by the user may differ.");
        }
    }

    private static void CheckHeaders(IEnumerable<KeyValuePair<string, string>> headers)
    {
        foreach (var (name, value) in headers)
        {
            if (VirtualDevicePattern().Match(value) is { Success: true } match)
            {
                throw new InvalidOperationException($"{name} gives the virtual device away with '{match.Value}': {value}");
            }

            // Tablets and desktop-class windows: not the phone the profile is named after.
            if ((name.Equals("sec-ch-ua-mobile", StringComparison.OrdinalIgnoreCase) && value != "?1")
                || (name.Equals("user-agent", StringComparison.OrdinalIgnoreCase) && UserAgentParser.Parse(value) is { Mobile: false } userAgent
                    && userAgent.Family is Reports.ClientFamily.Chromium or Reports.ClientFamily.Firefox or Reports.ClientFamily.Safari))
            {
                throw new InvalidOperationException($"{name} isn't a phone's: {value}");
            }
        }
    }

    [GeneratedRegex(@"sdk_g?phone\w*|emulator|simulator|ranchu|goldfish|generic_\w+|x86(_64)?|i[36]86|Macintosh", RegexOptions.IgnoreCase)]
    private static partial Regex VirtualDevicePattern();
}
