namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>What Chrome on a 64-bit desktop answers to Accept-CH. The versions are those of the captured browser and the architecture its
    /// runner's; the captures didn't ask for these hints, whose format is Edge 159's. Sec-CH-UA-Platform-Version is left out, so it isn't
    /// sent: the OS version wasn't captured, and the runners' (Windows Server) isn't a user's. Add it to a copy of the profile if needed.
    /// Edge, Brave and Opera have no hints: their Chromium version, which the full version list names, wasn't captured either.</summary>
    private static Dictionary<string, string> ChromeClientHints(string fullVersion, string fullVersionList, string architecture) => new()
    {
        ["sec-ch-ua-full-version-list"] = fullVersionList,
        ["sec-ch-ua-full-version"] = $"\"{fullVersion}\"",
        ["sec-ch-ua-arch"] = $"\"{architecture}\"",
        ["sec-ch-ua-bitness"] = "\"64\"",
        ["sec-ch-ua-model"] = "\"\"",
        ["sec-ch-ua-wow64"] = "?0",
        ["sec-ch-ua-form-factors"] = "\"Desktop\"",
    };
}
