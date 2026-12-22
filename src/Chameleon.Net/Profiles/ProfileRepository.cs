using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;

namespace Chameleon.Net.Profiles;

/// <summary>Profiles by name: the built-in ones by their identity's, such as <c>chrome_159_windows</c>, or by a "latest" alias, such as
/// <c>ChromeWindows</c>, and the ones registered here. Names are case-sensitive. Thread safe.
/// <code>
/// using var file = File.OpenRead("my-client.json");
/// var profiles = new ProfileRepository();
/// profiles.Register(new JsonProfileSerializer().Read(file));
/// </code></summary>
public sealed class ProfileRepository : IProfileRepository
{
    private static readonly string[] BuiltInNames = [.. BuiltInProfileIndex.Names.Order(StringComparer.Ordinal)];

    private readonly ConcurrentDictionary<string, ClientProfile> _registered = new(StringComparer.Ordinal);

    /// <summary>The "latest" aliases, each the newest built-in version of a client on a system. They resolve like names, but aren't among
    /// <see cref="Names"/>, where the profiles they stand for already are.</summary>
    public static IReadOnlyCollection<string> Aliases { get; } = Array.AsReadOnly([.. BuiltInProfileIndex.Aliases.Order(StringComparer.Ordinal)]);

    /// <summary>The identity name of every profile, built-in and registered, as of now.</summary>
    public IReadOnlyCollection<string> Names => Array.AsReadOnly([.. BuiltInNames.Union(_registered.Keys, StringComparer.Ordinal)]);

    /// <exception cref="KeyNotFoundException">No profile has this name.</exception>
    public ClientProfile Resolve(string name) => TryResolve(name, out var profile)
        ? profile
        : throw new KeyNotFoundException($"No profile is named '{name}'. Built-in ones go by names such as chrome_159_windows or aliases such as ChromeWindows; others must be registered first.");

    public bool TryResolve(string name, [NotNullWhen(true)] out ClientProfile? profile)
    {
        ArgumentNullException.ThrowIfNull(name);
        return _registered.TryGetValue(name, out profile) || (profile = BuiltInProfileIndex.Find(name)) is not null;
    }

    /// <summary>Adds a profile under its identity's name. It replaces an earlier one of that name, so files can be reloaded, and is preferred
    /// to a built-in one, so a name in use keeps its meaning when a new version of the library brings a profile called the same.</summary>
    public void Register(ClientProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (string.IsNullOrWhiteSpace(profile.Identity.Name))
        {
            throw new ArgumentException("The profile's identity has no name.", nameof(profile));
        }

        _registered[profile.Identity.Name] = profile;
    }
}
