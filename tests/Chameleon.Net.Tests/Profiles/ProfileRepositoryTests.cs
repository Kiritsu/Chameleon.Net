using System.Reflection;
using Chameleon.Net.Inspector.Analysis;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Tests.Profiles;

public sealed class ProfileRepositoryTests
{
    private static readonly ClientProfile Custom = BuiltInProfiles.OkHttp4Android13 with { Identity = new ProfileIdentity("custom", ClientPlatform.Android, "Custom", "1") };

    /// <summary>The generated index against reflection: every built-in profile and alias, including the ones the automated capture adds.</summary>
    [Fact]
    public void EveryBuiltInProfileAndAliasResolves()
    {
        var repository = new ProfileRepository();
        var profiles = KnownClients.BuiltIn();

        Assert.Equal(profiles.Select(static p => p.Identity.Name).Order(StringComparer.Ordinal), repository.Names);
        Assert.All(profiles, profile => Assert.Same(profile, repository.Resolve(profile.Identity.Name)));

        var aliases = typeof(BuiltInProfiles).GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Where(static p => p.PropertyType == typeof(ClientProfile) && !p.GetMethod!.IsDefined(typeof(System.Runtime.CompilerServices.CompilerGeneratedAttribute)))
            .ToDictionary(static p => p.Name, static p => (ClientProfile)p.GetValue(null)!);
        Assert.Equal(aliases.Keys.Order(StringComparer.Ordinal), ProfileRepository.Aliases);
        Assert.All(aliases, alias => Assert.Same(alias.Value, repository.Resolve(alias.Key)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("custom")]
    [InlineData("CHROME_159_WINDOWS")]
    public void UnknownNamesDoNotResolve(string name)
    {
        var repository = new ProfileRepository();

        Assert.False(repository.TryResolve(name, out var profile));
        Assert.Null(profile);
        Assert.Contains($"'{name}'", Assert.Throws<KeyNotFoundException>(() => repository.Resolve(name)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void RegisteredProfilesResolveInTheirRepositoryOnly()
    {
        var repository = new ProfileRepository();
        var before = repository.Names;

        repository.Register(Custom);

        Assert.Same(Custom, repository.Resolve("custom"));
        Assert.Contains("custom", repository.Names);
        Assert.DoesNotContain("custom", before);
        Assert.DoesNotContain("custom", new ProfileRepository().Names);
    }

    [Fact]
    public void ARegisteredProfileReplacesOneOfTheSameName()
    {
        var repository = new ProfileRepository();
        var reloaded = Custom with { Transport = new TransportProfile(null, 64, null, null) };
        var chrome = Custom with { Identity = BuiltInProfiles.Chrome159Windows.Identity };

        repository.Register(Custom);
        repository.Register(reloaded);
        repository.Register(chrome);

        Assert.Same(reloaded, repository.Resolve("custom"));
        Assert.Same(chrome, repository.Resolve("chrome_159_windows"));
        Assert.Single(repository.Names, "chrome_159_windows");
    }

    [Fact]
    public void AProfileWithoutANameIsRefused()
    {
        var repository = new ProfileRepository();

        Assert.Throws<ArgumentException>(() => repository.Register(Custom with { Identity = default }));
        Assert.Throws<ArgumentNullException>(() => repository.Register(null!));
    }

    [Fact]
    public void RegisteringWhileResolvingIsSafe()
    {
        var repository = new ProfileRepository();

        Parallel.For(0, 1000, i =>
        {
            var name = $"custom_{i}";
            repository.Register(Custom with { Identity = Custom.Identity with { Name = name } });
            Assert.Equal(name, repository.Resolve(name).Identity.Name);
            Assert.Contains(name, repository.Names);
        });

        Assert.Equal(1000, repository.Names.Count(static name => name.StartsWith("custom_", StringComparison.Ordinal)));
    }
}
