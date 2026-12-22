using Chameleon.Net.Http;
using Chameleon.Net.Http.Http3;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Tests.Http3;

public sealed class AltSvcCacheTests
{
    private static readonly Origin Origin = new("https", "example.com", 443);

    [Theory]
    [InlineData("h3=\":443\"", "example.com", 443, 86400)]
    [InlineData("h3=\":443\"; ma=60", "example.com", 443, 60)]
    [InlineData("h3-29=\":1\", h2=\"x:443\";ma=5, h3=\"alt.example.com:444\" ; persist=1; ma=10,h3=\":445\"", "alt.example.com", 444, 10)]
    [InlineData("h3=\"[::1]:443\"", "::1", 443, 86400)]
    [InlineData("h3=\":8443\", h3=\":443\"", "example.com", 443, 86400)] // Unprivileged port for a privileged one.
    [InlineData("h3=\":443\"; ma=99999999999999999", "example.com", 443, 31536000)]
    [InlineData(",, h3=\":4\\43\"", "example.com", 443, 86400)]
    public void FindsTheAlternative(string header, string host, int port, int maxAge)
    {
        Assert.True(AltSvcCache.TryParse(header, Origin, out var service, out var age));
        Assert.Equal(new AlternativeService(host, port), service);
        Assert.Equal(TimeSpan.FromSeconds(maxAge), age);
    }

    [Theory]
    [InlineData("clear")]
    [InlineData("")]
    [InlineData("h2=\":443\"")]
    [InlineData("h3-29=\":443\"")]
    [InlineData("h3=\"443\"")]
    [InlineData("h3=\":0\"")]
    [InlineData("h3=\":65536\"")]
    [InlineData("h3=\":-1\"")]
    [InlineData("h3=\"a b:443\"")]
    [InlineData("h3=\":8443\"")]
    public void FindsNone(string header)
    {
        Assert.True(AltSvcCache.TryParse(header, Origin, out var service, out _));
        Assert.Null(service);
    }

    [Theory]
    [InlineData("h3")]
    [InlineData("h3=")]
    [InlineData("=\":443\"")]
    [InlineData("h3=\":443")]
    [InlineData("h3=\":443\\")]
    [InlineData("h3=\":443\" ma=5")]
    [InlineData("h3=\":443\"; ma")]
    public void RefusesNonsense(string header) => Assert.False(AltSvcCache.TryParse(header, Origin, out _, out _));

    [Fact]
    public void RemembersPerProfileUntilToldOtherwise()
    {
        var cache = new AltSvcCache();
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["h3=\":443\""]);

        Assert.True(cache.Knows(Origin));
        Assert.NotNull(cache.Find(Origin, BuiltInProfiles.Chrome154Windows));
        Assert.Null(cache.Find(Origin, BuiltInProfiles.Firefox156Windows));
        Assert.Null(cache.Find(Origin with { Port = 444 }, BuiltInProfiles.Chrome154Windows));

        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["nonsense"]);
        Assert.True(cache.Knows(Origin));
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["h3=\":443\"; ma=0"]);
        Assert.False(cache.Knows(Origin));
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["h3=\":443\""]);
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["clear"]);
        Assert.Null(cache.Find(Origin, BuiltInProfiles.Chrome154Windows));
    }

    [Fact]
    public void LeavesABrokenAlternativeAlone()
    {
        var cache = new AltSvcCache();
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["h3=\":443\""]);

        cache.MarkBroken(Origin);
        cache.Learn(Origin, BuiltInProfiles.Chrome154Windows, ["h3=\":443\""]);
        Assert.False(cache.Knows(Origin));
        Assert.Null(cache.Find(Origin, BuiltInProfiles.Chrome154Windows));

        cache.MarkWorking(Origin);
        Assert.True(cache.Knows(Origin));
    }

    [Fact]
    public void ForgetsTheOldestWhenFull()
    {
        var cache = new AltSvcCache();
        for (var i = 0; i <= AltSvcCache.MaxEntries; i++)
        {
            cache.Learn(new Origin("https", $"{i}.example.com", 443), BuiltInProfiles.Chrome154Windows, ["h3=\":443\""]);
        }

        Assert.False(cache.Knows(new Origin("https", "0.example.com", 443)));
        Assert.True(cache.Knows(new Origin("https", "1.example.com", 443)));
    }
}
