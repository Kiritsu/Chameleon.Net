using Chameleon.Net.Inspector.Export;

namespace Chameleon.Net.Tests.Inspector;

public sealed class ProfileListTests
{
    [Fact]
    public async Task TheDocumentedListMatchesTheBuiltInProfiles()
    {
        var expected = await ProfileListWriter.WriteAsync();

        var documented = (await File.ReadAllTextAsync(ListPath(), TestContext.Current.CancellationToken)).ReplaceLineEndings("\n");

        Assert.True(expected == documented,
            "docs/profiles.md is out of date. Run: dotnet run --project tools/Chameleon.Net.Inspector -- --profile-list docs/profiles.md");
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("26", "26")]
    [InlineData("142,136,137,138,140", "136–138, 140, 142")]
    [InlineData("8.21,8.7,8.8", "8.7, 8.8, 8.21")]
    public void ConsecutiveVersionsAreShownAsARange(string versions, string expected) =>
        Assert.Equal(expected, ProfileListWriter.Versions(versions.Split(',', StringSplitOptions.RemoveEmptyEntries)));

    private static string ListPath()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory.FullName, "Chameleon.Net.slnx")))
        {
            directory = directory.Parent ?? throw new DirectoryNotFoundException("Not running from the repository.");
        }

        return Path.Combine(directory.FullName, "docs", "profiles.md");
    }
}
