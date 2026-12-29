using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Tests.Tls;

/// <summary>Real network. Explicit: run with <c>dotnet test --solution Chameleon.Net.slnx -- --explicit only</c>.</summary>
public sealed class EncryptedClientHelloLiveTests
{
    private static readonly Uri Resolver = new("https://cloudflare-dns.com/dns-query");

    /// <summary>Each server says itself whether it decrypted the hello.</summary>
    [Theory(Explicit = true)]
    [InlineData("https://crypto.cloudflare.com/cdn-cgi/trace", "sni=encrypted")]
    [InlineData("https://tls-ech.dev/", "You are using ECH")]
    [InlineData("https://min-ng.test.defo.ie/echstat.php?format=json", "\"SSL_ECH_STATUS\": \"SUCCESS\"")]
    public async Task ServerReportsEch(string url, string expected)
    {
        using var provider = new DnsOverHttpsEchConfigProvider(Resolver);
        foreach (var profile in new[] { BuiltInProfiles.Chrome159Windows, BuiltInProfiles.Firefox162Windows })
        {
            using var client = new HttpClient(new ChameleonHttpMessageHandler(profile, new ChameleonOptions { EchConfigProvider = provider }));

            var answer = await client.GetStringAsync(new Uri(url), TestContext.Current.CancellationToken);
            Assert.True(answer.Contains(expected, StringComparison.Ordinal), answer);
        }
    }

    [Fact(Explicit = true)]
    public async Task WithoutAProviderTheNameGoesInClear()
    {
        using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.Chrome159Windows));

        Assert.Contains("sni=plaintext",
            await client.GetStringAsync(new Uri("https://crypto.cloudflare.com/cdn-cgi/trace"), TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    /// <summary>A key Cloudflare never had: it answers as cloudflare-ech.com, checked against the OS trust store, with its current config.</summary>
    [Fact(Explicit = true)]
    public async Task OutdatedConfigIsReplacedByTheServers()
    {
        var options = new ChameleonOptions { EchConfigProvider = new FixedEchConfig(new EchKey("cloudflare-ech.com").ConfigList) };
        using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.Chrome159Windows, options));

        Assert.Contains("sni=encrypted",
            await client.GetStringAsync(new Uri("https://crypto.cloudflare.com/cdn-cgi/trace"), TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }
}
