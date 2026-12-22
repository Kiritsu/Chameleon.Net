using System.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Tests.Http3;

/// <summary>Real network, and UDP port 443 open. Explicit: run with <c>dotnet test --solution Chameleon.Net.slnx -- --explicit only</c>.</summary>
public sealed class Http3LiveTests
{
    private static readonly ClientProfile Profile = BuiltInProfiles.Edge159Windows;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Different server stacks: quiche, Google's, mvfst, nginx, LiteSpeed.</summary>
    [Theory(Explicit = true)]
    [InlineData("https://cloudflare-quic.com/")]
    [InlineData("https://www.google.com/")]
    [InlineData("https://www.facebook.com/")]
    [InlineData("https://quic.nginx.org/")]
    [InlineData("https://www.litespeedtech.com/")]
    public async Task GetsAPage(string url)
    {
        using var client = new HttpClient(new ChameleonHttpMessageHandler(Profile, new ChameleonOptions { EnableHttp3 = true }));

        using var response = await client.SendAsync(Exact(url), Cancellation);
        var page = await response.Content.ReadAsByteArrayAsync(Cancellation);

        Assert.Equal(HttpVersion.Version30, response.Version);
        Assert.NotEmpty(page);
    }

    [Fact(Explicit = true)]
    public async Task MovesToHttp3OnceAnnounced()
    {
        using var client = new HttpClient(new ChameleonHttpMessageHandler(Profile, new ChameleonOptions { EnableHttp3 = true }));
        var url = new Uri("https://cloudflare-quic.com/");

        using (var first = await client.GetAsync(url, Cancellation))
        {
            Assert.Equal(HttpVersion.Version20, first.Version);
        }

        using var second = await client.GetAsync(url, Cancellation);
        Assert.Equal(HttpVersion.Version30, second.Version);
        Assert.NotEmpty(await second.Content.ReadAsStringAsync(Cancellation));
    }

    [Theory(Explicit = true)]
    [InlineData("https://cloudflare-quic.com/")]
    [InlineData("https://www.google.com/")]
    public async Task ResumesASession(string url)
    {
        using var logs = new CapturingLoggerProvider();
        using var loggers = LoggerFactory.Create(builder => builder.SetMinimumLevel(LogLevel.Debug).AddProvider(logs));
        var options = new ChameleonOptions { EnableHttp3 = true, TlsSessionCache = new TlsSessionCache(), CertificateValidator = new SystemCertificateValidator(), LoggerFactory = loggers };
        for (var i = 0; i < 2; i++)
        {
            using var client = new HttpClient(new ChameleonHttpMessageHandler(Profile, options));
            using var response = await client.SendAsync(Exact(url), Cancellation);
            await response.Content.ReadAsByteArrayAsync(Cancellation);
        }

        Assert.Contains(logs.Messages, static message => message.Contains("protocol h3, TLS session resumed: True", StringComparison.Ordinal));
    }

    private static HttpRequestMessage Exact(string url) => new(HttpMethod.Get, url)
    {
        Version = HttpVersion.Version30,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };
}
