using System.Net;
using System.Text;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Tests.Tls;

/// <summary>The parts real ECH is made of: HPKE, ECHConfigList and the HTTPS DNS record.</summary>
public sealed class EchBuildingBlockTests
{
    private static readonly string[] InvalidPublicNames = ["1.2.3.4", "a.0x1f", "a.0x", ".example", "example.", "a..example", "-a.example", "a_b.example"];

    /// <summary>RFC 9180 test vectors for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256: the first two messages of one context.</summary>
    [Theory]
    [InlineData(1,
        "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
        "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84")]
    [InlineData(2,
        "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11",
        "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c",
        "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a",
        "2c43aff25343fdbff864506f0818b9d87df84ea01b1a2144d23b4d40c26bf655fdf197fe40297a8aebeed5cc2d")]
    [InlineData(3,
        "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
        "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c")]
    public void HpkeMatchesTheRfcVectors(int aead, string ephemeralKey, string recipientKey, string encapsulatedKey, string first, string second)
    {
        var hpke = HpkeSender.Setup(Convert.FromHexString(recipientKey), "Ode on a Grecian Urn"u8, (ushort)aead, Convert.FromHexString(ephemeralKey));
        var plaintext = "Beauty is truth, truth beauty"u8.ToArray();

        Assert.Equal(encapsulatedKey, Convert.ToHexStringLower(hpke.EncapsulatedKey));
        Assert.Equal(first, Convert.ToHexStringLower(hpke.Seal("Count-0"u8.ToArray(), plaintext)));
        Assert.Equal(second, Convert.ToHexStringLower(hpke.Seal("Count-1"u8.ToArray(), plaintext)));
    }

    /// <summary>Published by crypto.cloudflare.com and tls-ech.dev in December 2026.</summary>
    [Theory]
    [InlineData("AEX+DQBBTgAgACD7w10Q7SOx7dBUWEEHP18zKJeGjmArughlPQT7CtmzTQAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=", 0x4E, "cloudflare-ech.com", 0)]
    [InlineData("AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA", 0x2B, "public.tls-ech.dev", 64)]
    public void PublishedConfigsAreRead(string list, int configId, string publicName, int maximumNameLength)
    {
        var config = EchConfig.Select(Convert.FromBase64String(list));

        Assert.NotNull(config);
        Assert.Equal(configId, config.ConfigId);
        Assert.Equal(publicName, config.PublicName);
        Assert.Equal(maximumNameLength, config.MaximumNameLength);
        Assert.Equal(HpkeSender.AeadAes128Gcm, config.Aead);
        Assert.Equal(Convert.FromBase64String(list)[2..], config.Raw);
    }

    [Fact]
    public void UnusableConfigsAreSkipped()
    {
        var key = new byte[32];
        byte[][] unusable =
        [
            EchKey.BuildConfig(key, "a.example", version: 0xFE0C),
            EchKey.BuildConfig(key, "a.example", kem: 0x10),
            EchKey.BuildConfig(new byte[31], "a.example"),
            EchKey.BuildConfig(key, "a.example", suites: [0, 2, 0, 1, 0, 1, 0, 9]),
            // The high bit makes an unknown extension mandatory.
            EchKey.BuildConfig(key, "a.example", extensions: [0x80, 1, 0, 0]),
            .. InvalidPublicNames.Select(name => EchKey.BuildConfig(key, name)),
        ];

        Assert.All(unusable, static config => Assert.Null(EchConfig.Select(EchKey.ListOf(config))));

        var usable = EchKey.BuildConfig(key, "b.0xample", configId: 9, suites: [0, 1, 0, 9, 0, 1, 0, 3, 0, 1, 0, 1], extensions: [0x7F, 1, 0, 1, 5]);
        var selected = EchConfig.Select(EchKey.ListOf([.. unusable, usable, EchKey.BuildConfig(key, "c.example")]));
        Assert.Equal((9, HpkeSender.AeadChaCha20Poly1305), (selected!.ConfigId, selected.Aead));
    }

    [Fact]
    public void MalformedConfigListsAreRefused()
    {
        var list = new EchKey("a.example").ConfigList;

        for (var length = 0; length < list.Length; length++)
        {
            Assert.Throws<FormatException>(() => EchConfig.Select(list.AsSpan(0, length)));
        }

        Assert.Throws<FormatException>(() => EchConfig.Select([.. list, 0]));
        Assert.Throws<FormatException>(() => EchConfig.Select([0, 0]));
        // Behind a usable config too.
        Assert.Throws<FormatException>(() => EchConfig.Select(Wire.Vector16([.. list[2..], 0xFE, 0x0D, 0, 1, 0])));
    }

    [Theory]
    [InlineData("a.example")]
    [InlineData("a-rather-longer-name.with.several.labels.example")]
    public void QueriesArePaddedToHideTheName(string name)
    {
        var query = HttpsRecord.Query(name);

        Assert.Equal(128, query.Length);
        Assert.Equal([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1], query[..12]);
        Assert.Equal(name, string.Join('.', Labels(query.AsSpan(12))));
    }

    [Fact]
    public void EchIsReadFromThePreferredRecordForTheHostItself()
    {
        byte[] list = [1, 2, 3];
        var answer = Answer(
            Record(300, 3, [], Parameter(5, [9])),
            Record(120, 2, [], Parameter(1, [2, .. "h2"u8]), Parameter(5, list)),
            // Ignored: an alias, another host, another port, a mandatory parameter from the future.
            Record(300, 0, [1, (byte)'x', 0]),
            Record(300, 1, [1, (byte)'x', 0], Parameter(5, [8])),
            Record(300, 1, [], Parameter(3, [0x20, 0xFB]), Parameter(5, [8])),
            Record(300, 1, [], Parameter(0, [0, 99]), Parameter(5, [8]), Parameter(99, [])));

        var (configList, lifetime) = HttpsRecord.ReadEchConfigList(answer, 443);

        Assert.Equal(list, configList);
        Assert.Equal(TimeSpan.FromSeconds(120), lifetime);
    }

    [Fact]
    public void BrokenAnswersAreErrorsRatherThanNoEch()
    {
        var answer = Answer(Record(300, 1, [], Parameter(5, [1, 2, 3])));

        for (var length = 0; length < answer.Length; length++)
        {
            Assert.Throws<FormatException>(() => HttpsRecord.ReadEchConfigList(answer.AsSpan(0, length), 443));
        }

        answer[3] = 2;
        Assert.Throws<EncryptedClientHelloException>(() => HttpsRecord.ReadEchConfigList(answer, 443));

        // A name that points at itself.
        byte[] loop = [0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 65, 0, 1];
        Assert.Throws<FormatException>(() => HttpsRecord.ReadEchConfigList(loop, 443));
    }

    [Fact]
    public async Task ResolverAnswersAreCachedPerHostAndPort()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var resolver = new Resolver(static () => Answer(Record(300, 1, [], Parameter(5, [1, 2, 3]))));
        using var client = new HttpClient(resolver);
        using var provider = new DnsOverHttpsEchConfigProvider(new Uri("https://dns.example/dns-query"), client);

        Assert.Equal([1, 2, 3], (await provider.GetConfigListAsync("a.example", 443, cancellationToken)).ToArray());
        Assert.Equal([1, 2, 3], (await provider.GetConfigListAsync("A.example.", 443, cancellationToken)).ToArray());
        await provider.GetConfigListAsync("a.example", 8443, cancellationToken);
        Assert.True((await provider.GetConfigListAsync("dns.example", 443, cancellationToken)).IsEmpty);

        Assert.Equal(["a.example", "_8443._https.a.example"], resolver.Names);
    }

    [Fact]
    public async Task ExpiredAnswersAndFailuresAreNotCached()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var resolver = new Resolver(static () => Answer(Record(0, 1, [], Parameter(5, [1]))));
        using var client = new HttpClient(resolver);
        using var provider = new DnsOverHttpsEchConfigProvider(new Uri("https://dns.example/dns-query"), client);

        await provider.GetConfigListAsync("a.example", 443, cancellationToken);
        await provider.GetConfigListAsync("a.example", 443, cancellationToken);
        Assert.Equal(2, resolver.Names.Count);

        resolver.Status = HttpStatusCode.BadGateway;
        await Assert.ThrowsAsync<HttpRequestException>(() => provider.GetConfigListAsync("a.example", 443, cancellationToken).AsTask());
    }

    private static byte[] Answer(params byte[][] records) =>
    [
        0, 0, 0x81, 0x80, 0, 1, 0, (byte)records.Length, 0, 0, 0, 0,
        1, (byte)'a', 7, .. "example"u8, 0, 0, 65, 0, 1,
        .. records.SelectMany(static record => record),
    ];

    // The owner is a pointer to the question's name.
    private static byte[] Record(int timeToLive, byte priority, byte[] target, params byte[][] parameters) =>
    [
        0xC0, 12, 0, 65, 0, 1, 0, 0, (byte)(timeToLive >> 8), (byte)timeToLive,
        .. Wire.Vector16([0, priority, .. target.Length == 0 ? [0] : target, .. parameters.SelectMany(static parameter => parameter)]),
    ];

    private static byte[] Parameter(ushort key, byte[] value) => Wire.Extension(key, value);

    private static List<string> Labels(ReadOnlySpan<byte> name)
    {
        var labels = new List<string>();
        for (; name[0] != 0; name = name[(1 + name[0])..])
        {
            labels.Add(Encoding.ASCII.GetString(name.Slice(1, name[0])));
        }

        return labels;
    }

    private sealed class Resolver(Func<byte[]> answer) : HttpMessageHandler
    {
        public List<string> Names { get; } = [];

        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var query = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Assert.Equal("application/dns-message", request.Content.Headers.ContentType!.MediaType);
            Names.Add(string.Join('.', Labels(query.AsSpan(12))));
            return new HttpResponseMessage(Status) { Content = new ByteArrayContent(answer()) };
        }
    }
}
