using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Chameleon.Net.Fingerprints;
using Chameleon.Net.Http;
using Chameleon.Net.Inspector.Analysis;
using Chameleon.Net.Profiles;
using Chameleon.Net.Profiles.Json;
using Chameleon.Net.Tests.Support;

namespace Chameleon.Net.Tests.Profiles;

public sealed class JsonProfileSerializerTests
{
    private static readonly Dictionary<string, ClientProfile> Profiles = KnownClients.BuiltIn().ToDictionary(static p => p.Identity.Name);

    /// <summary>What no built-in profile has.</summary>
    private static readonly ClientProfile Everything = new(
        new ProfileIdentity("everything_1", ClientPlatform.IOS, "Everything", "1.0"),
        new TlsProfile(
            [0x1301, 0x00FF],
            [
                new GreaseExtension(),
                new ServerNameExtension(),
                new StatusRequestExtension(),
                new SupportedGroupsExtension([0x11EC, 29]),
                new EcPointFormatsExtension([0, 1]),
                new SignatureAlgorithmsExtension([0x0403]),
                new AlpnExtension(["h2", "http/1.1"]),
                new SignedCertificateTimestampExtension(),
                new ExtendedMasterSecretExtension(),
                new CompressCertificateExtension([2, 1]),
                new RecordSizeLimitExtension(0x4001),
                new DelegatedCredentialsExtension([0x0403, 0x0503]),
                new SessionTicketExtension(),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new PskKeyExchangeModesExtension([1]),
                new KeyShareExtension([29]),
                new ApplicationSettingsExtension(["h2"]),
                new ApplicationSettingsExtension(["h2"], Codepoint: 17613),
                new EncryptedClientHelloGreaseExtension([1, 3], [240]),
                new RenegotiationInfoExtension(),
                new RawExtension(0xABCD, new byte[] { 0, 1, 254, 255 }),
                new RawExtension(0xABCE, default),
                new GreaseExtension(new byte[] { 0 }),
                new PaddingExtension(512),
            ],
            ExtensionShufflePolicy.Chrome,
            GreasePlacement.KeyShare | GreasePlacement.SignatureAlgorithms),
        new Http2Profile(
            [
                new Http2SettingsFrame([new Http2Setting(4, 131072), new Http2Setting(1, 65536), new Http2Setting(0x1A2A, uint.MaxValue)]),
                new Http2WindowUpdateFrame(12517377),
                new Http2PriorityFrame(3, 0, 200, false),
                new Http2PriorityFrame(5, 3, 0, true),
            ],
            [PseudoHeader.Path, PseudoHeader.Scheme, PseudoHeader.Authority, PseudoHeader.Method],
            new Http2HeadersPriority(5, 41, false),
            new Dictionary<RequestKind, Http2HeadersPriority> { [RequestKind.Xhr] = new(3, 1, true), [RequestKind.Navigate] = new(0, 255, true) },
            FirstStreamId: 7,
            new HpackProfile(SplitCookies: true, HpackIndexing.Go),
            Http2FlowControl.Nghttp2,
            ParallelConnects: true),
        new HeaderProfile(
            ["Host", HeaderProfile.CallerHeaders, "Accept"],
            new Dictionary<RequestKind, IReadOnlyList<string>> { [RequestKind.WebSocket] = ["Host"], [RequestKind.Fetch] = [] },
            HeaderCasing.TitleCase,
            new Dictionary<string, string> { ["X-Text"] = "\"é\" <b> \\ 😀", ["Accept"] = "" },
            HeaderOrderMode.CallerFirst,
            new Dictionary<RequestKind, IReadOnlyDictionary<string, string>> { [RequestKind.Navigate] = new Dictionary<string, string> { ["B"] = "1", ["A"] = "2" } },
            ["Priority"],
            new HeaderProfile(["User-Agent"], new Dictionary<RequestKind, IReadOnlyList<string>>(), HeaderCasing.LowerCase, new Dictionary<string, string>()))
        {
            ClientHints = new Dictionary<string, string> { ["Sec-CH-UA-Model"] = "\"\"", ["Sec-CH-UA-Arch"] = "\"arm\"" },
        },
        new WebSocketProfile(["Upgrade", "Host"], null, Alpn: [], new WebSocketHttp2Profile(["Origin", HeaderProfile.CallerHeaders], new Http2HeadersPriority(1, 2, true))),
        new TransportProfile(65535, 64, 1460, [TcpOptionKind.MaximumSegmentSize, TcpOptionKind.NoOperation, TcpOptionKind.WindowScale]))
    {
        Http3 = new Http3Profile(
            new TlsProfile([0x1303], [new AlpnExtension(["h3"]), new QuicTransportParametersExtension()], ExtensionShufflePolicy.None, GreasePlacement.None),
            new QuicProfile(
                [
                    new QuicInitialSourceConnectionIdParameter(),
                    new QuicIntegerParameter(0x3FFFFFFFFFFFFFFF, 0x3FFFFFFFFFFFFFFF),
                    new QuicRawParameter(0x3128, new byte[] { 0, 0xFF }),
                    new QuicRawParameter(0x2AB2),
                    new QuicVersionInformationParameter([0x0A0A0A0A, 1], Shuffle: true),
                    new QuicGreaseParameter(1, 2),
                    new QuicGreaseParameter(),
                ],
                new QuicInitialPacket(1357, QuicCryptoLayout.ChromiumChaos, [1, 4]),
                ShuffleTransportParameters: true,
                SourceConnectionIdLength: 3,
                MinimumDestinationConnectionIdLength: 9,
                MaximumDestinationConnectionIdLength: 20,
                FirstPacketNumber: 7,
                MinimumPacketNumberLength: 2,
                SharePacketNumbers: true,
                OmitLastStreamLength: true,
                InitialRoundTripMilliseconds: 50,
                SkipPacketNumberOnProbe: true),
            [new Http3Setting(1, 0), Http3Setting.Grease, new Http3Setting(0x33, 0x3FFFFFFFFFFFFFFF)],
            [PseudoHeader.Path, PseudoHeader.Scheme, PseudoHeader.Authority, PseudoHeader.Method],
            [Http3StreamType.QpackDecoder, Http3StreamType.Control, Http3StreamType.QpackEncoder],
            SplitCookies: true,
            new Http3GreaseFrame(4, 5),
            SendPriorityUpdates: true),
    };

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    public static TheoryData<string> ProfileNames => new(Profiles.Keys);

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public async Task BuiltInProfilesRoundTripWithTheirFingerprints(string name)
    {
        var original = Profiles[name];

        var text = Write(original);
        var read = Read(text);

        ProfileAssert.Equal(original, read);
        Assert.Equal(text, Write(read));
        Assert.Equal(await Ja4Async(original), await Ja4Async(read));
        Assert.Equal(AkamaiFingerprint.Compute(original.Http2), AkamaiFingerprint.Compute(read.Http2));
        foreach (var kind in Enum.GetValues<RequestKind>())
        {
            Assert.Equal(Headers(original, kind, http2: true), Headers(read, kind, http2: true));
            Assert.Equal(Headers(original, kind, http2: false), Headers(read, kind, http2: false));
        }
    }

    [Fact]
    public void EverythingAProfileCanSayRoundTrips()
    {
        var covered = Everything.Tls.Extensions.Select(static e => e.GetType()).Concat(Everything.Http2.Preface.Select(static f => f.GetType()))
            .Concat(Everything.Http3!.Tls.Extensions.Select(static e => e.GetType())).Concat(Everything.Http3.Quic.TransportParameters.Select(static p => p.GetType())).ToHashSet();
        Assert.Empty(typeof(ClientProfile).Assembly.GetTypes()
            .Where(static t => t.IsSubclassOf(typeof(TlsExtension)) || t.IsSubclassOf(typeof(Http2PrefaceFrame)) || t.IsSubclassOf(typeof(QuicTransportParameter)))
            .Except(covered));

        ProfileAssert.Equal(Everything, Read(Write(Everything)));
    }

    /// <summary>A member added to a profile record without its counterpart in the file format would be dropped silently.</summary>
    [Fact]
    public void TheFormatHasEveryMemberOfTheProfile()
    {
        (Type Profile, Type Json)[] pairs =
        [
            (typeof(ClientProfile), typeof(ClientProfileJson)), (typeof(ProfileIdentity), typeof(ProfileIdentityJson)),
            (typeof(TlsProfile), typeof(TlsProfileJson)), (typeof(Http2Profile), typeof(Http2ProfileJson)),
            (typeof(Http2Setting), typeof(Http2SettingJson)), (typeof(Http2HeadersPriority), typeof(Http2HeadersPriorityJson)),
            (typeof(HpackProfile), typeof(HpackProfileJson)), (typeof(HeaderProfile), typeof(HeaderProfileJson)),
            (typeof(WebSocketProfile), typeof(WebSocketProfileJson)), (typeof(TransportProfile), typeof(TransportProfileJson)),
            (typeof(SupportedGroupsExtension), typeof(SupportedGroupsJson)), (typeof(EcPointFormatsExtension), typeof(EcPointFormatsJson)),
            (typeof(SignatureAlgorithmsExtension), typeof(SignatureAlgorithmsJson)), (typeof(AlpnExtension), typeof(AlpnJson)),
            (typeof(PaddingExtension), typeof(PaddingJson)), (typeof(CompressCertificateExtension), typeof(CompressCertificateJson)),
            (typeof(RecordSizeLimitExtension), typeof(RecordSizeLimitJson)), (typeof(DelegatedCredentialsExtension), typeof(DelegatedCredentialsJson)),
            (typeof(SupportedVersionsExtension), typeof(SupportedVersionsJson)), (typeof(PskKeyExchangeModesExtension), typeof(PskKeyExchangeModesJson)),
            (typeof(KeyShareExtension), typeof(KeyShareJson)), (typeof(ApplicationSettingsExtension), typeof(ApplicationSettingsJson)),
            (typeof(EncryptedClientHelloGreaseExtension), typeof(EncryptedClientHelloGreaseJson)), (typeof(GreaseExtension), typeof(GreaseJson)),
            (typeof(ServerNameExtension), typeof(ServerNameJson)), (typeof(StatusRequestExtension), typeof(StatusRequestJson)),
            (typeof(SignedCertificateTimestampExtension), typeof(SignedCertificateTimestampJson)),
            (typeof(ExtendedMasterSecretExtension), typeof(ExtendedMasterSecretJson)), (typeof(SessionTicketExtension), typeof(SessionTicketJson)),
            (typeof(RenegotiationInfoExtension), typeof(RenegotiationInfoJson)),
            (typeof(Http2SettingsFrame), typeof(Http2SettingsFrameJson)), (typeof(Http2WindowUpdateFrame), typeof(Http2WindowUpdateFrameJson)),
            (typeof(Http2PriorityFrame), typeof(Http2PriorityFrameJson)),
            (typeof(WebSocketHttp2Profile), typeof(WebSocketHttp2ProfileJson)), (typeof(Http3Profile), typeof(Http3ProfileJson)),
            (typeof(Http3Setting), typeof(Http3SettingJson)), (typeof(Http3GreaseFrame), typeof(Http3GreaseFrameJson)),
            (typeof(QuicProfile), typeof(QuicProfileJson)), (typeof(QuicInitialPacket), typeof(QuicInitialPacketJson)),
            (typeof(QuicIntegerParameter), typeof(QuicIntegerParameterJson)), (typeof(QuicRawParameter), typeof(QuicRawParameterJson)),
            (typeof(QuicInitialSourceConnectionIdParameter), typeof(QuicInitialSourceConnectionIdJson)),
            (typeof(QuicVersionInformationParameter), typeof(QuicVersionInformationJson)), (typeof(QuicGreaseParameter), typeof(QuicGreaseParameterJson)),
            (typeof(QuicTransportParametersExtension), typeof(QuicTransportParametersJson)),
        ];

        foreach (var (profile, json) in pairs)
        {
            // Settable ones: the others are computed from them. An extension's Type is in its name.
            var expected = profile.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(static p => p.SetMethod is not null && p.Name != "Type").Select(static p => p.Name);
            var actual = json.GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(static p => p.Name);
            Assert.True(!expected.Except(actual).Any(), $"{json.Name} lacks {string.Join(", ", expected.Except(actual))} of {profile.Name}: a file would lose it.");
        }

        var paired = pairs.Select(static p => p.Profile).Append(typeof(RawExtension));
        Assert.Empty(typeof(ClientProfile).Assembly.GetExportedTypes()
            .Where(static t => t.Namespace == "Chameleon.Net.Profiles" && t is { IsAbstract: false, IsEnum: false, IsInterface: false }
                && t.GetMethod("PrintMembers", BindingFlags.NonPublic | BindingFlags.Instance) is not null)
            .Except(paired));
    }

    /// <summary>The format as files in use have it: this must keep reading, and to the same profile.</summary>
    [Fact]
    public void AFileOfVersion1KeepsItsMeaning()
    {
        var profile = Read("""
            {
              // Comments and trailing commas are fine in a hand-written file.
              "schemaVersion": 1,
              "notes": ["for people"],
              "identity": { "name": "my_client", "platform": "macOS", "clientFamily": "Mine", "version": "2" },
              "tls": {
                "cipherSuites": ["0x1301", 4866],
                "extensions": [
                  { "type": "grease" },
                  { "type": "server_name" },
                  { "groups": ["0x11EC", "0x001D"], "type": "supported_groups" },
                  { "type": "key_share", "groups": [29] },
                  { "type": "application_settings", "protocols": ["h2"], "codepoint": 17613 },
                  { "type": "raw", "codepoint": 51764, "body": "00B8ff" },
                ],
                "shuffle": "chrome",
                "grease": ["cipherSuites", "supportedVersions"]
              },
              "http2": {
                "preface": [
                  { "type": "settings", "settings": [{ "id": 1, "value": 65536 }] },
                  { "type": "window_update", "increment": 15663105 },
                  { "type": "priority", "streamId": 3, "dependencyStreamId": 0, "weight": 200, "exclusive": false }
                ],
                "pseudoHeaderOrder": ["method", "authority", "scheme", "path"],
                "headersPriorityOverrides": { "navigate": { "dependencyStreamId": 0, "weight": 255, "exclusive": true } },
                "hpack": { "indexing": "nghttp2" },
                "flowControl": "okHttp"
              },
              "headers": {
                "headerOrder": ["Host", "*"],
                "overrides": { "webSocket": ["Host"] },
                "http1Casing": "asSpecified",
                "defaultHeaders": { "User-Agent": "mine/2" },
                "orderMode": "callerFirst"
              },
              "webSocket": { "handshakeHeaderOrder": ["Host"], "alpn": [] },
              "transport": { "ttl": 64, "optionOrder": ["maximumSegmentSize", "sackPermitted"] }
            }
            """);

        ProfileAssert.Equal(
            new ClientProfile(
                new ProfileIdentity("my_client", ClientPlatform.MacOS, "Mine", "2"),
                new TlsProfile(
                    [0x1301, 0x1302],
                    [
                        new GreaseExtension(), new ServerNameExtension(), new SupportedGroupsExtension([0x11EC, 29]), new KeyShareExtension([29]),
                        new ApplicationSettingsExtension(["h2"], 17613), new RawExtension(51764, new byte[] { 0, 0xB8, 0xFF }),
                    ],
                    ExtensionShufflePolicy.Chrome,
                    GreasePlacement.CipherSuites | GreasePlacement.SupportedVersions),
                new Http2Profile(
                    [new Http2SettingsFrame([new Http2Setting(1, 65536)]), new Http2WindowUpdateFrame(15663105), new Http2PriorityFrame(3, 0, 200, false)],
                    [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
                    HeadersPriority: null,
                    new Dictionary<RequestKind, Http2HeadersPriority> { [RequestKind.Navigate] = new(0, 255, true) },
                    Hpack: new HpackProfile(Indexing: HpackIndexing.Nghttp2),
                    FlowControl: Http2FlowControl.OkHttp),
                new HeaderProfile(["Host", "*"], new Dictionary<RequestKind, IReadOnlyList<string>> { [RequestKind.WebSocket] = ["Host"] }, HeaderCasing.AsSpecified,
                    new Dictionary<string, string> { ["User-Agent"] = "mine/2" }, HeaderOrderMode.CallerFirst),
                new WebSocketProfile(["Host"], null, []),
                new TransportProfile(null, 64, null, [TcpOptionKind.MaximumSegmentSize, TcpOptionKind.SackPermitted])),
            profile);
    }

    /// <param name="path">Of the JSON to replace, dot-separated.</param>
    /// <param name="value">The replacement, or null to remove it.</param>
    [Theory]
    [InlineData("schemaVersion", null, "$.schemaVersion is missing")]
    [InlineData("schemaVersion", "2", "$.schemaVersion is 2, and this version of Chameleon.Net reads 1")]
    [InlineData("schemaVersion", "\"1\"", "$.schemaVersion is \"1\"")]
    [InlineData("quic", "{}", "'quic'")]
    [InlineData("identity.name", "\" \"", "$.identity.name is empty")]
    [InlineData("identity.name", "null", "$.identity.name")]
    [InlineData("identity.platform", "\"amiga\"", "$.identity.platform: 'amiga' is not known: one of unknown, windows, macOS")]
    [InlineData("identity.platform", "\"Windows\"", "$.identity.platform: 'Windows' is not known")]
    [InlineData("identity.platform", "1", "$.identity.platform: Expected a string")]
    [InlineData("tls", null, "'tls'")]
    [InlineData("tls.shuffle", null, "'shuffle'")]
    [InlineData("tls.cipherSuites", "[]", "$.tls.cipherSuites is empty")]
    [InlineData("tls.cipherSuites.1", "65536", "$.tls.cipherSuites[1]: Expected a value")]
    [InlineData("tls.cipherSuites.1", "\"0x\"", "$.tls.cipherSuites[1]: Expected a value")]
    [InlineData("tls.cipherSuites.1", "\"TLS_AES\"", "$.tls.cipherSuites[1]: Expected a value")]
    [InlineData("tls.grease.0", "\"cipherSuites, keyShare\"", "$.tls.grease[0]: 'cipherSuites, keyShare' is not known")]
    [InlineData("tls.extensions.1", "null", "$.tls.extensions[1] is null")]
    [InlineData("tls.extensions.1", "{}", "$.tls.extensions[1].type is missing")]
    [InlineData("tls.extensions.1", "{\"type\":\"future\"}", "$.tls.extensions[1]")]
    [InlineData("tls.extensions.1", "{\"$type\":\"System.IO.FileInfo\"}", "$.tls.extensions[1].type is missing")]
    [InlineData("tls.extensions.1", "{\"type\":\"server_name\",\"host\":\"a\"}", "'host'")]
    [InlineData("tls.extensions.1", "{\"type\":\"session_ticket\"}", "repeats extension 35")]
    [InlineData("tls.extensions.1", "{\"type\":\"application_settings\",\"protocols\":[\"h2\"]}", "'codepoint'")]
    [InlineData("tls.extensions.1", "{\"type\":\"raw\",\"codepoint\":9,\"body\":\"0\"}", "$.tls.extensions[1].body: Expected bytes")]
    [InlineData("tls.extensions.1", "{\"type\":\"raw\",\"codepoint\":9,\"body\":[0]}", "$.tls.extensions[1].body: Expected bytes")]
    [InlineData("tls.extensions.1", "{\"type\":\"padding\",\"targetClientHelloLength\":-1}", "$.tls.extensions[1].targetClientHelloLength must be")]
    [InlineData("tls.extensions.6", "{\"type\":\"key_share\",\"groups\":[29,\"0x9999\"]}", "$.tls.extensions[6].groups[1] is not in supported_groups")]
    [InlineData("tls.extensions.17.protocols.0", "\"\"", "$.tls.extensions[17].protocols[0] must be")]
    [InlineData("tls.extensions.17.protocols.0", "null", "$.tls.extensions[17].protocols[0] must be")]
    [InlineData("http2.preface.0", "{\"type\":\"ping\"}", "$.http2.preface[0]")]
    [InlineData("http2.preface.0.settings.0.value", "4294967296", "$.http2.preface[0].settings[0].value")]
    [InlineData("http2.preface.0.settings.1.value", "2", "$.http2.preface[0].settings[1].value must be 0 or 1")]
    [InlineData("http2.preface.1.increment", "2147483647", "$.http2.preface[1].increment must be")]
    [InlineData("http2.pseudoHeaderOrder.0", "\"path\"", "$.http2.pseudoHeaderOrder must list")]
    [InlineData("http2.firstStreamId", "2", "$.http2.firstStreamId must be odd")]
    [InlineData("http2.headersPriority.weight", "256", "$.http2.headersPriority.weight")]
    [InlineData("headers.headerOrder.0", "\"Bad Name\"", "$.headers.headerOrder[0] is not a valid header name")]
    [InlineData("headers.overrides.navigation", "[]", "'navigation' is not known")]
    [InlineData("headers.overrides.navigate.0", "null", "$.headers.overrides.navigate[0] is not")]
    [InlineData("headers.overrides.navigate", "null", "$.headers.overrides.navigate is null")]
    [InlineData("headers.defaultHeaders.Accept", "\"a\\r\\nX: b\"", "$.headers.defaultHeaders['Accept'] contains CR")]
    [InlineData("headers.defaultHeaders.Accept", "null", "$.headers.defaultHeaders['Accept'] is null")]
    [InlineData("headers.defaultHeaders.accept", "\"a\"", "$.headers.defaultHeaders['accept'] is already there")]
    [InlineData("webSocket.perMessageDeflateOffer", "\"a\\n\"", "$.webSocket.perMessageDeflateOffer contains CR")]
    [InlineData("transport", "{\"ttl\":0}", "$.transport.ttl must be")]
    [InlineData("transport", "{\"optionOrder\":[\"window\"]}", "$.transport.optionOrder[0]: 'window' is not known")]
    public void InvalidFilesAreRefusedNamingThePath(string path, string? value, string expected) =>
        IsRefused(BuiltInProfiles.Chrome159Windows, path, value, expected);

    /// <summary>Of a profile that has everything, HTTP/3 included.</summary>
    [Theory]
    [InlineData("headers.clientHints.Sec-CH-UA-Arch", "\"a\\n\"", "$.headers.clientHints['Sec-CH-UA-Arch'] contains CR")]
    [InlineData("webSocket.http2.headerOrder.0", "\"\"", "$.webSocket.http2.headerOrder[0] is not a valid header name")]
    [InlineData("tls.extensions.0", "{\"type\":\"quic_transport_parameters\"}", "$.tls.extensions[0] only belongs in $.http3.tls")]
    [InlineData("http3.tls.extensions.1", "{}", "$.http3.tls.extensions[1].type is missing")]
    [InlineData("http3.tls.extensions.1", "{\"type\":\"server_name\"}", "$.http3.tls.extensions has no quic_transport_parameters")]
    [InlineData("http3.tls.extensions.0.protocols", "[\"h2\"]", "$.http3.tls.extensions doesn't offer h3")]
    [InlineData("http3.tls.cipherSuites", "[]", "$.http3.tls.cipherSuites is empty")]
    [InlineData("http3.settings.0.id", "4", "$.http3.settings[0].id is reserved")]
    [InlineData("http3.settings.2.id", "1", "$.http3.settings[2] repeats setting 1")]
    [InlineData("http3.settings.0.value", "4611686018427387904", "$.http3.settings[0].value is too large")]
    [InlineData("http3.pseudoHeaderOrder.0", "\"method\"", "$.http3.pseudoHeaderOrder must list")]
    [InlineData("http3.streams", "[\"qpackEncoder\"]", "$.http3.streams must list control")]
    [InlineData("http3.greaseFrame.maximumLength", "3", "$.http3.greaseFrame.maximumLength must be")]
    [InlineData("http3.quic.transportParameters.0", "{\"id\":1}", "$.http3.quic.transportParameters[0].type is missing")]
    [InlineData("http3.quic.transportParameters.0", "{\"type\":\"grease\"}", "$.http3.quic.transportParameters has no initial_source_connection_id")]
    [InlineData("http3.quic.transportParameters.1.id", "15", "$.http3.quic.transportParameters[1] repeats transport parameter 15")]
    [InlineData("http3.quic.transportParameters.5.minimumLength", "-1", "$.http3.quic.transportParameters[5].minimumLength must not be negative")]
    [InlineData("http3.quic.initialPacket.datagramSize", "1199", "$.http3.quic.initialPacket.datagramSize must be")]
    [InlineData("http3.quic.initialPacket.packetNumberLengths.1", "5", "$.http3.quic.initialPacket.packetNumberLengths[1] must be")]
    [InlineData("http3.quic.maximumDestinationConnectionIdLength", "8", "$.http3.quic.maximumDestinationConnectionIdLength must be")]
    [InlineData("http3.quic.initialRoundTripMilliseconds", "0", "$.http3.quic.initialRoundTripMilliseconds must be")]
    [InlineData("http3.quic.firstPacketNumber", "-1", "$.http3.quic.firstPacketNumber must be")]
    public void InvalidOptionalPartsAreRefusedNamingThePath(string path, string? value, string expected) => IsRefused(Everything, path, value, expected);

    private static void IsRefused(ClientProfile profile, string path, string? value, string expected)
    {
        var file = JsonNode.Parse(Write(profile))!;
        var parent = file;
        var keys = path.Split('.');
        foreach (var key in keys[..^1])
        {
            parent = parent is JsonArray array ? array[int.Parse(key, null)]! : parent![key]!;
        }

        if (parent is JsonArray items)
        {
            items[int.Parse(keys[^1], null)] = JsonNode.Parse(value!);
        }
        else if (value is null)
        {
            parent.AsObject().Remove(keys[^1]);
        }
        else
        {
            parent[keys[^1]] = JsonNode.Parse(value);
        }

        var exception = Assert.Throws<JsonException>(() => Read(file.ToJsonString()));

        Assert.Contains(expected, exception.Message, StringComparison.Ordinal);
        Assert.StartsWith("$", exception.Path, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{")]
    [InlineData("{\"schemaVersion\":1,\"\\ud800\":1}")]
    [InlineData("{\"schemaVersion\":1,\"tls\":{\"extensions\":[{\"type\":\"\\ud800\"}]}}")]
    [InlineData("{\"schemaVersion\":1,\"tls\":3,\"http2\":[]}")]
    public void FilesThatAreNotProfilesAreRefused(string text) => Assert.ThrowsAny<JsonException>(() => Read(text));

    [Theory]
    [InlineData("\"*/*\"")]
    [InlineData("\"macOS\"")]
    [InlineData("\"0x1301\"")]
    public void TextThatIsNotUnicodeIsRefused(string text)
    {
        var file = Write(Profiles["chrome_159_macos"]);
        Assert.Contains(text, file, StringComparison.Ordinal);

        Assert.ThrowsAny<JsonException>(() => Read(file.Replace(text, "\"\\ud800\"", StringComparison.Ordinal)));
    }

    [Fact]
    public void RepeatedMembersAreRefused()
    {
        var text = Write(BuiltInProfiles.Chrome159Windows);

        Assert.Throws<JsonException>(() => Read(text.Replace("\"shuffle\": \"chrome\",", "\"shuffle\": \"chrome\", \"shuffle\": \"none\",", StringComparison.Ordinal)));
        Assert.Throws<JsonException>(() => Read(text.Replace("\"Accept\": \"*/*\",", "\"Accept\": \"*/*\", \"Accept\": \"a\",", StringComparison.Ordinal)));
    }

    [Fact]
    public void FilesAreBounded()
    {
        var text = Write(BuiltInProfiles.Chrome159Windows);
        Read(text.PadRight(JsonProfileSerializer.MaxLength));

        Assert.Throws<JsonException>(() => Read(text.PadRight(JsonProfileSerializer.MaxLength + 1)));
        Assert.ThrowsAny<JsonException>(() => Read("{\"schemaVersion\":1,\"x\":" + new string('[', 100_000)));
    }

    [Fact]
    public void AByteOrderMarkIsSkipped() => ProfileAssert.Equal(BuiltInProfiles.Chrome159Windows, Read("\uFEFF" + Write(BuiltInProfiles.Chrome159Windows)));

    [Fact]
    public void AProfileThatCannotBeReadBackIsNotWritten()
    {
        var chrome = BuiltInProfiles.Chrome159Windows;
        using var destination = new MemoryStream();
        var serializer = new JsonProfileSerializer();

        Assert.Throws<ArgumentException>(() => serializer.Write(chrome with { Tls = chrome.Tls with { CipherSuites = [] } }, destination));
        Assert.Throws<ArgumentException>(() => serializer.Write(chrome with { Tls = chrome.Tls with { Shuffle = (ExtensionShufflePolicy)9 } }, destination));
        Assert.Throws<NotSupportedException>(() => serializer.Write(chrome with { Tls = chrome.Tls with { Grease = (GreasePlacement)1024 } }, destination));
        Assert.Throws<NotSupportedException>(() => serializer.Write(chrome with { Tls = chrome.Tls with { Extensions = [new OtherExtension()] } }, destination));
        Assert.Equal(0, destination.Length);
    }

    private static string Write(ClientProfile profile)
    {
        using var stream = new MemoryStream();
        new JsonProfileSerializer().Write(profile, stream);
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static ClientProfile Read(string text)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(text));
        return new JsonProfileSerializer().Read(stream);
    }

    private static async Task<string> Ja4Async(ClientProfile profile) =>
        TlsFingerprinter.Compute(ClientHelloParser.Parse(await ClientHelloCapture.CaptureAsync(profile.Tls, "example.com"))).Ja4;

    /// <summary>What a POST with a cookie and a caller's header sends, in order.</summary>
    private static IEnumerable<KeyValuePair<string, string>> Headers(ClientProfile profile, RequestKind kind, bool http2)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://example.com/") { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        request.Headers.Add("X-Caller", "1");
        return RequestHeaderBuilder.Build(request, profile, kind, "a=1", http2).Headers;
    }

    private sealed record OtherExtension() : TlsExtension(1);
}
