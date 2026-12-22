namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>Microsoft Edge 159.0.4402.55 on GitHub Actions win25-vs2026 (image 20261207.335.1).
    /// <para>Captured 2026-12-14 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d1516h2_8daaf6152771_806a8c22fdea</c> (JA3 changes per connection: extension shuffle); Akamai <c>1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 4 TLS connection(s); Navigate over HTTP/2 (1), Fetch over HTTP/2 (2), WebSocket over HTTP/1.1 (3), Navigate over HTTP/1.1 (1), Fetch over HTTP/1.1 (1).</item>
    /// </list>
    /// <para>HTTP/3 from Microsoft Edge 159.0.4402.72 on Windows 11, captured 2026-12-22 on loopback and decrypted with its key log: 10
    /// connections. Not reproduced: 0-RTT, and the initial RTT (parameter 0x3127) sent to servers Edge connected to before.</para>
    /// </summary>
    public static ClientProfile Edge159Windows { get; } = new(
        Identity: new ProfileIdentity("edge_159_windows", ClientPlatform.Windows, "Edge", "159"),
        Tls: new TlsProfile(
            CipherSuites: [4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53],
            Extensions:
            [
                new GreaseExtension(),
                new CompressCertificateExtension([2]),
                new RenegotiationInfoExtension(),
                new SignatureAlgorithmsExtension([0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]),
                new ExtendedMasterSecretExtension(),
                new EcPointFormatsExtension([0]),
                new StatusRequestExtension(),
                new PskKeyExchangeModesExtension([1]),
                new SessionTicketExtension(),
                new ServerNameExtension(),
                new AlpnExtension(["h2", "http/1.1"]),
                new EncryptedClientHelloGreaseExtension(),
                new ApplicationSettingsExtension(["h2"], Codepoint: 17613),
                new SignedCertificateTimestampExtension(),
                new SupportedGroupsExtension([0x11EC, 29, 23, 24]),
                new KeyShareExtension([0x11EC, 29]),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new GreaseExtension(new byte[] { 0 }),
            ],
            Shuffle: ExtensionShufflePolicy.Chrome,
            Grease: GreasePlacement.CipherSuites | GreasePlacement.SupportedGroups | GreasePlacement.KeyShare | GreasePlacement.SupportedVersions | GreasePlacement.SignatureAlgorithms),
        Http2: new Http2Profile(
            Preface:
            [
                new Http2SettingsFrame([new Http2Setting(1, 65536), new Http2Setting(2, 0), new Http2Setting(4, 6291456), new Http2Setting(6, 262144)]),
                new Http2WindowUpdateFrame(15663105),
            ],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            HeadersPriority: new Http2HeadersPriority(0, 219, true),
            HeadersPriorityOverrides: new Dictionary<RequestKind, Http2HeadersPriority>
            {
                [RequestKind.Navigate] = new Http2HeadersPriority(0, 255, true),
            },
            FirstStreamId: 1,
            Hpack: new HpackProfile(SplitCookies: true),
            FlowControl: Http2FlowControl.Chromium),
        Headers: new HeaderProfile(
            HeaderOrder:
            [
                "Host", "Connection", "Content-Length", "sec-ch-ua-platform", "User-Agent", "sec-ch-ua", "Content-Type",
                "sec-ch-ua-mobile", "Accept", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
                "Accept-Language", "Cookie", "Priority",
            ],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>
            {
                [RequestKind.Navigate] =
                [
                    "Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "User-Agent",
                    "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Accept-Encoding", "Accept-Language",
                    "Cookie", "Priority",
                ],
            },
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["sec-ch-ua-platform"] = "\"Windows\"",
                ["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
                ["sec-ch-ua"] = "\"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"",
                ["sec-ch-ua-mobile"] = "?0",
                ["Accept"] = "*/*",
                ["Sec-Fetch-Site"] = "same-origin",
                ["Sec-Fetch-Mode"] = "cors",
                ["Sec-Fetch-Dest"] = "empty",
                ["Accept-Encoding"] = "gzip, deflate, br, zstd",
                ["Accept-Language"] = "en-US,en;q=0.9",
                ["Priority"] = "u=1, i",
                ["Connection"] = "keep-alive",
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: new Dictionary<RequestKind, IReadOnlyDictionary<string, string>>
            {
                [RequestKind.Navigate] = new Dictionary<string, string>
                {
                    ["sec-ch-ua"] = "\"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"",
                    ["sec-ch-ua-mobile"] = "?0",
                    ["sec-ch-ua-platform"] = "\"Windows\"",
                    ["Upgrade-Insecure-Requests"] = "1",
                    ["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
                    ["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                    ["Sec-Fetch-Site"] = "none",
                    ["Sec-Fetch-Mode"] = "navigate",
                    ["Sec-Fetch-User"] = "?1",
                    ["Sec-Fetch-Dest"] = "document",
                    ["Accept-Encoding"] = "gzip, deflate, br, zstd",
                    ["Accept-Language"] = "en-US,en;q=0.9",
                    ["Priority"] = "u=0, i",
                    ["Connection"] = "keep-alive",
                },
                [RequestKind.WebSocket] = new Dictionary<string, string>
                {
                    ["Pragma"] = "no-cache",
                    ["Cache-Control"] = "no-cache",
                    ["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
                    ["Accept-Encoding"] = "gzip, deflate, br, zstd",
                    ["Accept-Language"] = "en-US,en;q=0.9",
                },
            },
            Http2OnlyHeaders: ["Priority"]),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder:
            [
                "Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin", "Sec-WebSocket-Version",
                "Accept-Encoding", "Accept-Language", "Cookie", "Sec-WebSocket-Key", "Sec-WebSocket-Extensions",
            ],
            PerMessageDeflateOffer: "permessage-deflate; client_max_window_bits",
            Alpn: ["http/1.1"],
            Http2: WebSocketHttp2Profile.Chromium))
    {
        Http3 = new Http3Profile(
            Tls: new TlsProfile(
                CipherSuites: [4865, 4866, 4867],
                Extensions:
                [
                    new ServerNameExtension(),
                    new SupportedGroupsExtension([0x11EC, 29, 23, 24]),
                    new SignatureAlgorithmsExtension([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]),
                    new AlpnExtension(["h3"]),
                    new CompressCertificateExtension([2]),
                    new SupportedVersionsExtension([0x0304]),
                    new PskKeyExchangeModesExtension([1]),
                    new KeyShareExtension([0x11EC, 29]),
                    new QuicTransportParametersExtension(),
                    new ApplicationSettingsExtension(["h3"], Codepoint: 17613),
                    new EncryptedClientHelloGreaseExtension(),
                ],
                Shuffle: ExtensionShufflePolicy.Chrome,
                Grease: GreasePlacement.None),
            Quic: new QuicProfile(
                TransportParameters:
                [
                    new QuicIntegerParameter(0x01, 30000),
                    new QuicIntegerParameter(0x03, 1472),
                    new QuicIntegerParameter(0x04, 15728640),
                    new QuicIntegerParameter(0x05, 6291456),
                    new QuicIntegerParameter(0x06, 6291456),
                    new QuicIntegerParameter(0x07, 6291456),
                    new QuicIntegerParameter(0x08, 100),
                    new QuicIntegerParameter(0x09, 103),
                    new QuicInitialSourceConnectionIdParameter(),
                    new QuicVersionInformationParameter([1, 0x0A0A0A0A], Shuffle: true),
                    new QuicIntegerParameter(0x20, 65536),
                    new QuicRawParameter(0x3128, "ORIG"u8.ToArray()),
                    new QuicGreaseParameter(),
                ],
                InitialPacket: new QuicInitialPacket(1250, QuicCryptoLayout.ChromiumChaos, PacketNumberLengths: [1, 2]),
                ShuffleTransportParameters: true,
                FirstPacketNumber: 1,
                SharePacketNumbers: true,
                OmitLastStreamLength: true,
                InitialRoundTripMilliseconds: 100,
                SkipPacketNumberOnProbe: true),
            Settings: [new Http3Setting(1, 65536), new Http3Setting(6, 262144), new Http3Setting(7, 100), new Http3Setting(0x33, 1), Http3Setting.Grease],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            Streams: [Http3StreamType.Control],
            SplitCookies: true,
            GreaseFrame: new Http3GreaseFrame(),
            SendPriorityUpdates: true),
    };
}
