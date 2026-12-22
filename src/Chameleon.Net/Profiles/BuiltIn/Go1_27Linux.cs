namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>Go 1.27.5 net/http on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d1312h2_f57a46bbacb6_f50d94e863eb</c>, JA3 <c>c9fc924760c6c178a913704da9d1e9b3</c>; Akamai <c>2:0;4:4194304;5:1048576;6:10485760|1073741824|0|a,m,p,s</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 2 TLS connection(s); Fetch over HTTP/2 (8), Fetch over HTTP/1.1 (6).</item>
    /// <item>Extension 50 (signature_algorithms_cert) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>The client doesn't keep the order of the headers its caller adds (it sorts or shuffles them); a profile does.</item>
    /// <item>HTTP/1.1 requests have a header profile of their own: user-agent is 'Go-http-client/1.1' there and 'Go-http-client/2.0' over HTTP/2.</item>
    /// <item>No WebSocket handshake was seen: its header order is a generic guess.</item>
    /// </list>
    /// </summary>
    public static ClientProfile Go1_27Linux { get; } = new(
        Identity: new ProfileIdentity("go_1_27_linux", ClientPlatform.Linux, "Go", "1.27"),
        Tls: new TlsProfile(
            CipherSuites: [49195, 49199, 49196, 49200, 52393, 52392, 49161, 49171, 49162, 49172, 4865, 4866, 4867],
            Extensions:
            [
                new ServerNameExtension(),
                new EcPointFormatsExtension([0]),
                new RenegotiationInfoExtension(),
                new ExtendedMasterSecretExtension(),
                new SignedCertificateTimestampExtension(),
                new StatusRequestExtension(),
                new SupportedGroupsExtension([0x11EC, 0x11EB, 0x11ED, 24, 25, 29, 23]),
                new SignatureAlgorithmsExtension([0x0904, 0x0905, 0x0906, 0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603]),
                new RawExtension(50, new byte[] { 0, 24, 8, 4, 4, 3, 8, 7, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 5, 3, 6, 3, 2, 1, 2, 3 }),
                new AlpnExtension(["h2", "http/1.1"]),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new KeyShareExtension([0x11EC, 24]),
            ],
            Shuffle: ExtensionShufflePolicy.None,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface:
            [
                new Http2SettingsFrame([new Http2Setting(2, 0), new Http2Setting(4, 4194304), new Http2Setting(5, 1048576), new Http2Setting(6, 10485760)]),
                new Http2WindowUpdateFrame(1073741824),
            ],
            PseudoHeaderOrder: [PseudoHeader.Authority, PseudoHeader.Method, PseudoHeader.Path, PseudoHeader.Scheme],
            HeadersPriority: null,
            FirstStreamId: 1,
            Hpack: new HpackProfile(SplitCookies: true, Indexing: HpackIndexing.Go),
            FlowControl: Http2FlowControl.Go,
            ParallelConnects: true),
        Headers: new HeaderProfile(
            HeaderOrder: ["Content-Type", "Cookie", "*", "Content-Length", "Accept-Encoding", "User-Agent"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["Accept-Encoding"] = "gzip",
                ["User-Agent"] = "Go-http-client/2.0",
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: null,
            Http2OnlyHeaders: null,
            Http1: new HeaderProfile(
                HeaderOrder: ["Host", "User-Agent", "Content-Length", "Content-Type", "Cookie", "*", "Accept-Encoding"],
                Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
                Http1Casing: HeaderCasing.AsSpecified,
                DefaultHeaders: new Dictionary<string, string>
                {
                    ["User-Agent"] = "Go-http-client/1.1",
                    ["Accept-Encoding"] = "gzip",
                },
                OrderMode: HeaderOrderMode.ProfileOrder,
                DefaultHeaderOverrides: null,
                Http2OnlyHeaders: null)),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder:
            [
                "Host", "Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "User-Agent",
                "Cookie",
            ],
            PerMessageDeflateOffer: null,
            Alpn: ["http/1.1"]));
}
