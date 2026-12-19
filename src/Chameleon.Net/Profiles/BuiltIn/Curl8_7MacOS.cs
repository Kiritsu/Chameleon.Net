namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>curl 8.7.1 (libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 nghttp2/1.68.1) on GitHub Actions macos26 (image 20261215.0569.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d4907h2_0d8feac7bc37_7395dae3b2f3</c>, JA3 <c>375c6162a492dfbf2795909110ce8424</c>; Akamai <c>3:100;4:10485760;2:0|1048510465|0|m,s,a,p</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 2 TLS connection(s); Fetch over HTTP/2 (8), Fetch over HTTP/1.1 (6).</item>
    /// <item>No connection WINDOW_UPDATE after 32 MB: nghttp2's flow control, whose threshold is 500 MB here.</item>
    /// <item>No WebSocket handshake was seen: its header order is a generic guess.</item>
    /// </list>
    /// </summary>
    public static ClientProfile Curl8_7MacOS { get; } = new(
        Identity: new ProfileIdentity("curl_8_7_macos", ClientPlatform.MacOS, "Curl", "8.7"),
        Tls: new TlsProfile(
            CipherSuites:
            [
                4867, 4866, 4865, 52393, 52392, 52394, 49200, 49196, 49192, 49188, 49172, 49162, 159, 107, 57, 65413, 196, 136, 129, 157,
                61, 53, 192, 132, 49199, 49195, 49191, 49187, 49171, 49161, 158, 103, 51, 190, 69, 156, 60, 47, 186, 65, 49169, 49159, 5,
                4, 49170, 49160, 22, 10, 255,
            ],
            Extensions:
            [
                new SupportedVersionsExtension([0x0304, 0x0303, 0x0302, 0x0301]),
                new KeyShareExtension([29]),
                new ServerNameExtension(),
                new EcPointFormatsExtension([0]),
                new SupportedGroupsExtension([29, 23, 24, 25]),
                new SignatureAlgorithmsExtension([0x0806, 0x0601, 0x0603, 0x0805, 0x0501, 0x0503, 0x0804, 0x0401, 0x0403, 0x0201, 0x0203]),
                new AlpnExtension(["h2", "http/1.1"]),
            ],
            Shuffle: ExtensionShufflePolicy.None,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface:
            [
                new Http2SettingsFrame([new Http2Setting(3, 100), new Http2Setting(4, 10485760), new Http2Setting(2, 0)]),
                new Http2WindowUpdateFrame(1048510465),
            ],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Scheme, PseudoHeader.Authority, PseudoHeader.Path],
            HeadersPriority: null,
            FirstStreamId: 1,
            Hpack: new HpackProfile(SplitCookies: false, Indexing: HpackIndexing.Nghttp2),
            FlowControl: Http2FlowControl.Nghttp2),
        Headers: new HeaderProfile(
            HeaderOrder: ["Host", "User-Agent", "Accept", "Cookie", "*", "Content-Type", "Content-Length"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["User-Agent"] = "curl/8.7.1",
                ["Accept"] = "*/*",
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: null,
            Http2OnlyHeaders: null),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder:
            [
                "Host", "Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "User-Agent",
                "Cookie",
            ],
            PerMessageDeflateOffer: null,
            Alpn: ["http/1.1"]));
}
