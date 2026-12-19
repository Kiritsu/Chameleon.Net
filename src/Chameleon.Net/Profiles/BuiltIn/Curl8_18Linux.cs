namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>curl 8.18.0 (libcurl/8.18.0 OpenSSL/3.5.5 nghttp2/1.68.0) on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d3013h2_1d37bd780c83_8537cf56674e</c>, JA3 <c>32e4b8812cda0c0d50783b438492a769</c>; Akamai <c>3:100;4:65536;2:0|1048510465|0|m,s,a,p</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 4 TLS connection(s); Fetch over HTTP/2 (8), Fetch over HTTP/1.1 (6), WebSocket over HTTP/1.1 (2).</item>
    /// <item>Extension 22 (encrypt_then_mac) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>Extension 49 (post_handshake_auth) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No connection WINDOW_UPDATE after 32 MB: nghttp2's flow control, whose threshold is 500 MB here.</item>
    /// </list>
    /// </summary>
    public static ClientProfile Curl8_18Linux { get; } = new(
        Identity: new ProfileIdentity("curl_8_18_linux", ClientPlatform.Linux, "Curl", "8.18"),
        Tls: new TlsProfile(
            CipherSuites:
            [
                4866, 4867, 4865, 49196, 49200, 159, 52393, 52392, 52394, 49195, 49199, 158, 49188, 49192, 107, 49187, 49191, 103, 49162,
                49172, 57, 49161, 49171, 51, 157, 156, 61, 60, 53, 47,
            ],
            Extensions:
            [
                new RenegotiationInfoExtension(),
                new ServerNameExtension(),
                new EcPointFormatsExtension([0, 1, 2]),
                new SupportedGroupsExtension([0x11EC, 29, 23, 30, 24, 25, 0x0100, 0x0101]),
                new AlpnExtension(["h2", "http/1.1"]),
                new RawExtension(22, default),
                new ExtendedMasterSecretExtension(),
                new RawExtension(49, default),
                new SignatureAlgorithmsExtension([0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081A, 0x081B, 0x081C, 0x0809, 0x080A, 0x080B, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602]),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new PskKeyExchangeModesExtension([1]),
                new KeyShareExtension([0x11EC, 29]),
                new CompressCertificateExtension([1, 3]),
            ],
            Shuffle: ExtensionShufflePolicy.None,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface:
            [
                new Http2SettingsFrame([new Http2Setting(3, 100), new Http2Setting(4, 65536), new Http2Setting(2, 0)]),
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
                ["User-Agent"] = "curl/8.18.0",
                ["Accept"] = "*/*",
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: null,
            Http2OnlyHeaders: null),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder:
            [
                "Host", "User-Agent", "Accept", "Upgrade", "Sec-WebSocket-Version", "Sec-WebSocket-Key", "*", "Connection",
            ],
            PerMessageDeflateOffer: null,
            Alpn: []));
}
