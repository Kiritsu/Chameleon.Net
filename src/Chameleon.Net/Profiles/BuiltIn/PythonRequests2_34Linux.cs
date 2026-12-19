namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>requests 2.34.2 (Python 3.15.3, OpenSSL 3.5.5 27 Jan 2026) on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d1713h1_ab0a1bf427ad_8537cf56674e</c>, JA3 <c>86dab2109182b6bbaa644647d7db2997</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 2 TLS connection(s); Fetch over HTTP/1.1 (14).</item>
    /// <item>Extension 22 (encrypt_then_mac) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>Extension 49 (post_handshake_auth) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// <item>No WebSocket handshake was seen: its header order is a generic guess.</item>
    /// </list>
    /// </summary>
    public static ClientProfile PythonRequests2_34Linux { get; } = new(
        Identity: new ProfileIdentity("pythonrequests_2_34_linux", ClientPlatform.Linux, "PythonRequests", "2.34"),
        Tls: new TlsProfile(
            CipherSuites: [4866, 4867, 4865, 49196, 49200, 49195, 49199, 52393, 52392, 49188, 49192, 49187, 49191, 159, 158, 107, 103],
            Extensions:
            [
                new RenegotiationInfoExtension(),
                new ServerNameExtension(),
                new EcPointFormatsExtension([0, 1, 2]),
                new SupportedGroupsExtension([0x11EC, 29, 23, 30, 24, 25, 0x0100, 0x0101]),
                new AlpnExtension(["http/1.1"]),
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
            Preface: [],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            HeadersPriority: null,
            FirstStreamId: 1),
        Headers: new HeaderProfile(
            HeaderOrder: ["Host", "User-Agent", "Accept-Encoding", "Accept", "Connection", "*", "Cookie", "Content-Length", "Content-Type"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["User-Agent"] = "python-requests/2.34.2",
                ["Accept-Encoding"] = "gzip, deflate, zstd",
                ["Accept"] = "*/*",
                ["Connection"] = "keep-alive",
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
            Alpn: null));
}
