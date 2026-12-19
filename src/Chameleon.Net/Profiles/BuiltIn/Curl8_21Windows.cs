namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>curl 8.21.0 (libcurl/8.21.0 Schannel) on GitHub Actions win25-vs2026 (image 20261213.340.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d1013h1_01be160bb49b_e24568c0d440</c>, JA3 <c>29a483aa2a7106f73d1228c2e68a3f84</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 6 TLS connection(s); Fetch over HTTP/1.1 (14), WebSocket over HTTP/1.1 (2).</item>
    /// <item>Extension 49 (post_handshake_auth) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// </list>
    /// </summary>
    public static ClientProfile Curl8_21Windows { get; } = new(
        Identity: new ProfileIdentity("curl_8_21_windows", ClientPlatform.Windows, "Curl", "8.21"),
        Tls: new TlsProfile(
            CipherSuites: [4866, 4865, 49196, 49195, 49200, 49199, 49188, 49187, 49192, 49191],
            Extensions:
            [
                new ServerNameExtension(),
                new StatusRequestExtension(),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new SignatureAlgorithmsExtension([0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603]),
                new SessionTicketExtension(),
                new SupportedGroupsExtension([24, 23]),
                new EcPointFormatsExtension([0]),
                new AlpnExtension(["http/1.1"]),
                new KeyShareExtension([24, 23]),
                new RawExtension(49, default),
                new ExtendedMasterSecretExtension(),
                new RenegotiationInfoExtension(),
                new PskKeyExchangeModesExtension([1]),
            ],
            Shuffle: ExtensionShufflePolicy.None,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface: [],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            HeadersPriority: null,
            FirstStreamId: 1),
        Headers: new HeaderProfile(
            HeaderOrder: ["Host", "User-Agent", "Accept", "Cookie", "*", "Content-Type", "Content-Length"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["User-Agent"] = "curl/8.21.0",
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
