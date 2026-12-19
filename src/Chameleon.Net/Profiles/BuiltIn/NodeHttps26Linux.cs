namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>Node.js 26.15.0 https module (OpenSSL 3.5.10) on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d521100_b262b3658495_8e6e362c5eac</c>, JA3 <c>944d1e1858cd278718f8a46b65d3212f</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 2 TLS connection(s); Fetch over HTTP/1.1 (12).</item>
    /// <item>Extension 22 (encrypt_then_mac) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// <item>No WebSocket handshake was seen: its header order is a generic guess.</item>
    /// </list>
    /// </summary>
    public static ClientProfile NodeHttps26Linux { get; } = new(
        Identity: new ProfileIdentity("nodehttps_26_linux", ClientPlatform.Linux, "NodeHttps", "26"),
        Tls: new TlsProfile(
            CipherSuites:
            [
                4866, 4867, 4865, 49199, 49195, 49200, 49196, 158, 49191, 103, 49192, 107, 163, 159, 52393, 52392, 52394, 49325, 49311,
                49245, 49249, 49239, 49235, 162, 49324, 49310, 49244, 49248, 49238, 49234, 49188, 106, 49187, 64, 49162, 49172, 57, 56,
                49161, 49171, 51, 50, 157, 49309, 49233, 156, 49308, 49232, 61, 60, 53, 47,
            ],
            Extensions:
            [
                new RenegotiationInfoExtension(),
                new ServerNameExtension(),
                new EcPointFormatsExtension([0, 1, 2]),
                new SupportedGroupsExtension([0x11EC, 29, 23, 30, 24, 25, 0x0100, 0x0101]),
                new SessionTicketExtension(),
                new RawExtension(22, default),
                new ExtendedMasterSecretExtension(),
                new SignatureAlgorithmsExtension([0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081A, 0x081B, 0x081C, 0x0809, 0x080A, 0x080B, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602]),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new PskKeyExchangeModesExtension([1]),
                new KeyShareExtension([0x11EC, 29]),
            ],
            Shuffle: ExtensionShufflePolicy.None,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface: [],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            HeadersPriority: null,
            FirstStreamId: 1),
        Headers: new HeaderProfile(
            HeaderOrder: ["*", "Content-Type", "Content-Length", "Cookie", "Host", "Connection"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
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
