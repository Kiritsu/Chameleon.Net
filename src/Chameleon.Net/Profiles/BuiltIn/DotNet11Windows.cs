namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>.NET 11.0.1 HttpClient (SChannel) on GitHub Actions win25-vs2026 (image 20261213.340.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d101100_01be160bb49b_36bf25f296df</c>, JA3 <c>d03ce4f7179484d31e88946bd2f9e639</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 4 TLS connection(s); Fetch over HTTP/1.1 (14), WebSocket over HTTP/1.1 (2).</item>
    /// <item>Extension 49 (post_handshake_auth) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// </list>
    /// </summary>
    public static ClientProfile DotNet11Windows { get; } = new(
        Identity: new ProfileIdentity("dotnet_11_windows", ClientPlatform.Windows, "DotNet", "11"),
        Tls: new TlsProfile(
            CipherSuites: [4866, 4865, 49196, 49195, 49200, 49199, 49188, 49187, 49192, 49191],
            Extensions:
            [
                new ServerNameExtension(),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new SignatureAlgorithmsExtension([0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603]),
                new SessionTicketExtension(),
                new SupportedGroupsExtension([24, 23]),
                new EcPointFormatsExtension([0]),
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
            HeaderOrder: ["Host", "*", "Cookie", "Content-Type", "Content-Length"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: null,
            Http2OnlyHeaders: null),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder: ["Host", "*", "Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version"],
            PerMessageDeflateOffer: null,
            Alpn: null));
}
