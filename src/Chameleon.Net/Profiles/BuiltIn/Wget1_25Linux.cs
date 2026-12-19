namespace Chameleon.Net.Profiles;

#pragma warning disable CA1707 // The underscore is the version's dot: 8.24 isn't 82.4.

public static partial class BuiltInProfiles
{
    /// <summary>GNU Wget 1.25.0 (gnutls) on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d291300_723694b0fccc_74a6a6dea387</c> (JA3 changes per connection: extension shuffle).</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 6 TLS connection(s); Fetch over HTTP/1.1 (12).</item>
    /// <item>Extension 49 (post_handshake_auth) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// <item>No WebSocket handshake was seen: its header order is a generic guess.</item>
    /// </list>
    /// </summary>
    public static ClientProfile Wget1_25Linux { get; } = new(
        Identity: new ProfileIdentity("wget_1_25_linux", ClientPlatform.Linux, "Wget", "1.25"),
        Tls: new TlsProfile(
            CipherSuites:
            [
                4866, 4867, 4865, 4868, 49196, 52393, 49325, 49162, 49195, 49324, 49161, 49200, 52392, 49172, 49199, 49171, 157, 49309, 53,
                156, 49308, 47, 159, 52394, 49311, 57, 158, 49310, 51,
            ],
            Extensions:
            [
                new ServerNameExtension(),
                new RecordSizeLimitExtension(0x4001),
                new EcPointFormatsExtension([0]),
                new RenegotiationInfoExtension(),
                new PskKeyExchangeModesExtension([1, 0]),
                new RawExtension(49, default),
                new StatusRequestExtension(),
                new SignatureAlgorithmsExtension([0x0904, 0x0905, 0x0906, 0x0401, 0x0809, 0x0804, 0x0403, 0x0807, 0x0501, 0x080A, 0x0805, 0x0503, 0x0808, 0x0601, 0x080B, 0x0806, 0x0603, 0x0201, 0x0203]),
                new KeyShareExtension([23, 29]),
                new SupportedVersionsExtension([0x0304, 0x0303]),
                new SessionTicketExtension(),
                new SupportedGroupsExtension([23, 24, 25, 29, 30, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104]),
                new PaddingExtension(TargetClientHelloLength: 512),
            ],
            Shuffle: ExtensionShufflePolicy.Chrome,
            Grease: GreasePlacement.None),
        Http2: new Http2Profile(
            Preface: [],
            PseudoHeaderOrder: [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
            HeadersPriority: null,
            FirstStreamId: 1),
        Headers: new HeaderProfile(
            HeaderOrder: ["Host", "User-Agent", "Accept", "Accept-Encoding", "Connection", "Content-Type", "Content-Length", "*", "Cookie"],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["User-Agent"] = "Wget/1.25.0",
                ["Accept"] = "*/*",
                ["Accept-Encoding"] = "identity",
                ["Connection"] = "Keep-Alive",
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
