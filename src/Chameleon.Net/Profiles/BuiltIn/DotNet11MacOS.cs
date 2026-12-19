namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>.NET 11.0.1 HttpClient (macOS's TLS) on GitHub Actions macos26 (image 20261215.0569.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t12d220700_0d4ca5d4ec72_3304d8368043</c>, JA3 <c>e4d448cdfe06dc1243c1eb026c74ac9a</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 4 TLS connection(s); Fetch over HTTP/1.1 (14), WebSocket over HTTP/1.1 (2).</item>
    /// <item>No HTTP/2 request was seen: the HTTP/2 part is a placeholder (empty preface).</item>
    /// </list>
    /// </summary>
    public static ClientProfile DotNet11MacOS { get; } = new(
        Identity: new ProfileIdentity("dotnet_11_macos", ClientPlatform.MacOS, "DotNet", "11"),
        Tls: new TlsProfile(
            CipherSuites:
            [
                255, 49196, 49195, 49188, 49187, 49162, 49161, 49160, 49200, 49199, 49192, 49191, 49172, 49171, 49170, 157, 156, 61, 60,
                53, 47, 10,
            ],
            Extensions:
            [
                new ServerNameExtension(),
                new SupportedGroupsExtension([23, 24, 25]),
                new EcPointFormatsExtension([0]),
                new SignatureAlgorithmsExtension([0x0401, 0x0201, 0x0501, 0x0601, 0x0403, 0x0203, 0x0503, 0x0603]),
                new StatusRequestExtension(),
                new SignedCertificateTimestampExtension(),
                new ExtendedMasterSecretExtension(),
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
