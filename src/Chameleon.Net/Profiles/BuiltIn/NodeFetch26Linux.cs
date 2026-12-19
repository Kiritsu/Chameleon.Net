namespace Chameleon.Net.Profiles;

public static partial class BuiltInProfiles
{
    /// <summary>Node.js 26.15.0 fetch (undici 8.14.1, OpenSSL 3.5.10) on GitHub Actions ubuntu26 (image 20261214.36.1).
    /// <para>Captured 2026-12-19 by the Chameleon.Net Inspector's automated capture (eng/profile-capture), then reviewed.</para>
    /// <para>Expected JA4 <c>t13d5212h1_b262b3658495_8e6e362c5eac</c>, JA3 <c>d67b094811e5145139d7cea5f014309f</c>; Akamai <c>2:0;4:262144|458753|0|a,m,p,s</c>.</para>
    /// <para>From the capture:</para>
    /// <list type="bullet">
    /// <item>Seen: 4 TLS connection(s); Fetch over HTTP/2 (8), Fetch over HTTP/1.1 (6), WebSocket over HTTP/1.1 (2).</item>
    /// <item>Extension 22 (encrypt_then_mac) is copied as raw bytes: Chameleon.Net sends it but doesn't act on it.</item>
    /// <item>HTTP/1.1 requests have a header profile of their own: accept-encoding is 'gzip, deflate' there and 'br, gzip, deflate, zstd' over HTTP/2.</item>
    /// </list>
    /// </summary>
    public static ClientProfile NodeFetch26Linux { get; } = new(
        Identity: new ProfileIdentity("nodefetch_26_linux", ClientPlatform.Linux, "NodeFetch", "26"),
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
                new AlpnExtension(["http/1.1", "h2"]),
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
            Preface:
            [
                new Http2SettingsFrame([new Http2Setting(2, 0), new Http2Setting(4, 262144)]),
                new Http2WindowUpdateFrame(458753),
            ],
            PseudoHeaderOrder: [PseudoHeader.Authority, PseudoHeader.Method, PseudoHeader.Path, PseudoHeader.Scheme],
            HeadersPriority: null,
            FirstStreamId: 1,
            Hpack: new HpackProfile(SplitCookies: false, Indexing: HpackIndexing.Nghttp2),
            FlowControl: Http2FlowControl.Nghttp2),
        Headers: new HeaderProfile(
            HeaderOrder:
            [
                "*", "Content-Type", "Cookie", "accept", "accept-language", "sec-fetch-mode", "user-agent", "accept-encoding",
                "content-length",
            ],
            Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
            Http1Casing: HeaderCasing.AsSpecified,
            DefaultHeaders: new Dictionary<string, string>
            {
                ["accept"] = "*/*",
                ["accept-language"] = "*",
                ["sec-fetch-mode"] = "cors",
                ["user-agent"] = "node",
                ["accept-encoding"] = "br, gzip, deflate, zstd",
            },
            OrderMode: HeaderOrderMode.ProfileOrder,
            DefaultHeaderOverrides: null,
            Http2OnlyHeaders: null,
            Http1: new HeaderProfile(
                HeaderOrder:
                [
                    "host", "connection", "*", "Content-Type", "Cookie", "accept", "accept-language", "sec-fetch-mode", "user-agent",
                    "accept-encoding", "content-length",
                ],
                Overrides: new Dictionary<RequestKind, IReadOnlyList<string>>(),
                Http1Casing: HeaderCasing.AsSpecified,
                DefaultHeaders: new Dictionary<string, string>
                {
                    ["connection"] = "keep-alive",
                    ["accept"] = "*/*",
                    ["accept-language"] = "*",
                    ["sec-fetch-mode"] = "cors",
                    ["user-agent"] = "node",
                    ["accept-encoding"] = "gzip, deflate",
                },
                OrderMode: HeaderOrderMode.ProfileOrder,
                DefaultHeaderOverrides: new Dictionary<RequestKind, IReadOnlyDictionary<string, string>>
                {
                    [RequestKind.WebSocket] = new Dictionary<string, string>
                    {
                        ["accept"] = "*/*",
                        ["accept-language"] = "*",
                        ["sec-fetch-mode"] = "websocket",
                        ["user-agent"] = "node",
                        ["pragma"] = "no-cache",
                        ["cache-control"] = "no-cache",
                        ["accept-encoding"] = "br, gzip, deflate, zstd",
                    },
                },
                Http2OnlyHeaders: null)),
        WebSocket: new WebSocketProfile(
            HandshakeHeaderOrder:
            [
                "host", "connection", "upgrade", "*", "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "accept",
                "accept-language", "sec-fetch-mode", "user-agent", "pragma", "cache-control", "accept-encoding",
            ],
            PerMessageDeflateOffer: "permessage-deflate; client_max_window_bits",
            Alpn: ["http/1.1"]));
}
