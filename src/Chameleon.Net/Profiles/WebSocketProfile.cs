namespace Chameleon.Net.Profiles;

/// <summary>Upgrade request shape. <paramref name="PerMessageDeflateOffer"/> is the literal Sec-WebSocket-Extensions value, or null to not offer compression.
/// <paramref name="Alpn"/> replaces the TLS profile's ALPN list on WebSocket connections (OkHttp forces http/1.1 there); null keeps it.
/// <paramref name="Http2"/> is how the client opens WebSockets on an HTTP/2 connection it already has to the origin (RFC 8441); null for
/// clients that always open an HTTP/1.1 connection, like OkHttp.</summary>
public sealed record WebSocketProfile(
    IReadOnlyList<string> HandshakeHeaderOrder,
    string? PerMessageDeflateOffer,
    IReadOnlyList<string>? Alpn = null,
    WebSocketHttp2Profile? Http2 = null);

/// <summary>Shape of the extended CONNECT request that opens a WebSocket on an HTTP/2 stream. <c>:method CONNECT</c> and the other
/// pseudo-headers follow the profile's <see cref="Http2Profile.PseudoHeaderOrder"/>, then <c>:protocol websocket</c>. The defaults are those
/// of <see cref="RequestKind.WebSocket"/>; Host, Connection, Upgrade and Sec-WebSocket-Key are HTTP/1.1's and never sent.</summary>
/// <param name="HeaderOrder">Headers it doesn't list go first, or where it says <see cref="HeaderProfile.CallerHeaders"/>.</param>
/// <param name="HeadersPriority">Priority fields of the HEADERS frame.</param>
public sealed record WebSocketHttp2Profile(IReadOnlyList<string> HeaderOrder, Http2HeadersPriority? HeadersPriority = null)
{
    /// <summary>Chromium's, read from its source rather than captured: <c>CreateSpdyHeadersFromHttpRequestForWebSocket</c> keeps the HTTP/1.1
    /// handshake's order, after which <c>WebSocketHandshakeStreamBase::AddVectorHeaders</c> appends the extensions and sub-protocols.
    /// WebSockets have DEFAULT_PRIORITY (LOWEST): weight 147, exclusive.</summary>
    public static WebSocketHttp2Profile Chromium { get; } = new(
        [
            "Pragma", "Cache-Control", "User-Agent", "Origin", "Sec-WebSocket-Version", "Accept-Encoding", "Accept-Language", "Cookie",
            "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol",
        ],
        new Http2HeadersPriority(0, 146, true));

    /// <summary>Firefox's, read from its source rather than captured: <c>Http2StreamWebSocket::GenerateHeaders</c> flattens the HTTP/1.1
    /// handshake, whose sub-protocols <c>WebSocketChannel::SetupRequest</c> sets before the extensions. PRIORITY_NORMAL: weight 22.</summary>
    public static WebSocketHttp2Profile Firefox { get; } = new(
        [
            "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-WebSocket-Version", "Origin", "Sec-WebSocket-Protocol",
            "Sec-WebSocket-Extensions", "Cookie", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Pragma", "Cache-Control",
        ],
        new Http2HeadersPriority(0, 21, false));
}
