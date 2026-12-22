namespace Chameleon.Net.Profiles;

/// <summary>What the client looks like over HTTP/3. A profile without one never uses HTTP/3.</summary>
/// <param name="Tls">The ClientHello sent over QUIC, which differs from the TCP one: TLS 1.3 only, ALPN <c>h3</c>, and a
/// <see cref="QuicTransportParametersExtension"/> where the client puts its transport parameters.</param>
/// <param name="Settings">The SETTINGS frame, in order.</param>
/// <param name="Streams">The client's own streams, in the order it opens them; ones left out are not opened.</param>
/// <param name="SplitCookies">Send each cookie as its own <c>cookie</c> field (RFC 9114 §4.2.1).</param>
/// <param name="GreaseFrame">A frame of a reserved type sent right after the SETTINGS.</param>
/// <param name="SendPriorityUpdates">Repeat a request's <c>priority</c> header in a PRIORITY_UPDATE frame (RFC 9218) ahead of its headers.</param>
public sealed record Http3Profile(
    TlsProfile Tls,
    QuicProfile Quic,
    IReadOnlyList<Http3Setting> Settings,
    IReadOnlyList<PseudoHeader> PseudoHeaderOrder,
    IReadOnlyList<Http3StreamType> Streams,
    bool SplitCookies = false,
    Http3GreaseFrame? GreaseFrame = null,
    bool SendPriorityUpdates = false);

/// <summary>A frame of a reserved type (0x1F * N + 0x21) with random contents, drawn per connection.</summary>
public sealed record Http3GreaseFrame(int MinimumLength = 0, int MaximumLength = 3);

/// <summary>One SETTINGS entry.</summary>
public readonly record struct Http3Setting(ulong Id, ulong Value)
{
    /// <summary>A reserved setting (0x1F * N + 0x21) with a random identifier and value, drawn per connection.</summary>
    public static readonly Http3Setting Grease = new(0x21, 0);
}

/// <summary>Unidirectional streams a client opens.</summary>
public enum Http3StreamType
{
    Control = 0x00,
    QpackEncoder = 0x02,
    QpackDecoder = 0x03,
}
