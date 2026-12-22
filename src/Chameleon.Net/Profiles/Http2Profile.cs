namespace Chameleon.Net.Profiles;

/// <summary>Akamai-style HTTP/2 fingerprint: the ordered connection preface plus how HEADERS frames are shaped.</summary>
/// <param name="HeadersPriorityOverrides">Per request kind, replacing <paramref name="HeadersPriority"/> (Chrome derives the weight
/// from the request's urgency: 256 for navigations, 220 for fetch()).</param>
/// <param name="FirstStreamId">Stream id of the first request on a connection (odd). Firefox starts at 3; everyone else at 1.
/// Preface PRIORITY frames push it further: requests never reuse a stream they name.</param>
/// <param name="Hpack">How header blocks are encoded. Null: OkHttp's way.</param>
/// <param name="FlowControl">When received data is acknowledged with WINDOW_UPDATE. Null: OkHttp's way.</param>
/// <param name="ParallelConnects">What simultaneous requests to a new origin do. False: they wait for one connect and share it if it
/// negotiates HTTP/2. True: each one connects, and the first HTTP/2 connection is kept while the others are closed, as OkHttp
/// (<c>ExchangeFinder.findConnection</c>) and Go (<c>addConnIfNeeded</c>) do.</param>
public sealed record Http2Profile(
    IReadOnlyList<Http2PrefaceFrame> Preface,
    IReadOnlyList<PseudoHeader> PseudoHeaderOrder,
    Http2HeadersPriority? HeadersPriority,
    IReadOnlyDictionary<RequestKind, Http2HeadersPriority>? HeadersPriorityOverrides = null,
    uint FirstStreamId = 1,
    HpackProfile? Hpack = null,
    Http2FlowControl? FlowControl = null,
    bool ParallelConnects = false)
{
    /// <summary>The connection receive window the preface sets up: the initial 65,535 bytes plus its connection WINDOW_UPDATEs.</summary>
    public long ConnectionWindow => 65535 + Preface.OfType<Http2WindowUpdateFrame>().Sum(static frame => (long)frame.Increment);

    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE from the preface, or the protocol default.</summary>
    internal long StreamWindow =>
        Preface.OfType<Http2SettingsFrame>().SelectMany(static frame => frame.Settings).LastOrDefault(static s => s.Id == 4) is { Id: 4 } setting
            ? setting.Value
            : 65535;

    /// <summary>Bytes consumed before a stream, and the connection, are acknowledged under a rule and this profile's windows.</summary>
    internal (long Stream, long Connection) AcknowledgementThresholds(Http2FlowControl rule) => rule switch
    {
        Http2FlowControl.Chromium or Http2FlowControl.Nghttp2 => (StreamWindow / 2, ConnectionWindow / 2),
        Http2FlowControl.Go => (4096, 4096),
        _ => (StreamWindow / 2, StreamWindow / 2),
    };

    public Http2HeadersPriority? PriorityFor(RequestKind kind) =>
        HeadersPriorityOverrides is not null && HeadersPriorityOverrides.TryGetValue(kind, out var priority) ? priority : HeadersPriority;
}

/// <summary>Header block encoding choices a server can see in the HPACK representation.</summary>
/// <param name="SplitCookies">Send each cookie as its own <c>cookie</c> field (RFC 9113 §8.2.3), as Chrome and Safari do, so each one is
/// indexed separately. OkHttp sends the Cookie header as one field.</param>
/// <param name="Indexing">Which fields are indexed, and how.</param>
public sealed record HpackProfile(bool SplitCookies = false, HpackIndexing Indexing = HpackIndexing.OkHttp);

/// <summary>An HPACK encoder's indexing rules.</summary>
public enum HpackIndexing
{
    /// <summary>OkHttp's encoder, which Chrome matches: every regular field is indexed incrementally, :path and :method's other values
    /// are literals without indexing, and only :method, :path and :scheme are looked up in the static table with their value.</summary>
    OkHttp,

    /// <summary>nghttp2's encoder, which Safari matches: authorization and cookies under 20 bytes are never indexed; :path,
    /// content-length, etag, if-modified-since, if-none-match, location, age and set-cookie are literals without indexing; the whole
    /// static table is matched with values.</summary>
    Nghttp2,

    /// <summary>Go's encoder (<c>golang.org/x/net/http2/hpack</c>): every field that fits the table is indexed incrementally, :path and
    /// cookies included; the whole static table is matched with values, and a name alone by its last static entry, then its newest dynamic one.</summary>
    Go,
}

/// <summary>Receive flow control: when consumed bytes are acknowledged with WINDOW_UPDATE, all of them at once. Streams are acknowledged
/// against half their window (SETTINGS_INITIAL_WINDOW_SIZE), except by Go.</summary>
public enum Http2FlowControl
{
    /// <summary>OkHttp: a stream, and the connection, once half the stream window is consumed (its connection window is the same size).
    /// It keeps acknowledging a stream the server ended, for as long as the app reads it.</summary>
    OkHttp,

    /// <summary>Chromium (<c>SpdySession</c>/<c>SpdyStream::IncreaseRecvWindowSize</c>): the connection once more than half the connection
    /// window is consumed, i.e. half of 65,535 plus the preface's connection WINDOW_UPDATE (7.5 MiB for Chrome's 15 MiB, where its 6 MiB
    /// streams are acknowledged past 3 MiB); either one sooner if its last WINDOW_UPDATE (or its creation) was 5 seconds ago or more. Not
    /// a stream once the server ended it.</summary>
    Chromium,

    /// <summary>nghttp2 (<c>nghttp2_should_send_window_update</c>), which curl uses: the connection at half its own window, so with curl's
    /// 1000 MiB almost never. Not a stream once the server ended it.</summary>
    Nghttp2,

    /// <summary>Go (<c>golang.org/x/net/http2</c>'s <c>inflow</c>): a stream, and the connection, every time 4 KiB or more were consumed,
    /// whatever the window. Reads return at most 32 KiB, as Go programs' usually do.</summary>
    Go,
}

public abstract record Http2PrefaceFrame;

public sealed record Http2SettingsFrame(IReadOnlyList<Http2Setting> Settings) : Http2PrefaceFrame;

public readonly record struct Http2Setting(ushort Id, uint Value);

public sealed record Http2WindowUpdateFrame(uint Increment) : Http2PrefaceFrame;

/// <summary>Sent on an idle stream before any request (Firefox's grouping nodes); requests then use the next free odd stream id.
/// <paramref name="Weight"/> is the wire value, i.e. weight − 1 (Wireshark shows it as-is; the Akamai fingerprint shows it + 1).</summary>
public sealed record Http2PriorityFrame(uint StreamId, uint DependencyStreamId, byte Weight, bool Exclusive) : Http2PrefaceFrame;

/// <summary>Priority fields carried on every request HEADERS frame. <paramref name="Weight"/> is the wire value, i.e. weight − 1 (Chrome's 256 is 255).</summary>
public readonly record struct Http2HeadersPriority(uint DependencyStreamId, byte Weight, bool Exclusive);

public enum PseudoHeader
{
    Method,
    Authority,
    Scheme,
    Path,
}
