namespace Chameleon.Net.Profiles;

/// <summary>Header order (JA4H), HTTP/1.1 casing, and the client's default header values.
/// <paramref name="HeaderOrder"/> and <paramref name="DefaultHeaders"/> apply to every request; browsers override them per <see cref="RequestKind"/>
/// (a navigation, a fetch() and a WebSocket handshake send different headers), native clients leave the overrides empty.</summary>
/// <param name="HeaderOrder">Headers it doesn't list go first, or where it says <see cref="CallerHeaders"/>.</param>
/// <param name="DefaultHeaderOverrides">Replaces <paramref name="DefaultHeaders"/> entirely for the given kinds.</param>
/// <param name="Http2OnlyHeaders">Default headers left out on HTTP/1.1 connections (Chrome sends <c>priority</c> only over HTTP/2).</param>
/// <param name="Http1">Replaces this whole profile on HTTP/1.1 connections, for clients that don't send the same headers in the same order
/// over both (Go's two implementations have their own order, and a User-Agent naming the protocol version). Null: this one serves both.</param>
public sealed record HeaderProfile(
    IReadOnlyList<string> HeaderOrder,
    IReadOnlyDictionary<RequestKind, IReadOnlyList<string>> Overrides,
    HeaderCasing Http1Casing,
    IReadOnlyDictionary<string, string> DefaultHeaders,
    HeaderOrderMode OrderMode = HeaderOrderMode.ProfileOrder,
    IReadOnlyDictionary<RequestKind, IReadOnlyDictionary<string, string>>? DefaultHeaderOverrides = null,
    IReadOnlyList<string>? Http2OnlyHeaders = null,
    HeaderProfile? Http1 = null)
{
    /// <summary>The entry of a header order standing for every header the order doesn't list: what the caller adds to a request. Browsers
    /// put those first (the default without this entry); curl puts them after its own.</summary>
    public const string CallerHeaders = "*";

    /// <summary>The high-entropy client hints the browser can send, by name, with their values as sent: <c>Sec-CH-UA-Full-Version-List</c>,
    /// <c>-Full-Version</c>, <c>-Platform-Version</c>, <c>-Arch</c>, <c>-Bitness</c>, <c>-Model</c>, <c>-WoW64</c> and <c>-Form-Factors</c>. Sent to servers
    /// that ask for them when <see cref="ChameleonOptions.RememberClientHints"/> is on; one without a value here is never sent. Null for
    /// clients without client hints.</summary>
    public IReadOnlyDictionary<string, string>? ClientHints { get; init; }

    /// <summary>The profile that applies to a connection of this protocol.</summary>
    public HeaderProfile Over(bool http2) => http2 ? this : Http1 ?? this;

    public IReadOnlyList<string> OrderFor(RequestKind kind) => Overrides.TryGetValue(kind, out var order) ? order : HeaderOrder;

    public IEnumerable<KeyValuePair<string, string>> DefaultsFor(RequestKind kind, bool http2)
    {
        if (!http2 && Http1 is not null)
        {
            return Http1.DefaultsFor(kind, http2);
        }

        var defaults = DefaultHeaderOverrides is not null && DefaultHeaderOverrides.TryGetValue(kind, out var overrides) ? overrides : DefaultHeaders;
        return http2 || Http2OnlyHeaders is null
            ? defaults
            : defaults.Where(header => !Http2OnlyHeaders.Contains(header.Key, StringComparer.OrdinalIgnoreCase));
    }
}

public enum HeaderOrderMode
{
    /// <summary>Every header listed in the profile takes its profile position, whoever set it; unlisted headers come first
    /// (browsers), or at <see cref="HeaderProfile.CallerHeaders"/>.</summary>
    ProfileOrder,

    /// <summary>Headers the caller set keep the caller's order and come first, even listed ones like User-Agent; the headers the client
    /// adds itself follow in profile order (OkHttp's BridgeInterceptor only fills in what is missing).</summary>
    CallerFirst,
}

public enum RequestKind
{
    Navigate,
    Fetch,
    Xhr,
    WebSocket,
}

public enum HeaderCasing
{
    AsSpecified,
    TitleCase,
    LowerCase,
}
