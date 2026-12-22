namespace Chameleon.Net.Profiles;

/// <summary>Everything observable about a client, across layers, for one client/platform/version target.</summary>
public sealed record ClientProfile(
    ProfileIdentity Identity,
    TlsProfile Tls,
    Http2Profile Http2,
    HeaderProfile Headers,
    WebSocketProfile WebSocket,
    TransportProfile? Transport = null)
{
    /// <summary>Null (the default): the client's HTTP/3 fingerprint is unknown and HTTP/3 is never used, whatever
    /// <see cref="ChameleonOptions.EnableHttp3"/> says.</summary>
    public Http3Profile? Http3 { get; init; }
}

/// <summary>Structured metadata so selectors can filter by platform or client family ("any Android", "Chrome ≥ 130") instead of parsing names.</summary>
public readonly record struct ProfileIdentity(
    string Name,
    ClientPlatform Platform,
    string ClientFamily,
    string Version);

public enum ClientPlatform
{
    Unknown,
    Windows,
    MacOS,
    Linux,
    Android,
    IOS,
}
