namespace Chameleon.Net.Profiles;

internal static class TlsProfileExtensions
{
    /// <summary>The profile's ClientHello, with TLS sessions that belong to the whole client profile: two profiles that share one
    /// <see cref="TlsProfile"/> (made from each other with <c>with</c>) don't resume each other's.</summary>
    public static TlsProfile SessionTls(this ClientProfile profile) => profile.Tls with { SessionScope = profile };

    /// <summary>The profile's ClientHello over QUIC, with sessions of the whole client profile too, but never TCP's.</summary>
    public static TlsProfile QuicSessionTls(this ClientProfile profile) => profile.Http3!.Tls with { SessionScope = (profile, "quic") };

    /// <summary>Same ClientHello, different ALPN offer; an empty one sends no ALPN extension, as curl's WebSocket connections do. Profiles
    /// without an ALPN extension are returned unchanged. ALPS follows the offer, as in BoringSSL: it's sent only for offered protocols, so
    /// Chrome's WebSocket connections (ALPN <c>http/1.1</c> alone) carry no ALPS.</summary>
    public static TlsProfile WithAlpn(this TlsProfile tls, IReadOnlyList<string> protocols) => tls with
    {
        Extensions =
        [
            .. tls.Extensions
                .Select(extension => extension switch
                {
                    AlpnExtension => protocols.Count > 0 ? new AlpnExtension(protocols) : null,
                    ApplicationSettingsExtension alps => alps.Protocols.Any(protocols.Contains)
                        ? alps with { Protocols = [.. alps.Protocols.Where(protocols.Contains)] }
                        : null,
                    _ => extension,
                })
                .OfType<TlsExtension>(),
        ],
        SessionScope = tls.SessionScope ?? tls,
    };
}
