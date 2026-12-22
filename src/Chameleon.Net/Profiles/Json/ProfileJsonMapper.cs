namespace Chameleon.Net.Profiles.Json;

/// <summary>Between the profile and its file format.</summary>
internal static class ProfileJsonMapper
{
    public static ClientProfileJson ToJson(ClientProfile profile, int schemaVersion, IReadOnlyList<string>? notes) => new(
        schemaVersion,
        new ProfileIdentityJson(profile.Identity.Name, profile.Identity.Platform, profile.Identity.ClientFamily, profile.Identity.Version),
        ToJson(profile.Tls),
        ToJson(profile.Http2),
        ToJson(profile.Headers),
        new WebSocketProfileJson(
            profile.WebSocket.HandshakeHeaderOrder,
            profile.WebSocket.PerMessageDeflateOffer,
            profile.WebSocket.Alpn,
            profile.WebSocket.Http2 is { } http2
                ? new WebSocketHttp2ProfileJson(http2.HeaderOrder, http2.HeadersPriority is { } priority ? ToJson(priority) : null)
                : null),
        profile.Transport is { } transport
            ? new TransportProfileJson(transport.InitialWindowSize, transport.Ttl, transport.MaximumSegmentSize, transport.OptionOrder)
            : null,
        profile.Http3 is { } http3 ? ToJson(http3) : null,
        notes);

    public static ClientProfile FromJson(ClientProfileJson json) => new(
        new ProfileIdentity(json.Identity.Name, json.Identity.Platform, json.Identity.ClientFamily, json.Identity.Version),
        FromJson(json.Tls),
        FromJson(json.Http2),
        FromJson(json.Headers),
        new WebSocketProfile(
            json.WebSocket.HandshakeHeaderOrder,
            json.WebSocket.PerMessageDeflateOffer,
            json.WebSocket.Alpn,
            json.WebSocket.Http2 is { } http2
                ? new WebSocketHttp2Profile(http2.HeaderOrder, http2.HeadersPriority is { } priority ? FromJson(priority) : null)
                : null),
        json.Transport is { } transport
            ? new TransportProfile(transport.InitialWindowSize, transport.Ttl, transport.MaximumSegmentSize, transport.OptionOrder)
            : null)
    {
        Http3 = json.Http3 is { } http3 ? FromJson(http3) : null,
    };

    public static ushort TypeOf(TlsExtensionJson extension) => FromJson(extension).Type;

    private static TlsProfileJson ToJson(TlsProfile tls) => new(ToJson(tls.CipherSuites), [.. tls.Extensions.Select(ToJson)], tls.Shuffle, ToJson(tls.Grease));

    private static TlsProfile FromJson(TlsProfileJson tls) => new(
        FromJson(tls.CipherSuites),
        [.. tls.Extensions.Select(FromJson)],
        tls.Shuffle,
        tls.Grease.Aggregate(GreasePlacement.None, static (all, placement) => all | placement));

    private static TlsExtensionJson ToJson(TlsExtension extension) => extension switch
    {
        ServerNameExtension => new ServerNameJson(),
        StatusRequestExtension => new StatusRequestJson(),
        SupportedGroupsExtension groups => new SupportedGroupsJson(ToJson(groups.Groups)),
        EcPointFormatsExtension formats => new EcPointFormatsJson(formats.Formats),
        SignatureAlgorithmsExtension schemes => new SignatureAlgorithmsJson(ToJson(schemes.Schemes)),
        AlpnExtension alpn => new AlpnJson(alpn.Protocols),
        SignedCertificateTimestampExtension => new SignedCertificateTimestampJson(),
        PaddingExtension padding => new PaddingJson(padding.TargetClientHelloLength),
        ExtendedMasterSecretExtension => new ExtendedMasterSecretJson(),
        CompressCertificateExtension compression => new CompressCertificateJson(compression.Algorithms),
        RecordSizeLimitExtension limit => new RecordSizeLimitJson(limit.Limit),
        DelegatedCredentialsExtension credentials => new DelegatedCredentialsJson(ToJson(credentials.Schemes)),
        SessionTicketExtension => new SessionTicketJson(),
        SupportedVersionsExtension versions => new SupportedVersionsJson(ToJson(versions.Versions)),
        PskKeyExchangeModesExtension modes => new PskKeyExchangeModesJson(modes.Modes),
        KeyShareExtension shares => new KeyShareJson(ToJson(shares.Groups)),
        ApplicationSettingsExtension alps => new ApplicationSettingsJson(alps.Protocols, alps.Codepoint),
        EncryptedClientHelloGreaseExtension ech => new EncryptedClientHelloGreaseJson(ech.AeadIds is null ? null : ToJson(ech.AeadIds), ech.PayloadLengths),
        QuicTransportParametersExtension => new QuicTransportParametersJson(),
        RenegotiationInfoExtension => new RenegotiationInfoJson(),
        GreaseExtension grease => new GreaseJson(grease.Body.IsEmpty ? null : new HexBytes(grease.Body)),
        RawExtension raw => new RawJson(raw.Type, new HexBytes(raw.Body)),
        _ => throw new NotSupportedException($"The profile format has no {extension?.GetType().Name ?? "null extension"}."),
    };

    private static TlsExtension FromJson(TlsExtensionJson extension) => extension switch
    {
        ServerNameJson => new ServerNameExtension(),
        StatusRequestJson => new StatusRequestExtension(),
        SupportedGroupsJson groups => new SupportedGroupsExtension(FromJson(groups.Groups)),
        EcPointFormatsJson formats => new EcPointFormatsExtension(formats.Formats),
        SignatureAlgorithmsJson schemes => new SignatureAlgorithmsExtension(FromJson(schemes.Schemes)),
        AlpnJson alpn => new AlpnExtension(alpn.Protocols),
        SignedCertificateTimestampJson => new SignedCertificateTimestampExtension(),
        PaddingJson padding => new PaddingExtension(padding.TargetClientHelloLength),
        ExtendedMasterSecretJson => new ExtendedMasterSecretExtension(),
        CompressCertificateJson compression => new CompressCertificateExtension(compression.Algorithms),
        RecordSizeLimitJson limit => new RecordSizeLimitExtension(limit.Limit),
        DelegatedCredentialsJson credentials => new DelegatedCredentialsExtension(FromJson(credentials.Schemes)),
        SessionTicketJson => new SessionTicketExtension(),
        SupportedVersionsJson versions => new SupportedVersionsExtension(FromJson(versions.Versions)),
        PskKeyExchangeModesJson modes => new PskKeyExchangeModesExtension(modes.Modes),
        KeyShareJson shares => new KeyShareExtension(FromJson(shares.Groups)),
        ApplicationSettingsJson alps => new ApplicationSettingsExtension(alps.Protocols, alps.Codepoint),
        EncryptedClientHelloGreaseJson ech => new EncryptedClientHelloGreaseExtension(ech.AeadIds is null ? null : FromJson(ech.AeadIds), ech.PayloadLengths),
        QuicTransportParametersJson => new QuicTransportParametersExtension(),
        RenegotiationInfoJson => new RenegotiationInfoExtension(),
        GreaseJson grease => new GreaseExtension(grease.Body?.Value ?? default),
        RawJson raw => new RawExtension(raw.Codepoint, raw.Body.Value),
        _ => throw new NotSupportedException(extension.GetType().Name),
    };

    private static Http2ProfileJson ToJson(Http2Profile http2) => new(
        [
            .. http2.Preface.Select(static Http2PrefaceFrameJson (frame) => frame switch
            {
                Http2SettingsFrame settings => new Http2SettingsFrameJson([.. settings.Settings.Select(static s => new Http2SettingJson(s.Id, s.Value))]),
                Http2WindowUpdateFrame update => new Http2WindowUpdateFrameJson(update.Increment),
                Http2PriorityFrame priority => new Http2PriorityFrameJson(priority.StreamId, priority.DependencyStreamId, priority.Weight, priority.Exclusive),
                _ => throw new NotSupportedException($"The profile format has no {frame?.GetType().Name ?? "null preface frame"}."),
            }),
        ],
        http2.PseudoHeaderOrder,
        http2.HeadersPriority is { } headersPriority ? ToJson(headersPriority) : null,
        http2.HeadersPriorityOverrides is { } overrides ? Map(overrides, ToJson) : null,
        http2.FirstStreamId,
        http2.Hpack is { } hpack ? new HpackProfileJson(hpack.SplitCookies, hpack.Indexing) : null,
        http2.FlowControl,
        http2.ParallelConnects);

    private static Http2Profile FromJson(Http2ProfileJson http2) => new(
        [
            .. http2.Preface.Select(static Http2PrefaceFrame (frame) => frame switch
            {
                Http2SettingsFrameJson settings => new Http2SettingsFrame([.. settings.Settings.Select(static s => new Http2Setting(s.Id, s.Value))]),
                Http2WindowUpdateFrameJson update => new Http2WindowUpdateFrame(update.Increment),
                Http2PriorityFrameJson priority => new Http2PriorityFrame(priority.StreamId, priority.DependencyStreamId, priority.Weight, priority.Exclusive),
                _ => throw new NotSupportedException(frame.GetType().Name),
            }),
        ],
        http2.PseudoHeaderOrder,
        http2.HeadersPriority is { } headersPriority ? FromJson(headersPriority) : null,
        http2.HeadersPriorityOverrides is { } overrides ? Map(overrides, FromJson) : null,
        http2.FirstStreamId,
        http2.Hpack is { } hpack ? new HpackProfile(hpack.SplitCookies, hpack.Indexing) : null,
        http2.FlowControl,
        http2.ParallelConnects);

    private static Http3ProfileJson ToJson(Http3Profile http3) => new(
        ToJson(http3.Tls),
        new QuicProfileJson(
            [
                .. http3.Quic.TransportParameters.Select(static QuicTransportParameterJson (parameter) => parameter switch
                {
                    QuicIntegerParameter integer => new QuicIntegerParameterJson(integer.Id, integer.Value),
                    QuicRawParameter raw => new QuicRawParameterJson(raw.Id, raw.Value.IsEmpty ? null : new HexBytes(raw.Value)),
                    QuicInitialSourceConnectionIdParameter => new QuicInitialSourceConnectionIdJson(),
                    QuicVersionInformationParameter versions => new QuicVersionInformationJson(versions.AvailableVersions, versions.Shuffle),
                    QuicGreaseParameter grease => new QuicGreaseParameterJson(grease.MinimumLength, grease.MaximumLength),
                    _ => throw new NotSupportedException($"The profile format has no {parameter?.GetType().Name ?? "null transport parameter"}."),
                }),
            ],
            new QuicInitialPacketJson(http3.Quic.InitialPacket.DatagramSize, http3.Quic.InitialPacket.Crypto, http3.Quic.InitialPacket.PacketNumberLengths),
            http3.Quic.ShuffleTransportParameters,
            http3.Quic.SourceConnectionIdLength,
            http3.Quic.MinimumDestinationConnectionIdLength,
            http3.Quic.MaximumDestinationConnectionIdLength,
            http3.Quic.FirstPacketNumber,
            http3.Quic.MinimumPacketNumberLength,
            http3.Quic.SharePacketNumbers,
            http3.Quic.OmitLastStreamLength,
            http3.Quic.InitialRoundTripMilliseconds,
            http3.Quic.SkipPacketNumberOnProbe),
        [.. http3.Settings.Select(static s => new Http3SettingJson(s.Id, s.Value))],
        http3.PseudoHeaderOrder,
        http3.Streams,
        http3.SplitCookies,
        http3.GreaseFrame is { } frame ? new Http3GreaseFrameJson(frame.MinimumLength, frame.MaximumLength) : null,
        http3.SendPriorityUpdates);

    private static Http3Profile FromJson(Http3ProfileJson http3) => new(
        FromJson(http3.Tls),
        new QuicProfile(
            [
                .. http3.Quic.TransportParameters.Select(static QuicTransportParameter (parameter) => parameter switch
                {
                    QuicIntegerParameterJson integer => new QuicIntegerParameter(integer.Id, integer.Value),
                    QuicRawParameterJson raw => new QuicRawParameter(raw.Id, raw.Value?.Value ?? default),
                    QuicInitialSourceConnectionIdJson => new QuicInitialSourceConnectionIdParameter(),
                    QuicVersionInformationJson versions => new QuicVersionInformationParameter(versions.AvailableVersions, versions.Shuffle),
                    QuicGreaseParameterJson grease => new QuicGreaseParameter(grease.MinimumLength, grease.MaximumLength),
                    _ => throw new NotSupportedException(parameter.GetType().Name),
                }),
            ],
            new QuicInitialPacket(http3.Quic.InitialPacket.DatagramSize, http3.Quic.InitialPacket.Crypto, http3.Quic.InitialPacket.PacketNumberLengths),
            http3.Quic.ShuffleTransportParameters,
            http3.Quic.SourceConnectionIdLength,
            http3.Quic.MinimumDestinationConnectionIdLength,
            http3.Quic.MaximumDestinationConnectionIdLength,
            http3.Quic.FirstPacketNumber,
            http3.Quic.MinimumPacketNumberLength,
            http3.Quic.SharePacketNumbers,
            http3.Quic.OmitLastStreamLength,
            http3.Quic.InitialRoundTripMilliseconds,
            http3.Quic.SkipPacketNumberOnProbe),
        [.. http3.Settings.Select(static s => new Http3Setting(s.Id, s.Value))],
        http3.PseudoHeaderOrder,
        http3.Streams,
        http3.SplitCookies,
        http3.GreaseFrame is { } frame ? new Http3GreaseFrame(frame.MinimumLength, frame.MaximumLength) : null,
        http3.SendPriorityUpdates);

    private static Http2HeadersPriorityJson ToJson(Http2HeadersPriority priority) => new(priority.DependencyStreamId, priority.Weight, priority.Exclusive);

    private static Http2HeadersPriority FromJson(Http2HeadersPriorityJson priority) => new(priority.DependencyStreamId, priority.Weight, priority.Exclusive);

    private static HeaderProfileJson ToJson(HeaderProfile headers) => new(
        headers.HeaderOrder,
        headers.Overrides,
        headers.Http1Casing,
        headers.DefaultHeaders,
        headers.OrderMode,
        headers.DefaultHeaderOverrides,
        headers.Http2OnlyHeaders,
        headers.Http1 is { } http1 ? ToJson(http1) : null,
        headers.ClientHints);

    private static HeaderProfile FromJson(HeaderProfileJson headers) => new(
        headers.HeaderOrder,
        headers.Overrides,
        headers.Http1Casing,
        headers.DefaultHeaders,
        headers.OrderMode,
        headers.DefaultHeaderOverrides,
        headers.Http2OnlyHeaders,
        headers.Http1 is { } http1 ? FromJson(http1) : null)
    {
        ClientHints = headers.ClientHints,
    };

    private static Codepoint[] ToJson(IReadOnlyList<ushort> values) => [.. values.Select(static value => new Codepoint(value))];

    private static ushort[] FromJson(IReadOnlyList<Codepoint> values) => [.. values.Select(static value => value.Value)];

    private static GreasePlacement[] ToJson(GreasePlacement grease)
    {
        GreasePlacement[] placements = [.. Enum.GetValues<GreasePlacement>().Where(placement => placement != GreasePlacement.None && grease.HasFlag(placement))];
        return placements.Aggregate(GreasePlacement.None, static (all, placement) => all | placement) == grease
            ? placements
            : throw new NotSupportedException($"The profile format has no GREASE placement {grease}.");
    }

    private static Dictionary<RequestKind, TTo> Map<TFrom, TTo>(IReadOnlyDictionary<RequestKind, TFrom> values, Func<TFrom, TTo> map) =>
        values.ToDictionary(static entry => entry.Key, entry => map(entry.Value));
}
