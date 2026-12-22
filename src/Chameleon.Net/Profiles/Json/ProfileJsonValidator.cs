using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Chameleon.Net.Http;
using Chameleon.Net.Quic;

namespace Chameleon.Net.Profiles.Json;

/// <summary>What the format's types can't express: values no connection could send, or that would only fail, or be sent differently, once
/// connecting. Every error names the member it is about.</summary>
internal static class ProfileJsonValidator
{
    /// <summary>A ClientHello is written as one TLS record.</summary>
    private const int MaxClientHello = 16384;

    private const uint MaxInt31 = 0x7FFFFFFF;

    public static void Validate(ClientProfileJson profile)
    {
        NotBlank(profile.Identity.Name, "$.identity.name");
        NotBlank(profile.Identity.ClientFamily, "$.identity.clientFamily");
        NotBlank(profile.Identity.Version, "$.identity.version");
        Tls(profile.Tls, "$.tls", quic: false);
        Http2(profile.Http2);
        Headers(profile.Headers, "$.headers");
        HeaderNames(profile.WebSocket.HandshakeHeaderOrder, "$.webSocket.handshakeHeaderOrder");
        if (profile.WebSocket.PerMessageDeflateOffer is { } offer)
        {
            HeaderValue(offer, "$.webSocket.perMessageDeflateOffer");
        }

        if (profile.WebSocket.Alpn is { } alpn)
        {
            // Empty is meaningful: no ALPN extension on WebSocket connections.
            Protocols(alpn, "$.webSocket.alpn");
        }

        if (profile.WebSocket.Http2 is { } webSocketHttp2)
        {
            HeaderNames(webSocketHttp2.HeaderOrder, "$.webSocket.http2.headerOrder");
            Priority(webSocketHttp2.HeadersPriority, "$.webSocket.http2.headersPriority");
        }

        if (profile.Http3 is { } http3)
        {
            Http3(http3);
        }

        if (profile.Transport is { } transport)
        {
            Require(transport.InitialWindowSize is null or > 0, "$.transport.initialWindowSize", "must be positive");
            Require(transport.Ttl is null or > 0, "$.transport.ttl", "must be from 1 to 255");
            Require(transport.MaximumSegmentSize is null or (> 0 and <= ushort.MaxValue), "$.transport.maximumSegmentSize", "must be from 1 to 65535");
        }
    }

    private static void Tls(TlsProfileJson tls, string section, bool quic)
    {
        NotEmpty(tls.CipherSuites, $"{section}.cipherSuites");
        var types = new HashSet<int>();
        var groups = tls.Extensions.OfType<SupportedGroupsJson>().FirstOrDefault()?.Groups ?? [];
        for (var i = 0; i < tls.Extensions.Count; i++)
        {
            var path = $"{section}.extensions[{i}]";
            NotNull(tls.Extensions[i], path);
            Require(quic || tls.Extensions[i] is not QuicTransportParametersJson, path, "only belongs in $.http3.tls");
            Extension(tls.Extensions[i], groups, path);
            var type = ProfileJsonMapper.TypeOf(tls.Extensions[i]);
            Require(tls.Extensions[i] is GreaseJson || types.Add(type), path, $"repeats extension {type}, which a ClientHello can carry only once");
        }
    }

    private static void Extension(TlsExtensionJson extension, IReadOnlyList<Codepoint> supportedGroups, string path)
    {
        switch (extension)
        {
            case SupportedGroupsJson groups:
                NotEmpty(groups.Groups, $"{path}.groups");
                break;
            case EcPointFormatsJson formats:
                NotEmpty(formats.Formats, $"{path}.formats");
                Require(formats.Formats.Count <= byte.MaxValue, $"{path}.formats", "has more than 255 entries");
                break;
            case SignatureAlgorithmsJson schemes:
                NotEmpty(schemes.Schemes, $"{path}.schemes");
                break;
            case AlpnJson alpn:
                NotEmpty(alpn.Protocols, $"{path}.protocols");
                Protocols(alpn.Protocols, $"{path}.protocols");
                break;
            case PaddingJson padding:
                Require(padding.TargetClientHelloLength is > 0 and <= MaxClientHello, $"{path}.targetClientHelloLength", $"must be from 1 to {MaxClientHello}");
                break;
            case CompressCertificateJson compression:
                NotEmpty(compression.Algorithms, $"{path}.algorithms");
                Require(compression.Algorithms.Count <= 127, $"{path}.algorithms", "has more than 127 entries");
                break;
            case DelegatedCredentialsJson credentials:
                NotEmpty(credentials.Schemes, $"{path}.schemes");
                break;
            case SupportedVersionsJson versions:
                NotEmpty(versions.Versions, $"{path}.versions");
                // One less than fits, for GREASE.
                Require(versions.Versions.Count <= 126, $"{path}.versions", "has more than 126 entries");
                break;
            case PskKeyExchangeModesJson modes:
                NotEmpty(modes.Modes, $"{path}.modes");
                Require(modes.Modes.Count <= byte.MaxValue, $"{path}.modes", "has more than 255 entries");
                break;
            case KeyShareJson shares:
                for (var i = 0; i < shares.Groups.Count; i++)
                {
                    Require(supportedGroups.Contains(shares.Groups[i]), $"{path}.groups[{i}]", "is not in supported_groups");
                }

                break;
            case ApplicationSettingsJson alps:
                Protocols(alps.Protocols, $"{path}.protocols");
                break;
            case EncryptedClientHelloGreaseJson ech:
                if (ech.AeadIds is { } aeads)
                {
                    NotEmpty(aeads, $"{path}.aeadIds");
                }

                if (ech.PayloadLengths is { } lengths)
                {
                    NotEmpty(lengths, $"{path}.payloadLengths");
                    for (var i = 0; i < lengths.Count; i++)
                    {
                        Require(lengths[i] is > 0 and <= MaxClientHello, $"{path}.payloadLengths[{i}]", $"must be from 1 to {MaxClientHello}");
                    }
                }

                break;
            case GreaseJson grease:
                Require(grease.Body is null || grease.Body.Value.Value.Length <= MaxClientHello, $"{path}.body", "doesn't fit a ClientHello");
                break;
            case RawJson raw:
                Require(raw.Body.Value.Length <= MaxClientHello, $"{path}.body", "doesn't fit a ClientHello");
                break;
        }
    }

    private static void Http3(Http3ProfileJson http3)
    {
        Tls(http3.Tls, "$.http3.tls", quic: true);
        Require(http3.Tls.Extensions.OfType<QuicTransportParametersJson>().Any(), "$.http3.tls.extensions", "has no quic_transport_parameters");
        Require(http3.Tls.Extensions.OfType<AlpnJson>().Any(static alpn => alpn.Protocols.Contains("h3")), "$.http3.tls.extensions", "doesn't offer h3 with ALPN");
        Quic(http3.Quic);

        var settings = new HashSet<ulong>();
        for (var i = 0; i < http3.Settings.Count; i++)
        {
            var path = $"$.http3.settings[{i}]";
            NotNull(http3.Settings[i], path);
            var (id, value) = http3.Settings[i];
            // RFC 9114 §7.2.4: servers close the connection over HTTP/2's settings and repeated ones.
            Require(id is <= QuicVarInt.MaxValue and not (0 or 2 or 3 or 4 or 5), $"{path}.id", "is reserved or too large");
            Require(value <= QuicVarInt.MaxValue, $"{path}.value", "is too large");
            Require((id, value) == (Http3Setting.Grease.Id, Http3Setting.Grease.Value) || settings.Add(id), path, $"repeats setting {id}");
        }

        PseudoHeaders(http3.PseudoHeaderOrder, "$.http3.pseudoHeaderOrder");
        Require(http3.Streams.Contains(Http3StreamType.Control) && http3.Streams.Distinct().Count() == http3.Streams.Count, "$.http3.streams",
            "must list control, and no stream twice");
        if (http3.GreaseFrame is { } grease)
        {
            Lengths(grease.MinimumLength, grease.MaximumLength, "$.http3.greaseFrame");
        }
    }

    private static void Quic(QuicProfileJson quic)
    {
        var ids = new HashSet<ulong>();
        for (var i = 0; i < quic.TransportParameters.Count; i++)
        {
            var path = $"$.http3.quic.transportParameters[{i}]";
            NotNull(quic.TransportParameters[i], path);
            ulong? id = quic.TransportParameters[i] switch
            {
                QuicIntegerParameterJson integer => integer.Id,
                QuicRawParameterJson raw => raw.Id,
                QuicInitialSourceConnectionIdJson => QuicTransportParameterId.InitialSourceConnectionId,
                QuicVersionInformationJson => QuicTransportParameterId.VersionInformation,
                _ => null,
            };
            Require(id is null or <= QuicVarInt.MaxValue, $"{path}.id", "is too large");
            Require(id is null || ids.Add(id.Value), path, $"repeats transport parameter {id}");
            switch (quic.TransportParameters[i])
            {
                case QuicIntegerParameterJson integer:
                    Require(integer.Value <= QuicVarInt.MaxValue, $"{path}.value", "is too large");
                    break;
                case QuicRawParameterJson raw:
                    Require(raw.Value is null || raw.Value.Value.Value.Length <= MaxClientHello, $"{path}.value", "doesn't fit a ClientHello");
                    break;
                case QuicVersionInformationJson versions:
                    Require(versions.AvailableVersions.Count <= MaxClientHello / 4, $"{path}.availableVersions", "doesn't fit a ClientHello");
                    break;
                case QuicGreaseParameterJson grease:
                    Lengths(grease.MinimumLength, grease.MaximumLength, path);
                    break;
            }
        }

        Require(ids.Contains(QuicTransportParameterId.InitialSourceConnectionId), "$.http3.quic.transportParameters", "has no initial_source_connection_id, which servers require");

        // The limits of RFC 9000 §14.1, §17.2 and §7.2.
        Require(quic.InitialPacket.DatagramSize is >= 1200 and <= 65527, "$.http3.quic.initialPacket.datagramSize", "must be from 1200 to 65527");
        var lengths = quic.InitialPacket.PacketNumberLengths ?? [];
        for (var i = 0; i < lengths.Count; i++)
        {
            Require(lengths[i] is >= 1 and <= 4, $"$.http3.quic.initialPacket.packetNumberLengths[{i}]", "must be from 1 to 4");
        }

        Require(quic.MinimumPacketNumberLength is >= 1 and <= 4, "$.http3.quic.minimumPacketNumberLength", "must be from 1 to 4");
        Require(quic.SourceConnectionIdLength is >= 0 and <= 20, "$.http3.quic.sourceConnectionIdLength", "must be from 0 to 20");
        Require(quic.MinimumDestinationConnectionIdLength is >= 8 and <= 20, "$.http3.quic.minimumDestinationConnectionIdLength", "must be from 8 to 20");
        Require(quic.MaximumDestinationConnectionIdLength <= 20 && quic.MaximumDestinationConnectionIdLength >= quic.MinimumDestinationConnectionIdLength,
            "$.http3.quic.maximumDestinationConnectionIdLength", "must be from minimumDestinationConnectionIdLength to 20");
        Require(quic.InitialRoundTripMilliseconds is >= 1 and <= 60_000, "$.http3.quic.initialRoundTripMilliseconds", "must be from 1 to 60000");
        Require(quic.FirstPacketNumber is >= 0 and <= MaxInt31, "$.http3.quic.firstPacketNumber", $"must be from 0 to {MaxInt31}");
    }

    private static void Lengths(int minimum, int maximum, string path)
    {
        Require(minimum >= 0, $"{path}.minimumLength", "must not be negative");
        Require(maximum >= minimum && maximum <= MaxClientHello, $"{path}.maximumLength", $"must be from minimumLength to {MaxClientHello}");
    }

    private static void PseudoHeaders(IReadOnlyList<PseudoHeader> order, string path) =>
        Require(order.Count == 4 && order.Distinct().Count() == 4, path, "must list method, authority, scheme and path once each");

    private static void Http2(Http2ProfileJson http2)
    {
        long window = 65535;
        for (var i = 0; i < http2.Preface.Count; i++)
        {
            var path = $"$.http2.preface[{i}]";
            NotNull(http2.Preface[i], path);
            switch (http2.Preface[i])
            {
                case Http2SettingsFrameJson settings:
                    Settings(settings.Settings, $"{path}.settings");
                    break;
                case Http2WindowUpdateFrameJson update:
                    window += update.Increment;
                    Require(update.Increment > 0 && window <= MaxInt31, $"{path}.increment", $"must be positive and leave the connection window at {MaxInt31} or less");
                    break;
                case Http2PriorityFrameJson priority:
                    Require(priority.StreamId is > 0 and <= MaxInt31, $"{path}.streamId", $"must be from 1 to {MaxInt31}");
                    Require(priority.DependencyStreamId <= MaxInt31, $"{path}.dependencyStreamId", $"must be {MaxInt31} or less");
                    Require(priority.DependencyStreamId != priority.StreamId, $"{path}.dependencyStreamId", "makes the stream depend on itself");
                    break;
            }
        }

        PseudoHeaders(http2.PseudoHeaderOrder, "$.http2.pseudoHeaderOrder");
        Priority(http2.HeadersPriority, "$.http2.headersPriority");
        foreach (var (kind, priority) in http2.HeadersPriorityOverrides ?? new Dictionary<RequestKind, Http2HeadersPriorityJson>())
        {
            NotNull(priority, KindPath("$.http2.headersPriorityOverrides", kind));
            Priority(priority, KindPath("$.http2.headersPriorityOverrides", kind));
        }

        Require(http2.FirstStreamId % 2 == 1 && http2.FirstStreamId <= MaxInt31, "$.http2.firstStreamId", $"must be odd and {MaxInt31} or less");
    }

    /// <summary>The limits of RFC 9113 §6.5.2, past which a server closes the connection.</summary>
    private static void Settings(IReadOnlyList<Http2SettingJson> settings, string path)
    {
        for (var i = 0; i < settings.Count; i++)
        {
            NotNull(settings[i], $"{path}[{i}]");
            var (id, value) = settings[i];
            Require(id != 2 || value <= 1, $"{path}[{i}].value", "must be 0 or 1 for SETTINGS_ENABLE_PUSH");
            Require(id != 4 || value <= MaxInt31, $"{path}[{i}].value", $"must be {MaxInt31} or less for SETTINGS_INITIAL_WINDOW_SIZE");
            Require(id != 5 || value is >= 16384 and <= 16777215, $"{path}[{i}].value", "must be from 16384 to 16777215 for SETTINGS_MAX_FRAME_SIZE");
        }
    }

    private static void Priority(Http2HeadersPriorityJson? priority, string path) =>
        Require(priority is null || priority.DependencyStreamId <= MaxInt31, $"{path}.dependencyStreamId", $"must be {MaxInt31} or less");

    private static void Headers(HeaderProfileJson headers, string path)
    {
        HeaderNames(headers.HeaderOrder, $"{path}.headerOrder");
        foreach (var (kind, order) in headers.Overrides)
        {
            NotNull(order, KindPath($"{path}.overrides", kind));
            HeaderNames(order, KindPath($"{path}.overrides", kind));
        }

        DefaultHeaders(headers.DefaultHeaders, $"{path}.defaultHeaders");
        foreach (var (kind, defaults) in headers.DefaultHeaderOverrides ?? new Dictionary<RequestKind, IReadOnlyDictionary<string, string>>())
        {
            NotNull(defaults, KindPath($"{path}.defaultHeaderOverrides", kind));
            DefaultHeaders(defaults, KindPath($"{path}.defaultHeaderOverrides", kind));
        }

        HeaderNames(headers.Http2OnlyHeaders ?? [], $"{path}.http2OnlyHeaders");
        if (headers.ClientHints is { } hints)
        {
            DefaultHeaders(hints, $"{path}.clientHints");
        }

        if (headers.Http1 is { } http1)
        {
            Require(http1.Http1 is null, $"{path}.http1.http1", "is not allowed: this profile already replaces another on HTTP/1.1");
            Headers(http1, $"{path}.http1");
        }
    }

    private static void HeaderNames(IReadOnlyList<string> names, string path)
    {
        for (var i = 0; i < names.Count; i++)
        {
            Require(names[i] is { } name && HeaderValidation.IsName(name), $"{path}[{i}]", "is not a valid header name");
        }
    }

    private static void DefaultHeaders(IReadOnlyDictionary<string, string> headers, string path)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in headers)
        {
            var member = $"{path}['{name}']";
            Require(HeaderValidation.IsName(name), member, "is not a valid header name");
            Require(names.Add(name), member, "is already there in another casing");
            HeaderValue(value, member);
        }
    }

    private static void HeaderValue(string value, string path)
    {
        NotNull(value, path);
        Require(HeaderValidation.IsValue(value), path, "contains CR, LF or NUL");
    }

    private static void Protocols(IReadOnlyList<string> protocols, string path)
    {
        for (var i = 0; i < protocols.Count; i++)
        {
            Require(protocols[i] is { Length: > 0 and <= byte.MaxValue } protocol && System.Text.Ascii.IsValid(protocol), $"{path}[{i}]",
                "must be from 1 to 255 ASCII characters");
        }
    }

    private static string KindPath(string path, RequestKind kind) => $"{path}.{JsonNamingPolicy.CamelCase.ConvertName(kind.ToString())}";

    private static void NotBlank(string value, string path) => Require(!string.IsNullOrWhiteSpace(value), path, "is empty");

    private static void NotEmpty<T>(IReadOnlyList<T> values, string path) => Require(values.Count > 0, path, "is empty");

    private static void NotNull([NotNull] object? value, string path)
    {
        if (value is null)
        {
            throw Invalid(path, "is null");
        }
    }

    private static void Require(bool valid, string path, string problem)
    {
        if (!valid)
        {
            throw Invalid(path, problem);
        }
    }

    private static JsonException Invalid(string path, string problem) => new($"Invalid profile: {path} {problem}.", path, null, null);
}
