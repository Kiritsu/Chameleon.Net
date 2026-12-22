using System.Text.Json.Serialization;

namespace Chameleon.Net.Profiles.Json;

// The file format of JsonProfileSerializer, version 1. These records mirror the profile's, but are the format's own: renaming a public
// member must not change what files say. Members without a default are required. Members a file may leave out have the default the
// profile's own constructor gives them, and an optional value that is null is left out.

/// <param name="Notes">For people, such as what a capture couldn't observe. Not part of the profile.</param>
internal sealed record ClientProfileJson(
    int SchemaVersion,
    ProfileIdentityJson Identity,
    TlsProfileJson Tls,
    Http2ProfileJson Http2,
    HeaderProfileJson Headers,
    WebSocketProfileJson WebSocket,
    TransportProfileJson? Transport = null,
    Http3ProfileJson? Http3 = null,
    IReadOnlyList<string>? Notes = null);

internal sealed record ProfileIdentityJson(string Name, ClientPlatform Platform, string ClientFamily, string Version);

internal sealed record TlsProfileJson(
    IReadOnlyList<Codepoint> CipherSuites,
    IReadOnlyList<TlsExtensionJson> Extensions,
    ExtensionShufflePolicy Shuffle,
    IReadOnlyList<GreasePlacement> Grease);

/// <summary>Extensions go by their IANA names; the ones without a type of their own are <c>raw</c>.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(ServerNameJson), "server_name")]
[JsonDerivedType(typeof(StatusRequestJson), "status_request")]
[JsonDerivedType(typeof(SupportedGroupsJson), "supported_groups")]
[JsonDerivedType(typeof(EcPointFormatsJson), "ec_point_formats")]
[JsonDerivedType(typeof(SignatureAlgorithmsJson), "signature_algorithms")]
[JsonDerivedType(typeof(AlpnJson), "application_layer_protocol_negotiation")]
[JsonDerivedType(typeof(SignedCertificateTimestampJson), "signed_certificate_timestamp")]
[JsonDerivedType(typeof(PaddingJson), "padding")]
[JsonDerivedType(typeof(ExtendedMasterSecretJson), "extended_master_secret")]
[JsonDerivedType(typeof(CompressCertificateJson), "compress_certificate")]
[JsonDerivedType(typeof(RecordSizeLimitJson), "record_size_limit")]
[JsonDerivedType(typeof(DelegatedCredentialsJson), "delegated_credentials")]
[JsonDerivedType(typeof(SessionTicketJson), "session_ticket")]
[JsonDerivedType(typeof(SupportedVersionsJson), "supported_versions")]
[JsonDerivedType(typeof(PskKeyExchangeModesJson), "psk_key_exchange_modes")]
[JsonDerivedType(typeof(KeyShareJson), "key_share")]
[JsonDerivedType(typeof(ApplicationSettingsJson), "application_settings")]
[JsonDerivedType(typeof(EncryptedClientHelloGreaseJson), "encrypted_client_hello_grease")]
[JsonDerivedType(typeof(QuicTransportParametersJson), "quic_transport_parameters")]
[JsonDerivedType(typeof(RenegotiationInfoJson), "renegotiation_info")]
[JsonDerivedType(typeof(GreaseJson), "grease")]
[JsonDerivedType(typeof(RawJson), "raw")]
internal abstract record TlsExtensionJson;

internal sealed record ServerNameJson : TlsExtensionJson;

internal sealed record StatusRequestJson : TlsExtensionJson;

internal sealed record SupportedGroupsJson(IReadOnlyList<Codepoint> Groups) : TlsExtensionJson;

internal sealed record EcPointFormatsJson(IReadOnlyList<byte> Formats) : TlsExtensionJson;

internal sealed record SignatureAlgorithmsJson(IReadOnlyList<Codepoint> Schemes) : TlsExtensionJson;

internal sealed record AlpnJson(IReadOnlyList<string> Protocols) : TlsExtensionJson;

internal sealed record SignedCertificateTimestampJson : TlsExtensionJson;

internal sealed record PaddingJson(int TargetClientHelloLength) : TlsExtensionJson;

internal sealed record ExtendedMasterSecretJson : TlsExtensionJson;

internal sealed record CompressCertificateJson(IReadOnlyList<ushort> Algorithms) : TlsExtensionJson;

internal sealed record RecordSizeLimitJson(ushort Limit) : TlsExtensionJson;

internal sealed record DelegatedCredentialsJson(IReadOnlyList<Codepoint> Schemes) : TlsExtensionJson;

internal sealed record SessionTicketJson : TlsExtensionJson;

internal sealed record SupportedVersionsJson(IReadOnlyList<Codepoint> Versions) : TlsExtensionJson;

internal sealed record PskKeyExchangeModesJson(IReadOnlyList<byte> Modes) : TlsExtensionJson;

internal sealed record KeyShareJson(IReadOnlyList<Codepoint> Groups) : TlsExtensionJson;

/// <param name="Codepoint">Required, unlike the profile's: which of the two a client uses is part of its fingerprint.</param>
internal sealed record ApplicationSettingsJson(IReadOnlyList<string> Protocols, ushort Codepoint) : TlsExtensionJson;

internal sealed record EncryptedClientHelloGreaseJson(IReadOnlyList<Codepoint>? AeadIds = null, IReadOnlyList<int>? PayloadLengths = null) : TlsExtensionJson;

/// <summary>Only in <see cref="Http3ProfileJson.Tls"/>; what it holds is in <see cref="QuicProfileJson"/>.</summary>
internal sealed record QuicTransportParametersJson : TlsExtensionJson;

internal sealed record RenegotiationInfoJson : TlsExtensionJson;

internal sealed record GreaseJson(HexBytes? Body = null) : TlsExtensionJson;

internal sealed record RawJson(ushort Codepoint, HexBytes Body) : TlsExtensionJson;

internal sealed record Http2ProfileJson(
    IReadOnlyList<Http2PrefaceFrameJson> Preface,
    IReadOnlyList<PseudoHeader> PseudoHeaderOrder,
    Http2HeadersPriorityJson? HeadersPriority = null,
    IReadOnlyDictionary<RequestKind, Http2HeadersPriorityJson>? HeadersPriorityOverrides = null,
    uint FirstStreamId = 1,
    HpackProfileJson? Hpack = null,
    Http2FlowControl? FlowControl = null,
    bool ParallelConnects = false);

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(Http2SettingsFrameJson), "settings")]
[JsonDerivedType(typeof(Http2WindowUpdateFrameJson), "window_update")]
[JsonDerivedType(typeof(Http2PriorityFrameJson), "priority")]
internal abstract record Http2PrefaceFrameJson;

internal sealed record Http2SettingsFrameJson(IReadOnlyList<Http2SettingJson> Settings) : Http2PrefaceFrameJson;

internal sealed record Http2SettingJson(ushort Id, uint Value);

internal sealed record Http2WindowUpdateFrameJson(uint Increment) : Http2PrefaceFrameJson;

internal sealed record Http2PriorityFrameJson(uint StreamId, uint DependencyStreamId, byte Weight, bool Exclusive) : Http2PrefaceFrameJson;

internal sealed record Http2HeadersPriorityJson(uint DependencyStreamId, byte Weight, bool Exclusive);

internal sealed record HpackProfileJson(bool SplitCookies = false, HpackIndexing Indexing = HpackIndexing.OkHttp);

internal sealed record HeaderProfileJson(
    IReadOnlyList<string> HeaderOrder,
    IReadOnlyDictionary<RequestKind, IReadOnlyList<string>> Overrides,
    HeaderCasing Http1Casing,
    IReadOnlyDictionary<string, string> DefaultHeaders,
    HeaderOrderMode OrderMode = HeaderOrderMode.ProfileOrder,
    IReadOnlyDictionary<RequestKind, IReadOnlyDictionary<string, string>>? DefaultHeaderOverrides = null,
    IReadOnlyList<string>? Http2OnlyHeaders = null,
    HeaderProfileJson? Http1 = null,
    IReadOnlyDictionary<string, string>? ClientHints = null);

internal sealed record WebSocketProfileJson(
    IReadOnlyList<string> HandshakeHeaderOrder,
    string? PerMessageDeflateOffer = null,
    IReadOnlyList<string>? Alpn = null,
    WebSocketHttp2ProfileJson? Http2 = null);

internal sealed record WebSocketHttp2ProfileJson(IReadOnlyList<string> HeaderOrder, Http2HeadersPriorityJson? HeadersPriority = null);

internal sealed record TransportProfileJson(
    int? InitialWindowSize = null,
    byte? Ttl = null,
    int? MaximumSegmentSize = null,
    IReadOnlyList<TcpOptionKind>? OptionOrder = null);

internal sealed record Http3ProfileJson(
    TlsProfileJson Tls,
    QuicProfileJson Quic,
    IReadOnlyList<Http3SettingJson> Settings,
    IReadOnlyList<PseudoHeader> PseudoHeaderOrder,
    IReadOnlyList<Http3StreamType> Streams,
    bool SplitCookies = false,
    Http3GreaseFrameJson? GreaseFrame = null,
    bool SendPriorityUpdates = false);

/// <summary>Identifier 33 with value 0 stands for a random reserved setting, as in the profile.</summary>
internal sealed record Http3SettingJson(ulong Id, ulong Value);

internal sealed record Http3GreaseFrameJson(int MinimumLength = 0, int MaximumLength = 3);

internal sealed record QuicProfileJson(
    IReadOnlyList<QuicTransportParameterJson> TransportParameters,
    QuicInitialPacketJson InitialPacket,
    bool ShuffleTransportParameters = false,
    int SourceConnectionIdLength = 0,
    int MinimumDestinationConnectionIdLength = 8,
    int MaximumDestinationConnectionIdLength = 8,
    long FirstPacketNumber = 0,
    int MinimumPacketNumberLength = 1,
    bool SharePacketNumbers = false,
    bool OmitLastStreamLength = false,
    int InitialRoundTripMilliseconds = 333,
    bool SkipPacketNumberOnProbe = false);

internal sealed record QuicInitialPacketJson(int DatagramSize, QuicCryptoLayout Crypto = QuicCryptoLayout.InOrder, IReadOnlyList<int>? PacketNumberLengths = null);

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(QuicIntegerParameterJson), "integer")]
[JsonDerivedType(typeof(QuicRawParameterJson), "raw")]
[JsonDerivedType(typeof(QuicInitialSourceConnectionIdJson), "initial_source_connection_id")]
[JsonDerivedType(typeof(QuicVersionInformationJson), "version_information")]
[JsonDerivedType(typeof(QuicGreaseParameterJson), "grease")]
internal abstract record QuicTransportParameterJson;

internal sealed record QuicIntegerParameterJson(ulong Id, ulong Value) : QuicTransportParameterJson;

internal sealed record QuicRawParameterJson(ulong Id, HexBytes? Value = null) : QuicTransportParameterJson;

internal sealed record QuicInitialSourceConnectionIdJson : QuicTransportParameterJson;

internal sealed record QuicVersionInformationJson(IReadOnlyList<uint> AvailableVersions, bool Shuffle = false) : QuicTransportParameterJson;

internal sealed record QuicGreaseParameterJson(int MinimumLength = 0, int MaximumLength = 15) : QuicTransportParameterJson;

/// <summary>Everything a file says must be understood: a member skipped here would be a difference in the fingerprint nobody sees.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true,
    AllowDuplicateProperties = false,
    AllowOutOfOrderMetadataProperties = true,
    AllowTrailingCommas = true,
    ReadCommentHandling = System.Text.Json.JsonCommentHandling.Skip,
    MaxDepth = MaxDepth,
    WriteIndented = true,
    NewLine = "\n",
    Converters =
    [
        typeof(NameConverter<ClientPlatform>), typeof(NameConverter<ExtensionShufflePolicy>), typeof(NameConverter<GreasePlacement>),
        typeof(NameConverter<PseudoHeader>), typeof(NameConverter<RequestKind>), typeof(NameConverter<HpackIndexing>),
        typeof(NameConverter<Http2FlowControl>), typeof(NameConverter<HeaderCasing>), typeof(NameConverter<HeaderOrderMode>),
        typeof(NameConverter<TcpOptionKind>), typeof(NameConverter<Http3StreamType>), typeof(NameConverter<QuicCryptoLayout>),
    ])]
[JsonSerializable(typeof(ClientProfileJson))]
internal sealed partial class ProfileJsonContext : JsonSerializerContext
{
    public const int MaxDepth = 16;
}
