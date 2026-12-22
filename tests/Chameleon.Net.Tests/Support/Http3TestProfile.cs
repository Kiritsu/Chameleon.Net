using Chameleon.Net.Profiles;

namespace Chameleon.Net.Tests.Support;

/// <summary>A made-up HTTP/3 fingerprint, for tests about the protocol rather than about any browser.</summary>
internal static class Http3TestProfile
{
    public static TlsProfile Tls(IReadOnlyList<ushort>? cipherSuites = null, IReadOnlyList<ushort>? groups = null, IReadOnlyList<ushort>? keyShares = null, string alpn = "h3") => new(
        cipherSuites ?? [0x1301, 0x1302, 0x1303],
        [
            new ServerNameExtension(),
            new SupportedGroupsExtension(groups ?? [0x001D, 0x0017, 0x0018]),
            new SignatureAlgorithmsExtension([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]),
            new AlpnExtension([alpn]),
            new SupportedVersionsExtension([0x0304]),
            new PskKeyExchangeModesExtension([1]),
            new KeyShareExtension(keyShares ?? [0x001D]),
            new QuicTransportParametersExtension(),
        ],
        ExtensionShufflePolicy.None,
        GreasePlacement.None);

    public static QuicProfile Quic(
        long streamWindow = 1024 * 1024,
        long connectionWindow = 4 * 1024 * 1024,
        int idleTimeout = 30_000,
        int sourceConnectionIdLength = 0,
        QuicCryptoLayout crypto = QuicCryptoLayout.InOrder) => new(
        [
            new QuicIntegerParameter(0x01, (ulong)idleTimeout),
            new QuicIntegerParameter(0x03, 1472),
            new QuicIntegerParameter(0x04, (ulong)connectionWindow),
            new QuicIntegerParameter(0x05, (ulong)streamWindow),
            new QuicIntegerParameter(0x06, (ulong)streamWindow),
            new QuicIntegerParameter(0x07, (ulong)streamWindow),
            new QuicIntegerParameter(0x08, 100),
            new QuicIntegerParameter(0x09, 103),
            new QuicInitialSourceConnectionIdParameter(),
            new QuicGreaseParameter(),
            new QuicVersionInformationParameter([0x0A0A0A0A, 1]),
        ],
        new QuicInitialPacket(1250, crypto),
        ShuffleTransportParameters: true,
        SourceConnectionIdLength: sourceConnectionIdLength);

    public static Http3Profile Http3(QuicProfile? quic = null, TlsProfile? tls = null, IReadOnlyList<Http3Setting>? settings = null) => new(
        tls ?? Tls(),
        quic ?? Quic(),
        settings ?? [new(0x01, 65536), new(0x06, 262144), new(0x07, 100), Http3Setting.Grease],
        [PseudoHeader.Method, PseudoHeader.Authority, PseudoHeader.Scheme, PseudoHeader.Path],
        [Http3StreamType.Control, Http3StreamType.QpackEncoder, Http3StreamType.QpackDecoder],
        SplitCookies: true);
}
