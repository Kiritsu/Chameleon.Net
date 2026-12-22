namespace Chameleon.Net.Profiles;

/// <summary>QUIC fingerprint: what a server, or anyone on the path (Initial packets are readable by all), sees before HTTP/3 starts.</summary>
/// <param name="TransportParameters">In emission order, unless <paramref name="ShuffleTransportParameters"/>. They also set the receive
/// windows and limits this client enforces. Must include <see cref="QuicInitialSourceConnectionIdParameter"/>.</param>
/// <param name="ShuffleTransportParameters">Draw a new order per connection, as Chrome does.</param>
/// <param name="InitialPacket">How the ClientHello is packed into the first datagrams.</param>
/// <param name="SourceConnectionIdLength">Length of the connection ID the client picks for itself; 0 (Chrome) for none.</param>
/// <param name="MinimumDestinationConnectionIdLength">Shortest random destination connection ID of the first packet (RFC 9000 requires 8).</param>
/// <param name="MaximumDestinationConnectionIdLength">Longest one. The length is drawn per connection.</param>
/// <param name="FirstPacketNumber">Packet number of the first packet.</param>
/// <param name="MinimumPacketNumberLength">Bytes a packet number takes at least, 1 to 4.</param>
/// <param name="SharePacketNumbers">Number Initial, Handshake and 1-RTT packets in one sequence, as Chrome does, rather than each from
/// <paramref name="FirstPacketNumber"/>.</param>
/// <param name="OmitLastStreamLength">Let a packet's last STREAM frame run to its end without a length, as Chrome does.</param>
/// <param name="InitialRoundTripMilliseconds">Assumed until the server's first answer: the ClientHello is repeated after three times as
/// long, then twice that, and so on. RFC 9002 suggests 333; Chrome takes 100.</param>
/// <param name="SkipPacketNumberOnProbe">Leave out a packet number before a packet repeated for want of an answer, as Chrome does.</param>
public sealed record QuicProfile(
    IReadOnlyList<QuicTransportParameter> TransportParameters,
    QuicInitialPacket InitialPacket,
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

/// <param name="DatagramSize">UDP payload of the datagrams carrying Initial packets, padding included (RFC 9000 requires 1200), and the
/// largest datagram the connection sends.</param>
/// <param name="Crypto">How the ClientHello's bytes are laid out in them.</param>
/// <param name="PacketNumberLengths">Bytes the packet number takes in the first packet, the second and so on, where it isn't the shortest
/// that will do.</param>
public sealed record QuicInitialPacket(
    int DatagramSize,
    QuicCryptoLayout Crypto = QuicCryptoLayout.InOrder,
    IReadOnlyList<int>? PacketNumberLengths = null);

public enum QuicCryptoLayout
{
    /// <summary>One CRYPTO frame per packet, in order, then padding.</summary>
    InOrder,

    /// <summary>quiche's <c>QuicChaosProtector</c>: each packet's CRYPTO frame is cut into pieces, sent out of order among PING and
    /// PADDING frames. A ClientHello too long for one packet is shared out evenly, its start and its end going first.</summary>
    ChromiumChaos,
}

/// <summary>One entry of the quic_transport_parameters extension.</summary>
public abstract record QuicTransportParameter;

/// <summary>A parameter whose value is an integer, sent in its shortest form.</summary>
public sealed record QuicIntegerParameter(ulong Id, ulong Value) : QuicTransportParameter;

/// <summary>A parameter sent as-is; one without a value (grease_quic_bit, disable_active_migration) is a flag.</summary>
public sealed record QuicRawParameter(ulong Id, ReadOnlyMemory<byte> Value = default) : QuicTransportParameter;

/// <summary>initial_source_connection_id, whose value is the connection's own.</summary>
public sealed record QuicInitialSourceConnectionIdParameter() : QuicTransportParameter;

/// <summary>version_information (RFC 9368): the version in use, then those available. An entry of 0x0A0A0A0A is replaced per connection by
/// a random reserved version (0x?A?A?A?A).</summary>
/// <param name="Shuffle">Draw a new order of the available versions per connection.</param>
public sealed record QuicVersionInformationParameter(IReadOnlyList<uint> AvailableVersions, bool Shuffle = false) : QuicTransportParameter;

/// <summary>A reserved parameter (31 * N + 27) with a random identifier and random contents.</summary>
public sealed record QuicGreaseParameter(int MinimumLength = 0, int MaximumLength = 15) : QuicTransportParameter;
