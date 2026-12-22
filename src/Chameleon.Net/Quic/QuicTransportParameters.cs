using System.Security.Cryptography;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Quic;

/// <summary>RFC 9000 §18.2 and later identifiers.</summary>
internal static class QuicTransportParameterId
{
    public const long OriginalDestinationConnectionId = 0x00;
    public const long MaxIdleTimeout = 0x01;
    public const long StatelessResetToken = 0x02;
    public const long MaxUdpPayloadSize = 0x03;
    public const long InitialMaxData = 0x04;
    public const long InitialMaxStreamDataBidiLocal = 0x05;
    public const long InitialMaxStreamDataBidiRemote = 0x06;
    public const long InitialMaxStreamDataUni = 0x07;
    public const long InitialMaxStreamsBidi = 0x08;
    public const long InitialMaxStreamsUni = 0x09;
    public const long AckDelayExponent = 0x0A;
    public const long MaxAckDelay = 0x0B;
    public const long DisableActiveMigration = 0x0C;
    public const long PreferredAddress = 0x0D;
    public const long ActiveConnectionIdLimit = 0x0E;
    public const long InitialSourceConnectionId = 0x0F;
    public const long RetrySourceConnectionId = 0x10;
    public const long VersionInformation = 0x11;
    public const long MaxDatagramFrameSize = 0x20;

    /// <summary>draft-ietf-quic-ack-frequency.</summary>
    public const long MinAckDelay = 0xFF04DE1B;

    /// <summary>RFC 9287.</summary>
    public const long GreaseQuicBit = 0x2AB2;
}

/// <summary>What this client told the server, read back from the profile: the limits it then has to enforce.</summary>
internal sealed class QuicLocalParameters
{
    private readonly Dictionary<long, long> _integers = [];
    private readonly HashSet<long> _present = [];

    public QuicLocalParameters(QuicProfile profile)
    {
        foreach (var parameter in profile.TransportParameters)
        {
            switch (parameter)
            {
                case QuicIntegerParameter { Id: <= QuicVarInt.MaxValue, Value: <= QuicVarInt.MaxValue } integer:
                    _integers[(long)integer.Id] = (long)integer.Value;
                    _present.Add((long)integer.Id);
                    break;
                case QuicRawParameter { Id: <= QuicVarInt.MaxValue } raw:
                    _present.Add((long)raw.Id);
                    break;
                case QuicInitialSourceConnectionIdParameter:
                    _present.Add(QuicTransportParameterId.InitialSourceConnectionId);
                    break;
                case QuicVersionInformationParameter or QuicGreaseParameter:
                    break;
                default:
                    throw new ArgumentException($"Transport parameter {parameter} is not valid.", nameof(profile));
            }
        }

        if (!Has(QuicTransportParameterId.InitialSourceConnectionId))
        {
            throw new ArgumentException("The QUIC profile lacks QuicInitialSourceConnectionIdParameter, which servers require.", nameof(profile));
        }
    }

    public TimeSpan MaxIdleTimeout => TimeSpan.FromMilliseconds(Math.Min(Integer(QuicTransportParameterId.MaxIdleTimeout, 0), int.MaxValue));

    public int MaxUdpPayloadSize => (int)Math.Clamp(Integer(QuicTransportParameterId.MaxUdpPayloadSize, 65527), 1200, 65527);

    public long InitialMaxData => Integer(QuicTransportParameterId.InitialMaxData, 0);

    /// <summary>For streams the client opened: every request.</summary>
    public long InitialMaxStreamDataBidiLocal => Integer(QuicTransportParameterId.InitialMaxStreamDataBidiLocal, 0);

    public long InitialMaxStreamDataBidiRemote => Integer(QuicTransportParameterId.InitialMaxStreamDataBidiRemote, 0);

    public long InitialMaxStreamDataUni => Integer(QuicTransportParameterId.InitialMaxStreamDataUni, 0);

    public long InitialMaxStreamsBidi => Integer(QuicTransportParameterId.InitialMaxStreamsBidi, 0);

    public long InitialMaxStreamsUni => Integer(QuicTransportParameterId.InitialMaxStreamsUni, 0);

    public int AckDelayExponent => (int)Math.Min(Integer(QuicTransportParameterId.AckDelayExponent, 3), 20);

    public TimeSpan MaxAckDelay => TimeSpan.FromMilliseconds(Math.Min(Integer(QuicTransportParameterId.MaxAckDelay, 25), 1 << 14));

    public int ActiveConnectionIdLimit => (int)Math.Clamp(Integer(QuicTransportParameterId.ActiveConnectionIdLimit, 2), 2, 64);

    public bool AcceptsDatagrams => Integer(QuicTransportParameterId.MaxDatagramFrameSize, 0) > 0;

    public bool AcceptsAckFrequency => Has(QuicTransportParameterId.MinAckDelay);

    public bool AcceptsGreasedQuicBit => Has(QuicTransportParameterId.GreaseQuicBit);

    private bool Has(long id) => _present.Contains(id);

    private long Integer(long id, long fallback) => _integers.GetValueOrDefault(id, fallback);
}

/// <summary>The server's transport parameters, validated.</summary>
internal sealed class QuicPeerParameters
{
    public ReadOnlyMemory<byte>? OriginalDestinationConnectionId { get; private set; }

    public ReadOnlyMemory<byte>? InitialSourceConnectionId { get; private set; }

    public ReadOnlyMemory<byte>? RetrySourceConnectionId { get; private set; }

    public ReadOnlyMemory<byte>? StatelessResetToken { get; private set; }

    public TimeSpan MaxIdleTimeout { get; private set; }

    public long MaxUdpPayloadSize { get; private set; } = 65527;

    public long InitialMaxData { get; private set; }

    public long InitialMaxStreamDataBidiLocal { get; private set; }

    public long InitialMaxStreamDataBidiRemote { get; private set; }

    public long InitialMaxStreamDataUni { get; private set; }

    public long InitialMaxStreamsBidi { get; private set; }

    public long InitialMaxStreamsUni { get; private set; }

    public int AckDelayExponent { get; private set; } = 3;

    public TimeSpan MaxAckDelay { get; private set; } = TimeSpan.FromMilliseconds(25);

    /// <exception cref="QuicTransportException">TRANSPORT_PARAMETER_ERROR for anything malformed, repeated or out of range.</exception>
    public static QuicPeerParameters Parse(ReadOnlySpan<byte> extension)
    {
        var parameters = new QuicPeerParameters();
        var seen = new HashSet<long>();
        var reader = new QuicReader(extension, QuicErrorCode.TransportParameterError);
        while (!reader.IsEmpty)
        {
            var id = reader.ReadVarInt();
            var value = reader.ReadBytes(reader.ReadVarInt());
            if (!seen.Add(id))
            {
                throw Invalid(id, "is repeated");
            }

            parameters.Set(id, value);
        }

        return parameters;
    }

    private void Set(long id, ReadOnlySpan<byte> value)
    {
        switch (id)
        {
            case QuicTransportParameterId.OriginalDestinationConnectionId:
                OriginalDestinationConnectionId = ConnectionId(id, value);
                break;
            case QuicTransportParameterId.InitialSourceConnectionId:
                InitialSourceConnectionId = ConnectionId(id, value);
                break;
            case QuicTransportParameterId.RetrySourceConnectionId:
                RetrySourceConnectionId = ConnectionId(id, value);
                break;
            case QuicTransportParameterId.StatelessResetToken:
                StatelessResetToken = value.Length == 16 ? value.ToArray() : throw Invalid(id, "is not 16 bytes");
                break;
            case QuicTransportParameterId.MaxIdleTimeout:
                MaxIdleTimeout = TimeSpan.FromMilliseconds(Math.Min(Integer(id, value, 0, QuicVarInt.MaxValue), int.MaxValue));
                break;
            case QuicTransportParameterId.MaxUdpPayloadSize:
                MaxUdpPayloadSize = Integer(id, value, 1200, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.InitialMaxData:
                InitialMaxData = Integer(id, value, 0, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.InitialMaxStreamDataBidiLocal:
                InitialMaxStreamDataBidiLocal = Integer(id, value, 0, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.InitialMaxStreamDataBidiRemote:
                InitialMaxStreamDataBidiRemote = Integer(id, value, 0, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.InitialMaxStreamDataUni:
                InitialMaxStreamDataUni = Integer(id, value, 0, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.InitialMaxStreamsBidi:
                InitialMaxStreamsBidi = Integer(id, value, 0, 1L << 60);
                break;
            case QuicTransportParameterId.InitialMaxStreamsUni:
                InitialMaxStreamsUni = Integer(id, value, 0, 1L << 60);
                break;
            case QuicTransportParameterId.AckDelayExponent:
                AckDelayExponent = (int)Integer(id, value, 0, 20);
                break;
            case QuicTransportParameterId.MaxAckDelay:
                MaxAckDelay = TimeSpan.FromMilliseconds(Integer(id, value, 0, (1 << 14) - 1));
                break;
            case QuicTransportParameterId.ActiveConnectionIdLimit:
                Integer(id, value, 2, QuicVarInt.MaxValue);
                break;
            case QuicTransportParameterId.DisableActiveMigration when !value.IsEmpty:
                throw Invalid(id, "is not empty");
            case QuicTransportParameterId.VersionInformation:
                var versions = new QuicReader(value, QuicErrorCode.TransportParameterError);
                if (versions.ReadUInt32() != QuicPacketHeader.Version1 || versions.Remaining % 4 != 0)
                {
                    throw new QuicTransportException(QuicErrorCode.VersionNegotiationError, "The server claims another QUIC version is in use.");
                }

                break;
        }
    }

    private static long Integer(long id, ReadOnlySpan<byte> value, long minimum, long maximum)
    {
        if (!QuicVarInt.TryRead(value, out var integer, out var length) || length != value.Length)
        {
            throw Invalid(id, "is not an integer");
        }

        return integer >= minimum && integer <= maximum ? integer : throw Invalid(id, $"is out of range ({integer})");
    }

    private static ReadOnlyMemory<byte> ConnectionId(long id, ReadOnlySpan<byte> value) =>
        value.Length <= QuicPacketHeader.MaxConnectionIdLength ? value.ToArray() : throw Invalid(id, "is too long");

    private static QuicTransportException Invalid(long id, string problem) =>
        new(QuicErrorCode.TransportParameterError, $"Transport parameter 0x{id:x} {problem}.");
}

internal static class QuicTransportParameterEncoder
{
    private const uint ReservedVersion = 0x0A0A0A0A;

    /// <summary>Builds the extension for one connection: draws GREASE and, if the profile shuffles, the order.</summary>
    public static byte[] Encode(QuicProfile profile, ReadOnlySpan<byte> sourceConnectionId)
    {
        var parameters = profile.TransportParameters.ToArray();
        if (profile.ShuffleTransportParameters)
        {
            RandomNumberGenerator.Shuffle(parameters.AsSpan());
        }

        var encoded = new List<byte>(128);
        foreach (var parameter in parameters)
        {
            var (id, value) = parameter switch
            {
                QuicIntegerParameter integer => ((long)integer.Id, Integer((long)integer.Value)),
                QuicRawParameter raw => ((long)raw.Id, raw.Value.ToArray()),
                QuicInitialSourceConnectionIdParameter => (QuicTransportParameterId.InitialSourceConnectionId, sourceConnectionId.ToArray()),
                QuicVersionInformationParameter versions => (QuicTransportParameterId.VersionInformation, VersionInformation(versions)),
                QuicGreaseParameter grease => (GreaseId(), RandomNumberGenerator.GetBytes(
                    RandomNumberGenerator.GetInt32(grease.MinimumLength, grease.MaximumLength + 1))),
                _ => throw new NotSupportedException($"Transport parameter {parameter.GetType().Name} is not supported."),
            };
            QuicVarInt.Write(encoded, id);
            QuicVarInt.Write(encoded, value.Length);
            encoded.AddRange(value);
        }

        return [.. encoded];
    }

    /// <summary>31 * N + 27 over the whole 62-bit range, as quiche and neqo draw it.</summary>
    private static long GreaseId() => (31 * RandomInt64((QuicVarInt.MaxValue - 27) / 31)) + 27;

    private static long RandomInt64(long exclusiveMaximum) =>
        (long)(BitConverter.ToUInt64(RandomNumberGenerator.GetBytes(8)) % (ulong)exclusiveMaximum);

    private static byte[] Integer(long value)
    {
        var bytes = new byte[QuicVarInt.Length(value)];
        QuicVarInt.Write(bytes, value);
        return bytes;
    }

    private static byte[] VersionInformation(QuicVersionInformationParameter parameter)
    {
        var bytes = new byte[4 + (4 * parameter.AvailableVersions.Count)];
        var writer = new QuicWriter(bytes);
        writer.WriteUInt32(QuicPacketHeader.Version1);
        var available = parameter.AvailableVersions.ToArray();
        if (parameter.Shuffle)
        {
            RandomNumberGenerator.Shuffle(available.AsSpan());
        }

        foreach (var version in available)
        {
            writer.WriteUInt32(version == ReservedVersion
                ? (BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)) & 0xF0F0F0F0) | ReservedVersion
                : version);
        }

        return bytes;
    }
}
