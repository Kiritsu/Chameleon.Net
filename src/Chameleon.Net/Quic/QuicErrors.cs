namespace Chameleon.Net.Quic;

/// <summary>RFC 9000 §20.1 transport error codes.</summary>
internal static class QuicErrorCode
{
    public const long NoError = 0x00;
    public const long InternalError = 0x01;
    public const long FlowControlError = 0x03;
    public const long StreamLimitError = 0x04;
    public const long StreamStateError = 0x05;
    public const long FinalSizeError = 0x06;
    public const long FrameEncodingError = 0x07;
    public const long TransportParameterError = 0x08;
    public const long ConnectionIdLimitError = 0x09;
    public const long ProtocolViolation = 0x0A;
    public const long CryptoBufferExceeded = 0x0D;
    public const long KeyUpdateError = 0x0E;
    public const long AeadLimitReached = 0x0F;

    /// <summary>RFC 9368.</summary>
    public const long VersionNegotiationError = 0x11;

    /// <summary>Plus the TLS alert.</summary>
    public const long CryptoError = 0x100;
}

/// <summary>The peer broke the protocol, or something failed here: the connection closes with this code.</summary>
internal sealed class QuicTransportException(long code, string message, Exception? inner = null) : Exception(message, inner)
{
    public long Code => code;
}

/// <summary>The connection is gone, whoever closed it.</summary>
/// <param name="code">The transport or application error code of the CONNECTION_CLOSE sent or received, if there was one.</param>
/// <param name="application">Whether <paramref name="code"/> is the application's (HTTP/3's) rather than QUIC's.</param>
internal sealed class QuicConnectionException(string message, long? code = null, bool application = false, bool byPeer = false, Exception? inner = null)
    : IOException(message, inner)
{
    public long? Code => code;

    public bool IsApplicationError => application;

    public bool ByPeer => byPeer;
}

/// <summary>One stream ended abruptly; the connection lives on.</summary>
internal sealed class QuicStreamException(string message, long code, bool byPeer) : IOException(message)
{
    public long Code => code;

    public bool ByPeer => byPeer;
}
