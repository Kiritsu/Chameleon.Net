namespace Chameleon.Net.Tls;

/// <summary>A connection was given up rather than sending the host name in clear: the ECH configuration couldn't be obtained or used, or the
/// server rejected it again after its own correction.</summary>
public sealed class EncryptedClientHelloException : IOException
{
    public EncryptedClientHelloException(string message)
        : base(message)
    {
    }

    public EncryptedClientHelloException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}
