using System.Security.Cryptography.X509Certificates;

namespace Chameleon.Net.Tls;

/// <summary>Picks the certificate, with its RSA or ECDSA private key, to present to a server that asks for one; null presents none.
/// The caller keeps ownership of the certificate, which must stay undisposed until the handshake is over.</summary>
public delegate X509Certificate2? ClientCertificateSelector(ClientCertificateRequest request);

/// <summary>A server's request for a client certificate.</summary>
public sealed class ClientCertificateRequest
{
    internal ClientCertificateRequest(string host, int port, IReadOnlyList<X500DistinguishedName> acceptableIssuers)
    {
        Host = host;
        Port = port;
        AcceptableIssuers = acceptableIssuers;
    }

    /// <summary>The target's host name, not a proxy's. The server's certificate has already been validated for it.</summary>
    public string Host { get; }

    public int Port { get; }

    /// <summary>The certificate authorities the server says it accepts; empty when it doesn't say.</summary>
    public IReadOnlyList<X500DistinguishedName> AcceptableIssuers { get; }
}
