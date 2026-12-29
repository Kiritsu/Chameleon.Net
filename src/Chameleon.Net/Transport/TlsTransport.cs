using System.Net;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tls;

namespace Chameleon.Net.Transport;

/// <summary>TLS to an HTTPS proxy, with the client's own ClientHello: the proxy, and anyone on the way to it, sees the profile too.
/// ALPN offers <c>http/1.1</c> alone, since the requests to the proxy are HTTP/1.1. Client certificates are for the target: a proxy that
/// asks for one gets none.</summary>
internal sealed class TlsTransport(ITransport inner, ITlsConnectionFactory tlsConnectionFactory, TlsProfile profile) : ITransport
{
    private readonly ITlsConnectionFactory _tlsConnectionFactory =
        tlsConnectionFactory is BouncyCastleTlsConnectionFactory factory ? factory.WithoutClientCertificates() : tlsConnectionFactory;

    private readonly TlsProfile _profile = profile.WithAlpn(["http/1.1"]);

    public async Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        try
        {
            var connection = await _tlsConnectionFactory.ConnectAsync(inner, endpoint.Host, endpoint.Port, _profile, cancellationToken).ConfigureAwait(false);
            return connection.Stream;
        }
        catch (IOException exception)
        {
            // Named here: further up it would read as a failed handshake with the target.
            throw new HttpRequestException(HttpRequestError.SecureConnectionError,
                $"The TLS handshake with the proxy {endpoint.Host}:{endpoint.Port} failed.", exception);
        }
    }
}
