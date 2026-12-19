using System.Net;

namespace Chameleon.Net.Transport;

/// <summary>A tunnel that says which proxy it goes through, so TLS session tickets can be kept apart per proxy.</summary>
internal sealed class ProxiedTransport(ITransport tunnel, ProxyServer proxy) : ITransport
{
    public ProxyServer Proxy { get; } = proxy;

    public Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default) => tunnel.ConnectAsync(endpoint, cancellationToken);
}
