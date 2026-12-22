using System.Net;

namespace Chameleon.Net.Transport;

/// <summary>Looks up the host names connections are opened to: DNS over HTTPS, a hosts table, a pinned address.</summary>
public interface IDnsResolver
{
    /// <summary>The addresses of <paramref name="host"/>, IPv4 and IPv6 together, most preferred first. Never called for address literals.
    /// When the name doesn't exist, return an empty list or throw a <see cref="System.Net.Sockets.SocketException"/>.</summary>
    Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken = default);
}
