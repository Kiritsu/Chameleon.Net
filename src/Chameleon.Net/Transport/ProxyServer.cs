using System.Net;

namespace Chameleon.Net.Transport;

/// <summary>A proxy and the credentials used on it. Compared by value, so connections through the same proxy are found again whichever
/// <see cref="IWebProxy"/> instance named it. Credentials count: many providers pick the exit address from the user name.</summary>
internal sealed record ProxyServer(string Scheme, string Host, int Port, string? UserName, string? Password)
{
    public DnsEndPoint Endpoint => new(Host, Port);

    public NetworkCredential? Credentials => UserName is null ? null : new NetworkCredential(UserName, Password);

    /// <summary>Without the credentials, so they can't end up in logs or messages.</summary>
    public override string ToString() => $"{Scheme}://{Host}:{Port}";
}
