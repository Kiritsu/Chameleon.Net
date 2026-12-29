using System.Net.Sockets;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Transport;

/// <summary>Sets <see cref="TransportProfile.Ttl"/> (the hop limit over IPv6) and nothing else: it is the only part of the profile managed
/// sockets control. The segment size and the option order belong to the OS, and so does the initial window: a receive buffer size only
/// bounds it, while changing the window scale and turning off the OS's buffer tuning.</summary>
public sealed class TtlFingerprintApplicator : ITcpFingerprintApplicator
{
    public void Apply(Socket socket, TransportProfile profile)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Ttl is { } ttl)
        {
            socket.Ttl = ttl;
        }
    }
}
