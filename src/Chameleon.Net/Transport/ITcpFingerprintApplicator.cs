using System.Net.Sockets;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Transport;

/// <summary>Applies whatever part of a <see cref="TransportProfile"/> the current platform allows before the socket connects.</summary>
public interface ITcpFingerprintApplicator
{
    /// <summary>Called for every connection attempt; a host with several addresses can have more than one under way.</summary>
    void Apply(Socket socket, TransportProfile profile);
}
