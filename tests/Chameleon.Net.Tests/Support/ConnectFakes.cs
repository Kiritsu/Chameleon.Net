using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Transport;

namespace Chameleon.Net.Tests.Support;

/// <summary>Answers every lookup with the same addresses and records the names.</summary>
internal sealed class FakeResolver(params IPAddress[] addresses) : IDnsResolver
{
    public ConcurrentQueue<string> Lookups { get; } = new();

    public Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken = default)
    {
        Lookups.Enqueue(host);
        return Task.FromResult<IReadOnlyList<IPAddress>>(addresses);
    }
}

/// <summary>Sees every socket before it connects, so tests can check what became of the attempts.</summary>
internal sealed class RecordingApplicator(Action? onApply = null) : ITcpFingerprintApplicator
{
    public ConcurrentQueue<(Socket Socket, TransportProfile Profile, bool Connected)> Calls { get; } = new();

    public void Apply(Socket socket, TransportProfile profile)
    {
        Calls.Enqueue((socket, profile, socket.Connected));
        onApply?.Invoke();
    }
}
