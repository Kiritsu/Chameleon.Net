using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Transport;

/// <summary>Direct TCP. A host with several addresses is raced as in Happy Eyeballs (RFC 8305): IPv6 and IPv4 alternate, each attempt gets
/// a short head start over the next, and the first to connect wins. A dead address costs a fraction of a second, not the connect timeout.</summary>
public sealed class TcpTransport : ITransport
{
    private readonly Action<Socket>? _configure;

    public TcpTransport()
        : this(null)
    {
    }

    /// <param name="resolver">Looks up host names; the OS when null.</param>
    /// <param name="localAddress">Address to connect from; the OS picks one when null. Only targets of the same address family can be reached.</param>
    public TcpTransport(IDnsResolver? resolver, IPAddress? localAddress = null)
        : this(resolver, localAddress, null)
    {
    }

    private TcpTransport(IDnsResolver? resolver, IPAddress? localAddress, Action<Socket>? configure)
    {
        Resolver = resolver;
        LocalAddress = localAddress;
        _configure = configure;
    }

    /// <summary>Null means the OS.</summary>
    internal IDnsResolver? Resolver { get; }

    /// <summary>Null means the OS picks one.</summary>
    internal IPAddress? LocalAddress { get; }

    /// <summary>RFC 8305's Connection Attempt Delay, at its recommended value. Settable for tests.</summary>
    internal TimeSpan AttemptDelay { get; init; } = TimeSpan.FromMilliseconds(250);

    public async Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        var addresses = await AddressesAsync(endpoint, cancellationToken).ConfigureAwait(false);
        var socket = await RaceAsync(endpoint, addresses, cancellationToken).ConfigureAwait(false);
        return new NetworkStream(socket, ownsSocket: true);
    }

    /// <summary>The same transport, shaping each socket after <paramref name="profile"/> before it connects.</summary>
    internal TcpTransport WithFingerprint(ITcpFingerprintApplicator applicator, TransportProfile profile) =>
        new(Resolver, LocalAddress, socket => applicator.Apply(socket, profile)) { AttemptDelay = AttemptDelay };

    /// <summary>Alternates address families, starting with that of the first address; otherwise keeps the resolver's order.</summary>
    internal static List<IPAddress> Interleave(IEnumerable<IPAddress> addresses)
    {
        var distinct = addresses.Select(static a => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).Distinct().ToList();
        var preferred = distinct.Where(a => a.AddressFamily == distinct[0].AddressFamily).ToList();
        var others = distinct.Except(preferred).ToList();

        var interleaved = new List<IPAddress>(distinct.Count);
        for (var i = 0; i < Math.Max(preferred.Count, others.Count); i++)
        {
            interleaved.AddRange(preferred.Skip(i).Take(1));
            interleaved.AddRange(others.Skip(i).Take(1));
        }

        return interleaved;
    }

    /// <summary>Where to try to connect, in order; never empty.</summary>
    internal async Task<List<IPAddress>> AddressesAsync(DnsEndPoint endpoint, CancellationToken cancellationToken)
    {
        IReadOnlyList<IPAddress> found;
        if (IPAddress.TryParse(endpoint.Host, out var literal))
        {
            found = [literal];
        }
        else if (Resolver is null)
        {
            found = await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            // WaitAsync: a resolver that ignores the token must not outlast the connect timeout.
            found = await Resolver.ResolveAsync(endpoint.Host, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        if (found.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound, $"No address found for {endpoint.Host}.");
        }

        var addresses = Interleave(found);
        if (endpoint.AddressFamily != AddressFamily.Unspecified)
        {
            addresses.RemoveAll(address => address.AddressFamily != endpoint.AddressFamily);
        }

        if (LocalAddress is not null)
        {
            addresses.RemoveAll(address => address.AddressFamily != LocalAddress.AddressFamily);
        }

        return addresses.Count > 0
            ? addresses
            : throw new SocketException((int)SocketError.AddressFamilyNotSupported,
                $"{endpoint.Host} has no address of the required family{(LocalAddress is null ? string.Empty : $" to reach from {LocalAddress}")}: {string.Join(", ", found)}.");
    }

    private async Task<Socket> RaceAsync(DnsEndPoint endpoint, List<IPAddress> addresses, CancellationToken cancellationToken)
    {
        using var race = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var attempts = new List<Task<(IPAddress Address, Socket? Socket, SocketException? Failure)>>();
        var failures = new List<(IPAddress Address, SocketException Exception)>();
        try
        {
            var next = 0;
            while (true)
            {
                // Reached at the start, when the head start is over and as soon as an attempt fails.
                if (next < addresses.Count)
                {
                    attempts.Add(AttemptAsync(new IPEndPoint(addresses[next++], endpoint.Port), race.Token));
                }

                if (attempts.Count == 0)
                {
                    throw Failure(endpoint, failures);
                }

                var headStart = next < addresses.Count ? Task.Delay(AttemptDelay, race.Token) : null;
                var completed = await Task.WhenAny(headStart is null ? attempts : [.. attempts, headStart]).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (completed == headStart)
                {
                    continue;
                }

                var attempt = (Task<(IPAddress Address, Socket? Socket, SocketException? Failure)>)completed;
                attempts.Remove(attempt);
                var (address, socket, failure) = await attempt.ConfigureAwait(false);
                if (socket is not null)
                {
                    return socket;
                }

                failures.Add((address, failure!));
            }
        }
        finally
        {
            await race.CancelAsync().ConfigureAwait(false);
            foreach (var loser in attempts)
            {
                _ = DiscardAsync(loser);
            }
        }
    }

    /// <summary>Connection failures are results; anything else (cancellation, a throwing applicator) is an exception and ends the race.</summary>
    private async Task<(IPAddress Address, Socket? Socket, SocketException? Failure)> AttemptAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        Socket? socket = null;
        try
        {
            socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            _configure?.Invoke(socket);
            if (LocalAddress is not null)
            {
                socket.Bind(new IPEndPoint(LocalAddress, 0));
            }

            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
            return (endpoint.Address, socket, null);
        }
        catch (SocketException exception)
        {
            socket?.Dispose();
            return (endpoint.Address, null, exception);
        }
        catch
        {
            socket?.Dispose();
            throw;
        }
    }

    /// <summary>A loser may still have connected before the cancellation reached it.</summary>
    private static async Task DiscardAsync(Task<(IPAddress Address, Socket? Socket, SocketException? Failure)> attempt)
    {
        await ((Task)attempt).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (attempt.IsCompletedSuccessfully)
        {
            (await attempt.ConfigureAwait(false)).Socket?.Dispose();
        }
    }

    /// <summary>Carries the last error code, like a connect that tries addresses in turn, and says what happened to each address.</summary>
    private static SocketException Failure(DnsEndPoint endpoint, List<(IPAddress Address, SocketException Exception)> failures) =>
        new((int)failures[^1].Exception.SocketErrorCode,
            $"Could not connect to {endpoint.Host}:{endpoint.Port}. {string.Join("; ", failures.Select(static f => $"{f.Address}: {f.Exception.SocketErrorCode}"))}.");
}
