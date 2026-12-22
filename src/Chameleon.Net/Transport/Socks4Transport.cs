using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Chameleon.Net.Transport;

/// <summary>SOCKS4, or SOCKS4a when the proxy resolves host names. SOCKS4 carries IPv4 addresses only, so plain SOCKS4 resolves host names
/// locally, through the local resolver rather than the proxy's. Its only credential is a user ID.</summary>
public sealed class Socks4Transport : ITransport
{
    private const byte Version = 4;
    private const byte Connect = 1;
    private const byte Granted = 0x5A;

    private readonly ITransport _toProxy;
    private readonly DnsEndPoint _proxy;
    private readonly byte[] _userId;
    private readonly bool _proxyResolvesHostNames;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve;

    /// <param name="toProxy">How to reach the proxy itself, usually <see cref="TcpTransport"/>, whose resolver then also looks up hosts for plain SOCKS4.</param>
    /// <param name="userId">Sent as the SOCKS4 user ID; none when null.</param>
    /// <param name="proxyResolvesHostNames">SOCKS4a: send host names for the proxy to resolve instead of resolving them here.</param>
    public Socks4Transport(ITransport toProxy, DnsEndPoint proxy, string? userId = null, bool proxyResolvesHostNames = false)
        : this(toProxy, proxy, userId, proxyResolvesHostNames, ResolverOf(toProxy))
    {
    }

    /// <param name="resolve">Looks up a host name for plain SOCKS4. Settable for tests.</param>
    internal Socks4Transport(ITransport toProxy, DnsEndPoint proxy, string? userId, bool proxyResolvesHostNames, Func<string, CancellationToken, Task<IPAddress[]>> resolve)
    {
        ArgumentNullException.ThrowIfNull(toProxy);
        ArgumentNullException.ThrowIfNull(proxy);
        ArgumentNullException.ThrowIfNull(resolve);

        _userId = Encoding.UTF8.GetBytes(userId ?? string.Empty);
        if (_userId.Length > 255 || _userId.Contains((byte)0))
        {
            throw new ArgumentException("SOCKS4 user IDs are limited to 255 bytes and cannot contain NUL.", nameof(userId));
        }

        _toProxy = toProxy;
        _proxy = proxy;
        _proxyResolvesHostNames = proxyResolvesHostNames;
        _resolve = resolve;
    }

    private static Func<string, CancellationToken, Task<IPAddress[]>> ResolverOf(ITransport toProxy) =>
        toProxy is TcpTransport { Resolver: { } resolver }
            ? async (host, cancellationToken) => [.. await resolver.ResolveAsync(host, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false)]
            : static (host, cancellationToken) => Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cancellationToken);

    private string Name => _proxyResolvesHostNames ? "SOCKS4a" : "SOCKS4";

    public async Task<Stream> ConnectAsync(DnsEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        // Before the proxy connection opens: a lookup failure surfaces as it would for a direct connection.
        var request = await ConnectRequestAsync(endpoint, cancellationToken).ConfigureAwait(false);

        var stream = await _toProxy.ConnectAsync(_proxy, cancellationToken).ConfigureAwait(false);
        try
        {
            await using (cancellationToken.Register(static state => ((Stream)state!).Dispose(), stream).ConfigureAwait(false))
            {
                await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
                await ReadReplyAsync(stream, endpoint, cancellationToken).ConfigureAwait(false);
            }

            return stream;
        }
        catch (Exception exception)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            if (exception is IOException)
            {
                throw new HttpRequestException(HttpRequestError.ProxyTunnelError, $"The {Name} proxy {_proxy.Host}:{_proxy.Port} closed the connection.", exception);
            }

            throw;
        }
    }

    /// <summary>VN, CD, DSTPORT, DSTIP, USERID, NUL; SOCKS4a puts 0.0.0.1 in DSTIP and appends the host name and a NUL.</summary>
    private async Task<byte[]> ConnectRequestAsync(DnsEndPoint endpoint, CancellationToken cancellationToken)
    {
        byte[] host = [];
        IPAddress address;
        if (IPAddress.TryParse(endpoint.Host, out var literal))
        {
            address = literal.IsIPv4MappedToIPv6 ? literal.MapToIPv4() : literal;
            if (address.AddressFamily != AddressFamily.InterNetwork)
            {
                throw Failure($"cannot reach {endpoint.Host}: SOCKS4 carries IPv4 addresses only; use a SOCKS5 proxy");
            }
        }
        else if (_proxyResolvesHostNames)
        {
            host = Encoding.ASCII.GetBytes(endpoint.Host);
            if (host.Length > 255)
            {
                throw new ArgumentException("SOCKS4a host names are limited to 255 bytes.", nameof(endpoint));
            }

            address = new IPAddress([0, 0, 0, 1]);
        }
        else
        {
            var addresses = await _resolve(endpoint.Host, cancellationToken).ConfigureAwait(false);
            address = addresses.FirstOrDefault(static candidate => candidate.AddressFamily == AddressFamily.InterNetwork)
                ?? throw Failure($"cannot reach {endpoint.Host}: it has no IPv4 address and SOCKS4 carries IPv4 addresses only; use socks4a or socks5");
        }

        var request = new List<byte> { Version, Connect, (byte)(endpoint.Port >> 8), (byte)endpoint.Port };
        request.AddRange(address.GetAddressBytes());
        request.AddRange(_userId);
        request.Add(0);
        if (host.Length > 0)
        {
            request.AddRange(host);
            request.Add(0);
        }

        return [.. request];
    }

    private async Task ReadReplyAsync(Stream stream, DnsEndPoint endpoint, CancellationToken cancellationToken)
    {
        // VN, CD, then a port and address that CONNECT doesn't need.
        var reply = new byte[8];
        await stream.ReadExactlyAsync(reply, cancellationToken).ConfigureAwait(false);

        // The protocol says 0; some proxies echo the request's version instead.
        if (reply[0] is not (0 or Version))
        {
            throw Failure("sent a malformed reply");
        }

        if (reply[1] != Granted)
        {
            throw Failure($"refused to connect to {endpoint.Host}:{endpoint.Port}: {ReplyText(reply[1])}");
        }
    }

    private static string ReplyText(byte code) => code switch
    {
        0x5B => "request rejected or failed",
        0x5C => "could not reach the client's identd",
        0x5D => "identd reported a different user ID",
        _ => $"error {code}",
    };

    private HttpRequestException Failure(string reason) =>
        new(HttpRequestError.ProxyTunnelError, $"The {Name} proxy {_proxy.Host}:{_proxy.Port} {reason}.");
}
