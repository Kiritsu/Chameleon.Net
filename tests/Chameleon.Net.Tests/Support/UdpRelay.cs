using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Chameleon.Net.Tests.Support;

/// <summary>Passes datagrams between one client and a server, and can lose, delay (so reorder), duplicate or rewrite them.</summary>
internal sealed class UdpRelay : IDisposable
{
    private readonly Socket _client = NewSocket();
    private readonly Socket _server = NewSocket();
    private readonly Random _random;
    private readonly double _loss;
    private readonly double _reorder;
    private readonly double _duplicate;
    private EndPoint? _clientAddress;

    /// <param name="seed">The same decisions every run, as far as timing allows.</param>
    public UdpRelay(IPEndPoint server, double loss = 0, double reorder = 0, double duplicate = 0, int seed = 1)
    {
        (_loss, _reorder, _duplicate, _random) = (loss, reorder, duplicate, new Random(seed));
        _server.Connect(server);
        _ = PumpAsync(_client, toServer: true);
        _ = PumpAsync(_server, toServer: false);
    }

    public IPEndPoint EndPoint => (IPEndPoint)_client.LocalEndPoint!;

    /// <summary>What arrived from each side, before anything was done to it.</summary>
    public ConcurrentQueue<(bool FromClient, byte[] Datagram)> Seen { get; } = new();

    /// <summary>Drops everything from now on.</summary>
    public bool Blackhole { get; set; }

    /// <summary>Rewrites a datagram, or drops it by returning null.</summary>
    public Func<bool, byte[], byte[]?>? Filter { get; set; }

    public void SendToClient(byte[] datagram) => _client.SendTo(datagram, _clientAddress!);

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
    }

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ReceiveBufferSize = 4 * 1024 * 1024 };
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private async Task PumpAsync(Socket from, bool toServer)
    {
        var buffer = new byte[65535];
        while (true)
        {
            try
            {
                var received = await from.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0));
                if (toServer)
                {
                    _clientAddress = received.RemoteEndPoint;
                }

                byte[]? datagram = buffer.AsSpan(0, received.ReceivedBytes).ToArray();
                Seen.Enqueue((toServer, datagram));
                datagram = Filter is { } filter ? filter(toServer, datagram) : datagram;
                if (datagram is null || Blackhole || Chance(_loss))
                {
                    continue;
                }

                if (Chance(_reorder))
                {
                    _ = DelayAsync(datagram, toServer);
                }
                else
                {
                    Forward(datagram, toServer);
                }

                if (Chance(_duplicate))
                {
                    Forward(datagram, toServer);
                }
            }
            catch (SocketException)
            {
                // The other side closed its port.
            }
            catch (ObjectDisposedException)
            {
                return;
            }
        }
    }

    private async Task DelayAsync(byte[] datagram, bool toServer)
    {
        await Task.Delay(5);
        try
        {
            Forward(datagram, toServer);
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // Over.
        }
    }

    private void Forward(byte[] datagram, bool toServer)
    {
        if (toServer)
        {
            _server.Send(datagram);
        }
        else
        {
            _client.SendTo(datagram, _clientAddress!);
        }
    }

    private bool Chance(double probability)
    {
        lock (_random)
        {
            return _random.NextDouble() < probability;
        }
    }
}
