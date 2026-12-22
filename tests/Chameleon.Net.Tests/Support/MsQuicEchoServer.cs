using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Chameleon.Net.Tests.Support;

/// <summary>A real QUIC server (MsQuic): sends back what each stream receives.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class MsQuicEchoServer : IAsyncDisposable
{
    public const string Protocol = "echo";

    private readonly QuicListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly CancellationTokenSource _stop = new();
    private readonly TaskCompletionSource<long?> _clientCloseCode = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private MsQuicEchoServer(QuicListener listener, X509Certificate2 certificate)
    {
        _listener = listener;
        _certificate = certificate;
        _ = AcceptAsync();
    }

    public IPEndPoint EndPoint => _listener.LocalEndPoint;

    /// <summary>The application error code the first client to leave closed its connection with.</summary>
    public Task<long?> ClientCloseCode => _clientCloseCode.Task;

    public QuicConnection? LastConnection { get; private set; }

    public static async Task<MsQuicEchoServer> StartAsync(CipherSuitesPolicy? cipherSuites = null, int streams = 100)
    {
        var certificate = TestCertificates.SelfSigned();
        var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = [new SslApplicationProtocol(Protocol)],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultCloseErrorCode = 0x77,
                DefaultStreamErrorCode = 0x78,
                MaxInboundBidirectionalStreams = streams,
                MaxInboundUnidirectionalStreams = 10,
                IdleTimeout = TimeSpan.FromSeconds(20),
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ApplicationProtocols = [new SslApplicationProtocol(Protocol)],
                    ServerCertificate = certificate,
                    CipherSuitesPolicy = cipherSuites,
                },
            }),
        });
        return new MsQuicEchoServer(listener, certificate);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await _listener.DisposeAsync();
        _certificate.Dispose();
        _stop.Dispose();
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            try
            {
                var connection = await _listener.AcceptConnectionAsync(_stop.Token);
                LastConnection = connection;
                _ = ServeAsync(connection);
            }
            catch (Exception exception) when (exception is QuicException or System.Security.Authentication.AuthenticationException)
            {
                // A handshake that failed; the next one may not.
            }
            catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private async Task ServeAsync(QuicConnection connection)
    {
        await using (connection)
        {
            try
            {
                while (true)
                {
                    var stream = await connection.AcceptInboundStreamAsync();
                    _ = EchoAsync(stream);
                }
            }
            catch (QuicException exception)
            {
                _clientCloseCode.TrySetResult(exception.ApplicationErrorCode);
            }
        }
    }

    private static async Task EchoAsync(QuicStream stream)
    {
        await using (stream)
        {
            try
            {
                var buffer = new byte[64 * 1024];
                for (int read; (read = await stream.ReadAsync(buffer)) > 0;)
                {
                    await stream.WriteAsync(buffer.AsMemory(0, read));
                }

                stream.CompleteWrites();
            }
            catch (QuicException)
            {
                // Reset by a test.
            }
        }
    }
}
