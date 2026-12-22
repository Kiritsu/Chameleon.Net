using System.Collections.Concurrent;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Chameleon.Net.Tests.Support;

/// <summary>Sends exactly the bytes a test gives it, for everything a real HTTP/3 server wouldn't do.</summary>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class ScriptedHttp3Server : IAsyncDisposable
{
    /// <summary>A control stream with empty SETTINGS.</summary>
    public static readonly byte[] Control = [0x00, 0x04, 0x00];

    private readonly QuicListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly Func<QuicConnection, Task> _script;
    /// <summary>A stream nobody holds is aborted by the next garbage collection.</summary>
    private static readonly ConditionalWeakTable<QuicConnection, ConcurrentBag<QuicStream>> OpenStreams = [];

    private readonly TaskCompletionSource<long> _clientError = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private ScriptedHttp3Server(QuicListener listener, X509Certificate2 certificate, Func<QuicConnection, Task> script)
    {
        _listener = listener;
        _certificate = certificate;
        _script = script;
        _ = AcceptAsync();
    }

    public IPEndPoint EndPoint => _listener.LocalEndPoint;

    /// <summary>The code the client closed the connection with.</summary>
    public Task<long> ClientError => _clientError.Task;

    public static async Task<ScriptedHttp3Server> StartAsync(Func<QuicConnection, Task> script)
    {
        Assert.SkipUnless(QuicListener.IsSupported, "MsQuic isn't available.");
        var certificate = TestCertificates.SelfSigned();
        var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultCloseErrorCode = 0x100,
                DefaultStreamErrorCode = 0x10C,
                MaxInboundBidirectionalStreams = 100,
                MaxInboundUnidirectionalStreams = 10,
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ApplicationProtocols = [SslApplicationProtocol.Http3],
                    ServerCertificate = certificate,
                },
            }),
        });
        return new ScriptedHttp3Server(listener, certificate, script);
    }

    /// <summary>Answers every request with the same bytes.</summary>
    public static Task<ScriptedHttp3Server> StartAsync(byte[] response, params byte[][] unidirectionalStreams) => StartAsync(async connection =>
    {
        foreach (var bytes in unidirectionalStreams)
        {
            await OpenAsync(connection, bytes);
        }

        while (true)
        {
            var stream = await RequestAsync(connection);
            await stream.WriteAsync(response, completeWrites: true);
        }
    });

    /// <summary>Opens a unidirectional stream and leaves it open.</summary>
    public static async Task<QuicStream> OpenAsync(QuicConnection connection, byte[] bytes)
    {
        var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
        OpenStreams.GetOrCreateValue(connection).Add(stream);
        await stream.WriteAsync(bytes);
        return stream;
    }

    /// <summary>The next request stream, past the client's own unidirectional ones.</summary>
    public static async Task<QuicStream> RequestAsync(QuicConnection connection)
    {
        while (true)
        {
            var stream = await connection.AcceptInboundStreamAsync();
            if (stream.Type == QuicStreamType.Bidirectional)
            {
                return stream;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _listener.DisposeAsync();
        _certificate.Dispose();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                _ = ServeAsync(await _listener.AcceptConnectionAsync());
            }
        }
        catch (Exception exception) when (exception is ObjectDisposedException or QuicException or OperationCanceledException)
        {
            // Disposed.
        }
    }

    private async Task ServeAsync(QuicConnection connection)
    {
        try
        {
            await _script(connection);
            await connection.AcceptInboundStreamAsync();
        }
        catch (QuicException exception)
        {
            _clientError.TrySetResult(exception.ApplicationErrorCode ?? -1);
        }
        catch (Exception exception)
        {
            _clientError.TrySetException(exception);
        }
    }
}
