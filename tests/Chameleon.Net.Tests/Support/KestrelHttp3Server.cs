using System.Net;
using System.Net.Quic;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Tests.Support;

/// <summary>Kestrel over TLS on loopback, TCP and UDP on the same port. Announces HTTP/3 with Alt-Svc, as Kestrel does by default.</summary>
internal sealed class KestrelHttp3Server : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2 _certificate;

    private KestrelHttp3Server(WebApplication app, X509Certificate2 certificate, int port)
    {
        _app = app;
        _certificate = certificate;
        EndPoint = new IPEndPoint(IPAddress.Loopback, port);
    }

    public IPEndPoint EndPoint { get; }

    /// <summary>Skips the test where MsQuic isn't available.</summary>
    [SupportedOSPlatformGuard("windows")]
    [SupportedOSPlatformGuard("linux")]
    [SupportedOSPlatformGuard("macos")]
    public static bool IsSupported => QuicListener.IsSupported;

    /// <param name="configureTls">Further TLS options, e.g. to ask for client certificates.</param>
    public static async Task<KestrelHttp3Server> StartAsync(
        Action<WebApplication> map, HttpProtocols protocols = HttpProtocols.Http1AndHttp2AndHttp3, bool altSvc = true, Action<HttpsConnectionAdapterOptions>? configureTls = null)
    {
        Assert.SkipUnless(IsSupported, "MsQuic isn't available.");
        var port = FreePort();
        var certificate = TestCertificates.SelfSigned();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseQuic();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = null;
            options.Listen(IPAddress.Loopback, port, listen =>
            {
                listen.Protocols = protocols;
                listen.DisableAltSvcHeader = !altSvc;
                listen.UseHttps(certificate, tls => configureTls?.Invoke(tls));
            });
        });

        var app = builder.Build();
        map(app);
        await app.StartAsync();
        return new KestrelHttp3Server(app, certificate, port);
    }

    public Uri Url(string pathAndQuery) => new(new Uri($"https://{EndPoint}"), pathAndQuery);

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
        _certificate.Dispose();
    }

    /// <summary>Kestrel doesn't do HTTP/3 next to the others on a port of the system's choice.</summary>
    private static int FreePort()
    {
        while (true)
        {
            using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            tcp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                udp.Bind(tcp.LocalEndPoint!);
                return ((IPEndPoint)tcp.LocalEndPoint!).Port;
            }
            catch (SocketException)
            {
                // Taken over UDP.
            }
        }
    }
}
