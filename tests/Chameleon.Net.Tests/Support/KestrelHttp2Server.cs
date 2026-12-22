using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Chameleon.Net.Tests.Support;

/// <summary>Kestrel on loopback: cleartext HTTP/2 only (prior knowledge), or TLS when given a certificate.</summary>
internal sealed class KestrelHttp2Server : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly Uri _baseAddress;
    private readonly StrongBox<int> _connections;

    private KestrelHttp2Server(WebApplication app, Uri baseAddress, StrongBox<int> connections)
    {
        _app = app;
        _baseAddress = baseAddress;
        _connections = connections;
    }

    /// <summary>TCP connections accepted so far, whether or not a request used them.</summary>
    public int ConnectionCount => Volatile.Read(ref _connections.Value);

    /// <param name="certificate">When set, TLS with this certificate (HTTP/1.1 and HTTP/2 via ALPN) instead of cleartext HTTP/2.</param>
    /// <param name="configureTls">Further TLS options, e.g. to ask for client certificates.</param>
    /// <param name="onAccepted">Runs before the TLS handshake, or the HTTP/2 preface, of each connection (numbered from 1); an exception
    /// closes the connection.</param>
    public static async Task<KestrelHttp2Server> StartAsync(
        Action<WebApplication> map, int maxStreamsPerConnection = 100, X509Certificate2? certificate = null,
        Action<HttpsConnectionAdapterOptions>? configureTls = null, Func<int, Task>? onAccepted = null)
    {
        var connections = new StrongBox<int>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.Http2.MaxStreamsPerConnection = maxStreamsPerConnection;
            options.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Use(next => async connection =>
                {
                    var number = Interlocked.Increment(ref connections.Value);
                    if (onAccepted is not null)
                    {
                        await onAccepted(number);
                    }

                    await next(connection);
                });
                if (certificate is null)
                {
                    listen.Protocols = HttpProtocols.Http2;
                }
                else
                {
                    listen.Protocols = HttpProtocols.Http1AndHttp2;
                    listen.UseHttps(certificate, tls => configureTls?.Invoke(tls));
                }
            });
        });

        var app = builder.Build();
        map(app);
        await app.StartAsync();

        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return new KestrelHttp2Server(app, new Uri(address), connections);
    }

    public Uri Url(string pathAndQuery) => new(_baseAddress, pathAndQuery);

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
