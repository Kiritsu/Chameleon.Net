using System.Net;
using System.Net.Sockets;
using Chameleon.Net.Profiles;
using Chameleon.Net.Quic;
using Chameleon.Net.Tls;
using Chameleon.Net.Transport;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Security;

namespace Chameleon.Net.Http.Http3;

/// <summary>Opens HTTP/3 connections, trying IPv6 and IPv4 a moment apart (RFC 8305). Always direct: nothing here knows about proxies,
/// so callers must not come here with one.</summary>
/// <param name="tls">What the TCP side uses: the same certificate checks, session tickets and client certificates apply here.</param>
/// <param name="direct">Decides the addresses to connect to and from.</param>
internal sealed class Http3Connector(BouncyCastleTlsConnectionFactory tls, TcpTransport direct, SecureRandom random, ILogger logger)
{
    private const int MaxAddresses = 4;

    private static readonly TimeSpan AttemptDelay = TimeSpan.FromMilliseconds(250);

    private readonly ClientHelloEncoder _encoder = new(random);


    /// <param name="service">Where to connect. The certificate must be the origin's all the same (RFC 7838 §2.1).</param>
    /// <exception cref="IOException">The handshake failed.</exception>
    /// <exception cref="SocketException">The name doesn't resolve, or UDP isn't available.</exception>
    public async Task<Http3Connection> ConnectAsync(Route route, ClientProfile profile, AlternativeService service, CancellationToken cancellationToken)
    {
        // Only GREASE ECH exists over QUIC so far. Where TCP would encrypt the host name, HTTP/3 must not show it, nor when that isn't known.
        if (await tls.EchConfigAsync(route.Origin.Host, route.Origin.Port, profile.Tls, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new EncryptedClientHelloException($"{route.Origin.Host} has an ECH configuration, which HTTP/3 connections don't support.");
        }

        var found = await direct.AddressesAsync(new DnsEndPoint(service.Host, service.Port), cancellationToken).ConfigureAwait(false);
        IPAddress[] addresses = [.. found.Take(MaxAddresses)];
        var quic = await RaceAsync(addresses, address => ConnectAsync(route.Origin, profile.Http3!, new IPEndPoint(address, service.Port), cancellationToken), cancellationToken)
            .ConfigureAwait(false);
        var connection = await Http3Connection.OpenAsync(route, profile, quic, logger, cancellationToken).ConfigureAwait(false);
        Log.Connected(logger, route.Origin.Host, service.Port, profile.Identity.Name, Http3Connection.Alpn, quic.SessionResumed);
        return connection;

        Task<QuicConnection> ConnectAsync(Origin origin, Http3Profile http3, IPEndPoint endpoint, CancellationToken token)
        {
            var hello = profile.QuicSessionTls();
            var resume = tls.ResumeSessions && hello.Extensions.OfType<PskKeyExchangeModesExtension>().Any();
            var identity = tls.ClientCertificates?.SessionScope;
            var clientCertificates = tls.ClientCertificates?.ForConnection(origin.Host, origin.Port);
            Action<SessionTicket>? onTicket = resume ? ticket =>
            {
                if (clientCertificates is not { SessionIsReusable: false })
                {
                    tls.SessionCache.Add(origin.Host, origin.Port, hello, tls.CertificateValidator, ticket, clientIdentity: identity);
                }
            } : null;
            return QuicConnection.ConnectAsync(
                endpoint,
                new QuicConnectionOptions(
                    origin.Host,
                    hello,
                    http3.Quic,
                    _encoder.ForConnection(),
                    tls.CertificateValidator,
                    random,
                    resume ? tls.SessionCache.Take(origin.Host, origin.Port, hello, tls.CertificateValidator, clientIdentity: identity) : null,
                    onTicket)
                {
                    ClientCertificates = clientCertificates,
                    LocalAddress = direct.LocalAddress,
                },
                token);
        }
    }


    /// <summary>Starts the next address when the last one failed or took too long; the first connection wins and the others are closed.</summary>
    private static async Task<QuicConnection> RaceAsync(IPAddress[] addresses, Func<IPAddress, Task<QuicConnection>> connect, CancellationToken cancellationToken)
    {
        var attempts = new List<Task<QuicConnection>>();
        Exception? failure = null;
        try
        {
            for (var next = 0; next < addresses.Length || attempts.Count > 0;)
            {
                if (next < addresses.Length)
                {
                    attempts.Add(connect(addresses[next++]));
                }

                using var stopDelay = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var delay = Task.Delay(next < addresses.Length ? AttemptDelay : Timeout.InfiniteTimeSpan, stopDelay.Token);
                var done = await Task.WhenAny(attempts.Append(delay)).ConfigureAwait(false);
                await stopDelay.CancelAsync().ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (done is not Task<QuicConnection> attempt)
                {
                    continue;
                }

                attempts.Remove(attempt);
                try
                {
                    return await attempt.ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is IOException or SocketException)
                {
                    // The first address is the resolver's favourite: its failure tells the most.
                    failure ??= exception;
                }
            }
        }
        finally
        {
            foreach (var loser in attempts)
            {
                _ = loser.ContinueWith(
                    static finished =>
                    {
                        if (finished.IsCompletedSuccessfully)
                        {
                            finished.Result.Dispose();
                        }
                        else
                        {
                            // Observed: nobody else will.
                            _ = finished.Exception;
                        }
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.None,
                    TaskScheduler.Default);
            }
        }

        throw failure!;
    }
}
