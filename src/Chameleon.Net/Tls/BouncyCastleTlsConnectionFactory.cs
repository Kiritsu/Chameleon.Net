using System.Net;
using System.Runtime.ExceptionServices;
using Chameleon.Net.Profiles;
using Chameleon.Net.Transport;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Chameleon.Net.Tls;

public sealed class BouncyCastleTlsConnectionFactory : ITlsConnectionFactory
{
    private readonly ITlsClientFactory _clientFactory;
    private readonly IClientHelloEncoder _encoder;
    private readonly IServerCertificateValidator _certificateValidator;
    private readonly SecureRandom _random;

    /// <summary>Offer TLS 1.3 session tickets from earlier connections to the same host, as BoringSSL-based clients (Chrome, OkHttp on
    /// Conscrypt) do. Only for profiles that list psk_key_exchange_modes. On by default.</summary>
    public bool ResumeSessions { get; init; } = true;

    /// <summary>Where tickets are kept. Share one instance between factories to let their connections resume each other's sessions.</summary>
    public TlsSessionCache SessionCache { get; init => field = value ?? throw new ArgumentNullException(nameof(value)); } = new();

    /// <summary>Answers servers that ask for a client certificate; null sends none.</summary>
    internal ClientCertificateSource? ClientCertificates { get; init; }

    /// <summary>Turns on real Encrypted ClientHello, for profiles that send an ECH extension. Null (the default) sends GREASE ECH and looks nothing
    /// up. Needs <see cref="ProfileTlsClientFactory"/> and <see cref="ClientHelloEncoder"/>.</summary>
    public IEchConfigProvider? EchConfigProvider { get; init; }

    /// <summary>Profile-driven client hello, OS trust store validation.</summary>
    public BouncyCastleTlsConnectionFactory()
        : this(new SecureRandom())
    {
    }

    private BouncyCastleTlsConnectionFactory(SecureRandom random)
        : this(new ProfileTlsClientFactory(), new ClientHelloEncoder(random), new SystemCertificateValidator(), random)
    {
    }

    public BouncyCastleTlsConnectionFactory(
        ITlsClientFactory clientFactory,
        IClientHelloEncoder encoder,
        IServerCertificateValidator certificateValidator,
        SecureRandom random)
    {
        ArgumentNullException.ThrowIfNull(clientFactory);
        ArgumentNullException.ThrowIfNull(encoder);
        ArgumentNullException.ThrowIfNull(certificateValidator);
        ArgumentNullException.ThrowIfNull(random);

        _clientFactory = clientFactory;
        _encoder = encoder;
        _certificateValidator = certificateValidator;
        _random = random;
    }

    /// <summary>The same factory for connections that must not present the client certificates.</summary>
    internal BouncyCastleTlsConnectionFactory WithoutClientCertificates() => ClientCertificates is null
        ? this
        : new BouncyCastleTlsConnectionFactory(_clientFactory, _encoder, _certificateValidator, _random)
        {
            ResumeSessions = ResumeSessions,
            SessionCache = SessionCache,
            EchConfigProvider = EchConfigProvider,
        };

    public async Task<TlsConnection> ConnectAsync(ITransport transport, string host, int port, TlsProfile profile, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentException.ThrowIfNullOrEmpty(host);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, IPEndPoint.MaxPort);
        ArgumentNullException.ThrowIfNull(profile);

        var ech = await EchConfigAsync(host, port, profile, cancellationToken).ConfigureAwait(false);
        var proxy = (transport as ProxiedTransport)?.Proxy;
        var ticket = ResumeSessions && profile.Extensions.OfType<PskKeyExchangeModesExtension>().Any() ? SessionCache.Take(host, port, profile, _certificateValidator, proxy, ClientCertificates?.SessionScope) : null;
        try
        {
            return await HandshakeAsync(transport, host, port, profile, ticket, ech, cancellationToken).ConfigureAwait(false);
        }
        catch (EchRejectedException rejected)
        {
            return await RetryEchAsync(transport, host, port, profile, rejected, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>One handshake, or two when the first may have failed over its session ticket.</summary>
    private async Task<TlsConnection> HandshakeAsync(
        ITransport transport, string host, int port, TlsProfile profile, SessionTicket? ticket, EchConfig? ech, CancellationToken cancellationToken)
    {
        try
        {
            return await HandshakeOnceAsync(transport, host, port, profile, ticket, ech, cancellationToken).ConfigureAwait(false);
        }
        catch (TicketRejectedException rejected)
        {
            // A server that rejects the ticket should fall back to a full handshake; one that aborts before its ServerHello instead gets a
            // fresh connection without it. Failures after the ServerHello (certificate, handshake errors) aren't the ticket's doing.
            if (cancellationToken.IsCancellationRequested)
            {
                ExceptionDispatchInfo.Throw(rejected.InnerException!);
            }

            return await HandshakeOnceAsync(transport, host, port, profile, ticket: null, ech, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The config to encrypt the ClientHello with, or null for GREASE ECH.</summary>
    private async Task<EchConfig?> EchConfigAsync(string host, int port, TlsProfile profile, CancellationToken cancellationToken)
    {
        if (EchConfigProvider is null
            || IPAddress.TryParse(host, out _)
            || !profile.Extensions.OfType<EncryptedClientHelloGreaseExtension>().Any()
            || !profile.Extensions.OfType<ServerNameExtension>().Any()
            || !profile.Extensions.OfType<SupportedVersionsExtension>().Any(static extension => extension.Versions.Contains((ushort)0x0304)))
        {
            return null;
        }

        try
        {
            var list = await EchConfigProvider.GetConfigListAsync(host, port, cancellationToken).ConfigureAwait(false);
            return list.IsEmpty ? null : EchConfig.Select(list.Span);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new EncryptedClientHelloException($"Getting the ECH configuration of {host} failed: {exception.Message}", exception);
        }
    }

    /// <summary>RFC 9849 §6.1.6: a server that proved to be the public name may replace the config, once, or turn ECH off by not sending a usable
    /// one. Any other failure ends the connection attempt, or an attacker could make the client reveal the host name.</summary>
    private async Task<TlsConnection> RetryEchAsync(
        ITransport transport, string host, int port, TlsProfile profile, EchRejectedException rejected, CancellationToken cancellationToken)
    {
        if (rejected.RetryConfigs is { } replacement)
        {
            try
            {
                return await HandshakeAsync(transport, host, port, profile, rejected.Ticket, replacement, cancellationToken).ConfigureAwait(false);
            }
            catch (EchRejectedException again) when (again.RetryConfigs is not null)
            {
                throw new EncryptedClientHelloException($"{host} rejected ECH again, with the configuration it had just sent.", again);
            }
            catch (EchRejectedException again)
            {
                rejected = again;
            }
        }

        return await HandshakeAsync(transport, host, port, profile, rejected.Ticket, ech: null, cancellationToken).ConfigureAwait(false);
    }

    private async Task<TlsConnection> HandshakeOnceAsync(
        ITransport transport, string host, int port, TlsProfile profile, SessionTicket? ticket, EchConfig? echConfig, CancellationToken cancellationToken)
    {
        var stream = await transport.ConnectAsync(new DnsEndPoint(host, port), cancellationToken).ConfigureAwait(false);
        ChameleonTlsClientProtocol? protocol = null;
        try
        {
            var proxy = (transport as ProxiedTransport)?.Proxy;
            var clientCertificates = ClientCertificates?.ForConnection(host, port);
            Action<SessionTicket>? onTicket = ResumeSessions ? received =>
            {
                if (clientCertificates is not { SessionIsReusable: false })
                {
                    SessionCache.Add(host, port, profile, _certificateValidator, received, proxy, ClientCertificates?.SessionScope);
                }
            } : null;
            // One set of GREASE values and one extension order per connection, so a retried ClientHello (after HelloRetryRequest) matches the first.
            var encoder = _encoder is ClientHelloEncoder shared ? shared.ForConnection() : _encoder;
            var ech = echConfig is null ? null : new EchHandshake(echConfig, profile, _random);
            protocol = new ChameleonTlsClientProtocol(profile, encoder, ticket, onTicket) { Ech = ech };
            var client = _clientFactory.Create(profile, host, new BcTlsCrypto(_random), _certificateValidator);
            if (client is ProfileTlsClient profileClient)
            {
                profileClient.Resumption = ticket;
                profileClient.ClientCertificates = clientCertificates;
                profileClient.Ech = ech;
            }

            if (ech is not null && (client is not ProfileTlsClient || encoder is not ClientHelloEncoder.ConnectionEncoder))
            {
                throw new NotSupportedException($"{nameof(EchConfigProvider)} needs {nameof(ProfileTlsClientFactory)} and {nameof(ClientHelloEncoder)}.");
            }

            // The handshake's socket reads honour the token; disposing the stream also covers transports that ignore it.
            await using var abort = cancellationToken.Register(static state => ((Stream)state!).Dispose(), stream).ConfigureAwait(false);
            var tls = new NonBlockingTlsStream(protocol, stream);
            await tls.HandshakeAsync(client, cancellationToken).ConfigureAwait(false);

            return new TlsConnection(tls, protocol.NegotiatedApplicationProtocol, protocol.SessionResumed)
            {
                EncryptedClientHelloAccepted = ech is { Status: EchStatus.Accepted },
            };
        }
        catch (Exception exception)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            if (protocol?.Ech is { RejectionAuthenticated: true } rejected && !cancellationToken.IsCancellationRequested)
            {
                throw new EchRejectedException(rejected.RetryConfigs is { } list ? EchConfig.Select(list) : null, ticket, exception);
            }

            if (ticket is not null && exception is IOException && protocol is { ServerHelloReceived: false })
            {
                throw new TicketRejectedException(exception);
            }

            throw;
        }
    }

    /// <summary>The server rejected ECH and authenticated as the public name.</summary>
    /// <param name="retryConfigs">The usable config it sent instead; null when it sent none, which turns ECH off.</param>
    /// <param name="ticket">Still unused: the server couldn't read the hello it was in.</param>
    private sealed class EchRejectedException(EchConfig? retryConfigs, SessionTicket? ticket, Exception inner) : IOException(inner.Message, inner)
    {
        public EchConfig? RetryConfigs => retryConfigs;

        public SessionTicket? Ticket => ticket;
    }

    /// <summary>A handshake that offered a ticket failed before the server's first answer.</summary>
    private sealed class TicketRejectedException(Exception inner) : IOException(inner.Message, inner);
}
