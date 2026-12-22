using System.Diagnostics;
using Chameleon.Net.Profiles;
using Chameleon.Net.Transport;
using Org.BouncyCastle.Tls.Crypto;

namespace Chameleon.Net.Tls;

/// <summary>A TLS 1.3 NewSessionTicket plus the resumption PSK derived from it (RFC 8446 §4.6.1).</summary>
internal sealed record SessionTicket(byte[] Identity, byte[] Psk, int PrfAlgorithm, int CryptoHashAlgorithm, uint AgeAdd, long ReceivedAt, TimeSpan Lifetime)
{
    /// <summary>RFC 8446 caps ticket lifetimes at 7 days.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(7);

    public bool IsExpired => Stopwatch.GetElapsedTime(ReceivedAt) >= Lifetime;

    /// <summary>Ticket age in milliseconds plus the server's age_add, modulo 2^32.</summary>
    public uint ObfuscatedAge => unchecked((uint)(long)Stopwatch.GetElapsedTime(ReceivedAt).TotalMilliseconds + AgeAdd);

    public int HashLength => TlsCryptoUtilities.GetHashOutputSize(CryptoHashAlgorithm);
}

/// <summary>TLS 1.3 session tickets, per host and port. Everything given the same instance resumes each other's sessions: pass one
/// through <see cref="ChameleonOptions.TlsSessionCache"/> to a <see cref="Http.ChameleonHttpMessageHandler"/> and a
/// <see cref="WebSockets.ChameleonWebSocketConnector"/> to behave like a single OkHttpClient (one Conscrypt session cache) serving
/// both REST calls and WebSockets.</summary>
/// <remarks>Each ticket is used once, as BoringSSL (Chrome, Conscrypt) does. Tickets are also kept apart per profile instance (an ALPN
/// variant made with WithAlpn counts as its original), so a ticket never links connections made under different profiles, even ones
/// with identical ClientHellos such as Chromium and Edge; per certificate validator, because a resumed session skips certificate
/// validation: a ticket obtained under a lax validator must not let a stricter one connect unchecked; per proxy (with its credentials),
/// because a resumed session would tell the server that two exit addresses are the same client; and per client certificate configuration,
/// because a resumed session keeps the identity the client proved when it began.</remarks>
public sealed class TlsSessionCache
{
    private const int MaxTicketsPerKey = 8;

    /// <summary>Rotating proxies, or the user names that pick their exits, would otherwise grow the cache forever.</summary>
    internal const int MaxKeys = 1024;

    private readonly Lock _lock = new();
    private readonly Dictionary<Key, Entry> _entries = [];
    private long _clock;

    /// <summary>For tests.</summary>
    internal int KeyCount
    {
        get
        {
            lock (_lock)
            {
                return _entries.Count;
            }
        }
    }

    /// <param name="proxy">The proxy the connection went through; null when direct.</param>
    /// <param name="clientIdentity"><see cref="ClientCertificateSource.SessionScope"/>; null without client certificates.</param>
    internal void Add(string host, int port, TlsProfile profile, IServerCertificateValidator validator, SessionTicket ticket, ProxyServer? proxy = null, object? clientIdentity = null)
    {
        var key = KeyOf(host, port, profile, validator, proxy, clientIdentity);
        lock (_lock)
        {
            if (!_entries.TryGetValue(key, out var entry))
            {
                if (_entries.Count >= MaxKeys)
                {
                    _entries.Remove(_entries.MinBy(static candidate => candidate.Value.LastAdded).Key);
                }

                _entries[key] = entry = new Entry();
            }

            entry.LastAdded = ++_clock;
            entry.Tickets.Enqueue(ticket);
            if (entry.Tickets.Count > MaxTicketsPerKey)
            {
                entry.Tickets.Dequeue();
            }
        }
    }

    internal SessionTicket? Take(string host, int port, TlsProfile profile, IServerCertificateValidator validator, ProxyServer? proxy = null, object? clientIdentity = null)
    {
        var key = KeyOf(host, port, profile, validator, proxy, clientIdentity);
        lock (_lock)
        {
            if (!_entries.TryGetValue(key, out var entry))
            {
                return null;
            }

            SessionTicket? found = null;
            while (found is null && entry.Tickets.TryDequeue(out var ticket))
            {
                found = ticket.IsExpired ? null : ticket;
            }

            if (entry.Tickets.Count == 0)
            {
                _entries.Remove(key);
            }

            return found;
        }
    }

    // TlsProfile equality compares its lists by reference, so distinct profile instances never share a key.
    private static Key KeyOf(string host, int port, TlsProfile profile, IServerCertificateValidator validator, ProxyServer? proxy, object? clientIdentity) =>
        new(host, port, profile.SessionScope ?? profile, validator, proxy, clientIdentity);

    private readonly record struct Key(string Host, int Port, TlsProfile Scope, IServerCertificateValidator Validator, ProxyServer? Proxy, object? ClientIdentity);

    private sealed class Entry
    {
        public Queue<SessionTicket> Tickets { get; } = new();

        /// <summary>Position in the order of additions; the entry added to longest ago is evicted first.</summary>
        public long LastAdded { get; set; }
    }
}
