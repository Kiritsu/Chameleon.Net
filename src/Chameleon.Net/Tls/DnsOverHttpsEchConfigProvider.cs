using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;

namespace Chameleon.Net.Tls;

/// <summary>Reads ECH configurations from HTTPS DNS records (RFC 9460, RFC 9848) over DNS over HTTPS (RFC 8484), the way Chrome and Firefox get
/// them, from a resolver of your choice:
/// <code>new DnsOverHttpsEchConfigProvider(new Uri("https://cloudflare-dns.com/dns-query"))</code>
/// The resolver learns every host connected to. Answers are kept for their TTL; share one instance between handlers and connectors.</summary>
/// <remarks>Only the ECH configuration is used: addresses still come from the operating system's DNS, which sees the host name, usually in clear.
/// Records that point to another host or port are ignored, since the connection wouldn't go there.</remarks>
public sealed class DnsOverHttpsEchConfigProvider : IEchConfigProvider, IDisposable
{
    private const int MaxEntries = 1024;
    private const string MediaType = "application/dns-message";

    private static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(1);

    private readonly Uri _endpoint;
    private readonly HttpClient _client;
    private readonly bool _ownsClient;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    /// <param name="endpoint">The resolver's https URL. Its own host is never looked up.</param>
    /// <param name="client">Sends the queries, for instance through a proxy or with a <see cref="Http.ChameleonHttpMessageHandler"/>; not disposed
    /// here. By default a plain <see cref="HttpClient"/>, which doesn't look like a browser to the resolver.</param>
    public DnsOverHttpsEchConfigProvider(Uri endpoint, HttpClient? client = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Expected an absolute https URL.", nameof(endpoint));
        }

        _endpoint = endpoint;
        _ownsClient = client is null;
        _client = client ?? new HttpClient(new SocketsHttpHandler { UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(15) })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
    }

    public async ValueTask<ReadOnlyMemory<byte>> GetConfigListAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);

        // Also keeps a client that uses this very provider from asking itself forever.
        if (string.Equals(host, _endpoint.IdnHost, StringComparison.OrdinalIgnoreCase))
        {
            return default;
        }

        // RFC 9460 §9.1: other ports have their own record.
        var name = host.TrimEnd('.');
        name = port == 443 ? name : string.Create(CultureInfo.InvariantCulture, $"_{port}._https.{name}");
        lock (_lock)
        {
            if (_entries.TryGetValue(name, out var entry) && !entry.IsExpired)
            {
                return entry.ConfigList;
            }
        }

        var (configList, lifetime) = HttpsRecord.ReadEchConfigList(await QueryAsync(HttpsRecord.Query(name), cancellationToken).ConfigureAwait(false), port);
        lock (_lock)
        {
            if (_entries.Count >= MaxEntries && !_entries.ContainsKey(name))
            {
                _entries.Remove(_entries.MinBy(static candidate => candidate.Value.ReceivedAt).Key);
            }

            _entries[name] = new Entry(configList, Stopwatch.GetTimestamp(), lifetime < MaxLifetime ? lifetime : MaxLifetime);
        }

        return configList;
    }

    public void Dispose()
    {
        if (_ownsClient)
        {
            _client.Dispose();
        }
    }

    private async Task<byte[]> QueryAsync(byte[] query, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
        {
            Content = new ByteArrayContent(query),
            Version = HttpVersion.Version20,
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(MediaType);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaType));

        using var response = await _client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
    }

    private sealed record Entry(byte[] ConfigList, long ReceivedAt, TimeSpan Lifetime)
    {
        public bool IsExpired => Stopwatch.GetElapsedTime(ReceivedAt) >= Lifetime;
    }
}
