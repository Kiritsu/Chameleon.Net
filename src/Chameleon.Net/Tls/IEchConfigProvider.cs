namespace Chameleon.Net.Tls;

/// <summary>Where real Encrypted ClientHello gets a server's keys from. Browsers take them from the host's HTTPS DNS record;
/// <see cref="DnsOverHttpsEchConfigProvider"/> does the same.</summary>
public interface IEchConfigProvider
{
    /// <summary>Called before each TLS connection to a named host whose profile sends an ECH extension.</summary>
    /// <returns>The host's serialised ECHConfigList (RFC 9849 §4), or empty when it doesn't offer ECH: the connection then sends GREASE ECH and
    /// the host name in clear, as the browser would. Throw if that can't be determined: the connection fails and the name stays private.</returns>
    ValueTask<ReadOnlyMemory<byte>> GetConfigListAsync(string host, int port, CancellationToken cancellationToken = default);
}
