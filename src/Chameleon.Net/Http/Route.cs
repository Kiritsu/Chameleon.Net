using Chameleon.Net.Transport;

namespace Chameleon.Net.Http;

/// <summary>What a pooled connection can be reused for: requests to the same origin through the same proxy (null: direct).</summary>
internal readonly record struct Route(Origin Origin, ProxyServer? Proxy);
