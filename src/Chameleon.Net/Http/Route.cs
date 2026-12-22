using Chameleon.Net.Profiles;
using Chameleon.Net.Transport;

namespace Chameleon.Net.Http;

/// <summary>What a pooled connection can be reused for: requests to the same origin through the same proxy (null: direct) that asked for the
/// same profile (null: none in particular, so the profile selector chose the connection's).</summary>
internal readonly record struct Route(Origin Origin, ProxyServer? Proxy, ClientProfile? Profile = null);
