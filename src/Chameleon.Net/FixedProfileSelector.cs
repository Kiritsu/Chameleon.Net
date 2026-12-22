using Chameleon.Net.Http;
using Chameleon.Net.Profiles;

namespace Chameleon.Net;

/// <summary>Every connection uses the same profile.</summary>
public sealed class FixedProfileSelector : IProfileSelector
{
    public FixedProfileSelector(ClientProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        Profile = profile;
    }

    internal ClientProfile Profile { get; }

    public ClientProfile SelectForConnection(Origin origin) => Profile;
}
