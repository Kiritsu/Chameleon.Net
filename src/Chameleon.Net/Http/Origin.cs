namespace Chameleon.Net.Http;

public readonly record struct Origin(string Scheme, string Host, int Port)
{
    internal static Origin Of(Uri uri) => new(uri.Scheme, HttpUris.ConnectHost(uri), HttpUris.Port(uri));
}
