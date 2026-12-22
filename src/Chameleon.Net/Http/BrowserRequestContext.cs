using System.Net;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Http;

/// <summary>What a browser knows about one request besides the request itself: the page that started it, the redirects it went through and
/// the client hints servers asked for. Only made for requests that opted in, and only acts on profiles that send Sec-Fetch-Site or have
/// client hints; everything else is built as if it didn't exist.
/// <para>Follows Fetch, Fetch Metadata, Referrer Policy (the default strict-origin-when-cross-origin) and Client Hints. Checked against
/// Edge 159 and Firefox 162 on Windows, which agree except where a comment says otherwise.</para></summary>
internal sealed class BrowserRequestContext
{
    /// <summary>Travels with the request, so that the connections it may be replayed on need not know about it.</summary>
    private static readonly HttpRequestOptionsKey<BrowserRequestContext> Key = new("Chameleon.Net.BrowserRequestContext");

    /// <summary>Longer referrers are cut to the origin (Referrer Policy).</summary>
    private const int MaxReferrerLength = 4096;

    private readonly RequestKind _kind;
    private readonly Uri? _initiator;
    private readonly bool _userActivated;
    private readonly PublicSuffixes _publicSuffixes;
    private readonly ClientHintMemory? _clientHints;

    // Over the whole redirect chain: none of these goes back once a redirect returns to the initiator's origin.
    private SiteRelation _site;
    private bool _leftOrigin;
    private bool _redirectedAcrossOrigins;
    private bool _originTainted;
    private bool _referrerDropped;

    private ClientProfile? _profile;
    private IReadOnlyList<string> _hintsSent = [];

    private BrowserRequestContext(RequestKind kind, Uri? initiator, bool userActivated, PublicSuffixes publicSuffixes, ClientHintMemory? clientHints)
    {
        _kind = kind;
        _initiator = initiator;
        _userActivated = userActivated;
        _publicSuffixes = publicSuffixes;
        _clientHints = clientHints;
    }

    private enum SiteRelation
    {
        SameOrigin,
        SameSite,
        CrossSite,
    }

    /// <summary>Attaches a context to the request, or removes the one of an earlier send. Null when nothing asks for one.</summary>
    public static BrowserRequestContext? Attach(HttpRequestMessage request, RequestKind kind, PublicSuffixes publicSuffixes, ClientHintMemory? clientHints)
    {
        ((IDictionary<string, object?>)request.Options).Remove(Key.Key);
        var initiator = request.Options.TryGetValue(ChameleonRequestOptions.Initiator, out var page) ? page : null;
        var userActivated = !request.Options.TryGetValue(ChameleonRequestOptions.UserActivated, out var activated) || activated;
        if (initiator is not null && (!initiator.IsAbsoluteUri || initiator.Scheme is not ("http" or "https")))
        {
            throw new InvalidOperationException("The initiator must be an absolute http:// or https:// URI.");
        }

        if (initiator is null && userActivated && clientHints is null)
        {
            return null;
        }

        var context = new BrowserRequestContext(kind, initiator, userActivated, publicSuffixes, clientHints);
        if (request.RequestUri is { IsAbsoluteUri: true } uri)
        {
            context.Visit(uri);
        }

        request.Options.Set(Key, context);
        return context;
    }

    public static BrowserRequestContext? Of(HttpRequestMessage request) => request.Options.TryGetValue(Key, out var context) ? context : null;

    public void Redirect(Uri from, Uri to)
    {
        if (Origin.Of(from) != Origin.Of(to))
        {
            _redirectedAcrossOrigins = true;
            // Fetch's redirect-tainted origin: a third party chose the target, so the target doesn't learn who asked.
            _originTainted |= _initiator is not null && Origin.Of(from) != Origin.Of(_initiator);
        }

        Visit(to);
    }

    /// <summary>Completes the headers the profile sends by default. The caller's headers aren't touched, and win over these.</summary>
    /// <param name="defaults">The profile's defaults for this kind of request; changed in place.</param>
    /// <param name="present">The names of the headers already on the request.</param>
    /// <returns>The order to send the headers in.</returns>
    public IReadOnlyList<string> Apply(
        HttpRequestMessage request, ClientProfile profile, HeaderProfile headers, List<KeyValuePair<string, string>> defaults,
        IReadOnlyList<KeyValuePair<string, string>> present, IReadOnlyList<string> order)
    {
        _profile = profile;
        _hintsSent = [];
        var uri = request.RequestUri!;
        var trustworthy = IsPotentiallyTrustworthy(uri);

        if (IndexOf(defaults, "Sec-Fetch-Site") >= 0)
        {
            if (!_userActivated)
            {
                defaults.RemoveAll(static header => Is(header.Key, "Sec-Fetch-User"));
            }

            if (_initiator is not null)
            {
                ApplyInitiator(request, headers, defaults, present, trustworthy);
                if (_kind == RequestKind.Navigate)
                {
                    order = BrowserHeaderOrder.ForNavigation(order, headers);
                }
            }
        }

        if (headers.ClientHints is { } values && _clientHints is not null && trustworthy && MayCarryClientHints())
        {
            var hints = _clientHints.AskedBy(profile, Origin.Of(uri))
                .Where(name => BrowserHeaderOrder.HighEntropyHints.Contains(name) && ValueOf(values, name) is not null)
                .Select(name => new KeyValuePair<string, string>(name, ValueOf(values, name)!))
                .ToList();
            _hintsSent = [.. hints.Select(static hint => hint.Key)];
            if (hints.Count > 0)
            {
                defaults.AddRange(hints);
                order = _kind == RequestKind.Navigate
                    ? BrowserHeaderOrder.WithNavigationHints(order)
                    : BrowserHeaderOrder.WithFetchHints(order, [.. present.Concat(defaults).Select(static header => header.Key)]);
            }
        }

        return order;
    }

    /// <summary>Remembers what the response's Accept-CH asks for.</summary>
    /// <returns>Whether to send the request again: its Critical-CH names a hint that this request lacked and the next one will have.
    /// Chromium restarts navigations for that, but not form posts.</returns>
    public bool LearnClientHints(HttpRequestMessage request, HttpResponseMessage response)
    {
        // Only top-level navigations count; an Accept-CH on a fetch()'s response is ignored.
        if (_clientHints is null || _kind != RequestKind.Navigate || _profile?.Headers.ClientHints is not { } values
            || !IsPotentiallyTrustworthy(request.RequestUri!) || !response.Headers.TryGetValues("Accept-CH", out var acceptHeader))
        {
            return false;
        }

        var accepted = ClientHintMemory.Parse(acceptHeader);
        _clientHints.Remember(_profile, Origin.Of(request.RequestUri!), accepted);

        return request.Method == HttpMethod.Get
            && request.Content is null
            && response.Headers.TryGetValues("Critical-CH", out var criticalHeader)
            && ClientHintMemory.Parse(criticalHeader).Any(name => accepted.Contains(name)
                && BrowserHeaderOrder.HighEntropyHints.Contains(name)
                && ValueOf(values, name) is not null
                && !_hintsSent.Contains(name)
                && !request.Headers.NonValidated.Contains(name));
    }

    private void ApplyInitiator(
        HttpRequestMessage request, HeaderProfile headers, List<KeyValuePair<string, string>> defaults,
        IReadOnlyList<KeyValuePair<string, string>> present, bool trustworthy)
    {
        var uri = request.RequestUri!;
        var index = IndexOf(present, "Sec-Fetch-Mode");
        var mode = index >= 0 ? present[index].Value : defaults.Find(static header => Is(header.Key, "Sec-Fetch-Mode")).Value;

        if (trustworthy)
        {
            defaults[IndexOf(defaults, "Sec-Fetch-Site")] = new("Sec-Fetch-Site", _site switch
            {
                SiteRelation.SameOrigin => "same-origin",
                SiteRelation.SameSite => "same-site",
                _ => "cross-site",
            });
        }
        else
        {
            defaults.RemoveAll(static header => header.Key.StartsWith("Sec-Fetch-", StringComparison.OrdinalIgnoreCase));
        }

        if (OriginHeader(request.Method, uri, mode, IsChromium(headers)) is { } origin)
        {
            defaults.Add(new("Origin", origin));
        }

        if (Referrer() is { } referrer)
        {
            defaults.Add(new("Referer", referrer));
        }
    }

    private string? OriginHeader(HttpMethod method, Uri uri, string? mode, bool chromium)
    {
        var cors = Is(mode, "cors");
        if (method == HttpMethod.Get || method == HttpMethod.Head)
        {
            // Reads only say who is asking when the answer depends on it: CORS, once the request has left the page's origin.
            return cors && _leftOrigin ? (_originTainted ? "null" : Serialize(_initiator!)) : null;
        }

        // Chromium hides the origin of a form post after any cross-origin redirect; Firefox follows Fetch, where the first hop away from
        // the page's own origin keeps it.
        var hidden = _originTainted
            || (chromium && _kind == RequestKind.Navigate && _redirectedAcrossOrigins)
            || (!cors && _initiator!.Scheme == "https" && uri.Scheme != "https");
        return hidden ? "null" : Serialize(_initiator!);
    }

    private string? Referrer()
    {
        if (_referrerDropped)
        {
            return null;
        }

        var origin = Serialize(_initiator!) + "/";
        if (_leftOrigin)
        {
            return origin;
        }

        // Without credentials and fragment.
        var full = Serialize(_initiator!) + _initiator!.GetComponents(UriComponents.PathAndQuery, UriFormat.UriEscaped);
        return full.Length > MaxReferrerLength ? origin : full;
    }

    private void Visit(Uri uri)
    {
        if (_initiator is null)
        {
            // Typed into the address bar: Sec-Fetch-Site stays "none" whatever the redirects.
            return;
        }

        var sameOrigin = Origin.Of(uri) == Origin.Of(_initiator);
        var site = sameOrigin ? SiteRelation.SameOrigin : _publicSuffixes.SameSite(_initiator, uri) ? SiteRelation.SameSite : SiteRelation.CrossSite;
        _site = site > _site ? site : _site;
        _leftOrigin |= !sameOrigin;
        _referrerDropped |= IsPotentiallyTrustworthy(_initiator) && !IsPotentiallyTrustworthy(uri);
    }

    /// <summary>High-entropy hints go to the page's own origin only (the default permissions policy), and a redirect that leaves it loses
    /// them for good. A fetch() without an initiator already claims to be same-origin.</summary>
    private bool MayCarryClientHints() => _kind == RequestKind.Navigate || !(_initiator is null ? _redirectedAcrossOrigins : _leftOrigin);

    private static bool IsChromium(HeaderProfile headers) => headers.DefaultHeaders.Keys.Any(static name => Is(name, "sec-ch-ua"));

    /// <summary>Sec-Fetch-* and client hints only go to secure origins, which includes the local machine.</summary>
    private static bool IsPotentiallyTrustworthy(Uri uri) => uri.Scheme == "https"
        || Is(uri.IdnHost, "localhost")
        || uri.IdnHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(uri.DnsSafeHost, out var address) && IPAddress.IsLoopback(address));

    private static string? ValueOf(IReadOnlyDictionary<string, string> hints, string name) =>
        hints.FirstOrDefault(hint => Is(hint.Key, name)).Value;

    private static string Serialize(Uri uri) => $"{uri.Scheme}://{HttpUris.Authority(uri)}";

    private static int IndexOf(IReadOnlyList<KeyValuePair<string, string>> headers, string name)
    {
        for (var i = 0; i < headers.Count; i++)
        {
            if (Is(headers[i].Key, name))
            {
                return i;
            }
        }

        return -1;
    }

    private static bool Is(string? value, string expected) => string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
}
