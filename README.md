# Chameleon.Net

[![CI](https://github.com/Kiritsu/Chameleon.Net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Kiritsu/Chameleon.Net/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/Chameleon.Net.svg?label=Chameleon.Net)](https://www.nuget.org/packages/Chameleon.Net)
[![NuGet](https://img.shields.io/nuget/v/Chameleon.Net.Extensions.Http.svg?label=Chameleon.Net.Extensions.Http)](https://www.nuget.org/packages/Chameleon.Net.Extensions.Http)

An `HttpMessageHandler` and a WebSocket connector for .NET whose connections look like a specific real client
on the wire: the TLS ClientHello, the HTTP/2 connection preface and frames, and the order, casing and defaults of
the HTTP headers. Each client is described by a **profile**; the built-in ones were captured from the real clients and
are checked against them by tests.

## Why this exists

Servers and the CDNs in front of them (Cloudflare, Akamai, ...) don't only look at the `User-Agent`. They also
fingerprint *how* a client talks:

- **TLS**: the ClientHello lists cipher suites, extensions, groups and signature algorithms in an order that is
  specific to each TLS library and version. [JA3](https://github.com/salesforce/ja3) and
  [JA4](https://github.com/FoxIO-LLC/ja4) turn it into a short hash.
- **HTTP/2**: the SETTINGS, WINDOW_UPDATE and PRIORITY frames a client opens with, and the order of its pseudo-headers,
  differ between Chrome, Firefox, OkHttp, curl... (the "Akamai fingerprint").
- **HTTP headers**: which headers are sent, in which order, with which casing and default values.

A .NET `HttpClient` has its own fingerprint on each of these: SChannel on Windows, OpenSSL on Linux, and .NET's HTTP
stack. It matches none of the clients an app usually claims to be. If a service expects its Android app (OkHttp)
or a browser, a .NET client saying so in its `User-Agent` stands out at the first packet, and bot protection
blocks it or serves it a challenge. This happens even when the traffic is legitimate: testing your own backend through
its real edge, a desktop or server companion to a mobile app, research on fingerprinting itself.

.NET gives no way to change any of this: `SslStream` doesn't let you choose the ClientHello, and `SocketsHttpHandler`
decides its HTTP/2 frames and header order itself. Chameleon.Net replaces those layers so that a connection
reproduces a real client's fingerprint on every one of them.

## How it works

A request goes through four layers. Each one is driven by the profile:

1. **Transport**: a TCP connection, possibly through an HTTP(S) (CONNECT), SOCKS4 or SOCKS5 proxy. The proxy doesn't
   change what the target sees. A host's IPv6 and IPv4 addresses are raced (Happy Eyeballs), so a broken route costs little.
2. **TLS**, by [BouncyCastle](https://www.bouncycastle.org/) rather than the OS:
   - The profile supplies the content (cipher suites, groups, signature algorithms, ALPN...). BouncyCastle runs the
     handshake and owns the key schedule.
   - The ClientHello bytes are written by Chameleon.Net itself: extensions in the profile's order, GREASE values,
     Chrome's per-connection extension shuffle, and padding. The handshake transcript is fed those exact bytes, so
     what goes on the wire is what gets authenticated.
   - Chameleon.Net also fills in what browsers need and BouncyCastle lacks: X25519MLKEM768 post-quantum key shares,
     compressed certificates (brotli/zlib/zstd), ALPS, GREASE ECH (and real ECH, opt-in), and TLS 1.3 session resumption with
     tickets reused like BoringSSL does.
   - BouncyCastle runs in its non-blocking mode: Chameleon.Net reads and writes the socket with async I/O and hands
     the bytes to it. A connection waiting for data, such as an idle WebSocket, holds no thread.
3. **HTTP**: HTTP/1.1, HTTP/2 (with HPACK) and HTTP/3 (with QUIC, opt-in) are implemented here, not taken from .NET, so the profile controls the
   HTTP/2 preface, stream priorities, pseudo-header order, first stream id, header order, casing and defaults per
   request kind. Connection pooling, redirects, cookies and decompression follow the emulated client (OkHttp's
   pool semantics for the OkHttp profile). Parallel requests to a new host wait for one connection and share it when it
   turns out to be HTTP/2, except for clients known to race (OkHttp, Go).
4. **WebSocket**: the upgrade request is written in the profile's header order over the same TLS layer (ALPN
   `http/1.1`), or sent on an open HTTP/2 connection, as browsers do (RFC 8441, see [below](#websockets)). The
   connection is then handed to .NET's own `WebSocket` for framing.

A **profile** (`ClientProfile`) is plain data: a `TlsProfile`, an `Http2Profile`, a `HeaderProfile` and a
`WebSocketProfile`. The built-in ones were captured from the real clients. Their tests replay those captures offline
(JA3/JA4, HTTP/2 frames, header lists), and explicit live tests check that an echo service such as tls.peet.ws sees
the same fingerprints from Chameleon.Net as from the real client.

## Built-in profiles

| Latest | Profile | Client | JA4 | Akamai HTTP/2 |
|---|---|---|---|---|
| | `OkHttp4Android13` | OkHttp 4.12 on Android 13 (Conscrypt) | `t13d1513h2_…` | `4:16777216\|16711681\|0\|m,p,a,s` |
| | `Chromium152Windows` | Chromium 152 | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| `EdgeWindows` | `Edge153Windows` | Microsoft Edge 153 | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| `FirefoxWindows` | `Firefox156Windows` | Firefox 156 | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |

These are the hand-made profiles. Newer versions of each browser, on Windows, macOS and Linux, arrive through the
automated capture below, as do HTTP tools such as curl. **[docs/profiles.md](docs/profiles.md) lists every profile.** A
"latest" alias, such as `BuiltInProfiles.EdgeWindows` or `ChromeMacOS`, always points to the newest profile of that
client on that OS. A versioned name like `Edge153Windows` stays the same forever.

What the profiles reproduce, depending on the client: cipher suite and extension order, GREASE (placement and
per-connection values), Chrome's extension shuffle, X25519MLKEM768 post-quantum key shares, certificate compression,
ALPS, GREASE and real ECH, record size limit, TLS 1.3 session resumption, HTTP/2 SETTINGS / WINDOW_UPDATE / HEADERS priority /
pseudo-header order / first stream id, header order and defaults per request kind (navigation, `fetch()`, WebSocket),
and OkHttp's connection pooling and header handling.

## Installation

Requires .NET 10.

```bash
dotnet add package Chameleon.Net
```

For `IHttpClientFactory` and dependency injection:

```bash
dotnet add package Chameleon.Net.Extensions.Http
```

## Usage

```csharp
using Chameleon.Net;
using Chameleon.Net.Http;
using Chameleon.Net.Profiles;

using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.OkHttp4Android13));
var body = await client.GetStringAsync("https://example.com/");
```

`client.Send` works too, but blocks its thread for the whole exchange and saves none: prefer the asynchronous methods.

Headers you set on the request are kept; what the profile's client would add on its own (`User-Agent`,
`Accept-Encoding`, ...) is added when missing, in the client's order. Responses are decompressed like the client
would (gzip, deflate, br, zstd).

Browser profiles distinguish request kinds, because browsers send different headers and HTTP/2 priorities for each:

```csharp
using var request = new HttpRequestMessage(HttpMethod.Get, "https://example.com/");
request.Options.Set(ChameleonRequestOptions.Kind, RequestKind.Navigate); // default: Fetch
```

They also tell the server where a request comes from. Name the page, and `Sec-Fetch-Site`, `Origin` and `Referer` follow from it
as in the browser, again after every redirect:

```csharp
request.Options.Set(ChameleonRequestOptions.Initiator, new Uri("https://www.example.com/cart"));
request.Options.Set(ChameleonRequestOptions.UserActivated, false); // a navigation made by script, not by a click
```

Without an initiator, a navigation counts as typed into the address bar and a fetch as same-origin.

### WebSockets

```csharp
using Chameleon.Net.WebSockets;

var connector = new ChameleonWebSocketConnector();
using var socket = await connector.ConnectAsync(new Uri("wss://example.com/ws"), BuiltInProfiles.OkHttp4Android13);
```

`ChameleonWebSocketOptions` adds headers, sub-protocols, cookies and a keep-alive interval. When the server refuses, the
`WebSocketException`'s inner `WebSocketUpgradeRejectedException` has the status code.

A connector made from a handler works as one client with it: same proxy, cookies and TLS sessions. With a browser profile, its
WebSockets then use the handler's open HTTP/2 connection to the host when the server allows it (RFC 8441):

```csharp
var handler = new ChameleonHttpMessageHandler(BuiltInProfiles.ChromeWindows);
var connector = new ChameleonWebSocketConnector(handler);
```

### Options

```csharp
using System.Net;
using Chameleon.Net.Tls;

var options = new ChameleonOptions
{
    ProfileSelector = new RoundRobinProfileSelector([BuiltInProfiles.Chromium152Windows, BuiltInProfiles.Edge153Windows]),
    Proxy = new WebProxy("socks5://user:pass@proxy.example:1080"),
    Cookies = new CookieContainer(),
    TlsSessionCache = new TlsSessionCache(),
    LoggerFactory = loggerFactory,
};

using var client = new HttpClient(new ChameleonHttpMessageHandler(options));
var connector = new ChameleonWebSocketConnector(options);
```

- **`ProfileSelector`**: `FixedProfileSelector`, `RoundRobinProfileSelector`, `RandomProfileSelector` (optionally
  weighted with `WeightedProfile`). Chosen per new connection.
- **`Proxy`**: `http://` and `https://` proxies (CONNECT for https and wss, absolute-form requests for plain http, like
  OkHttp), `socks5://`, `socks4://userid@host:1080` and `socks4a://` proxies, with credentials from the URI or
  `IWebProxy.Credentials`:
  - `https://` means TLS to the proxy itself. That connection uses the profile's ClientHello (offering only HTTP/1.1),
    and `CertificateValidator` checks the proxy's certificate too. Client certificates are never offered to the proxy.
    Many proxies sold as "HTTPS" only tunnel https and speak plain HTTP themselves: use `http://` for those.
  - SOCKS4 reaches IPv4 addresses only and takes a user ID but no password; a password in the URI is rejected.
  - Plain `socks4://` looks host names up with your own DNS (or `DnsResolver` when set), which reveals them locally and can
    return different addresses than the proxy's location would. `socks4a://` (or `socks5://`) lets the proxy resolve them.
  - SOCKS URIs without a port use 1080.
  - It can change from one request to the next, see [below](#a-proxy-per-request).
- **`Cookies`**: a `CookieContainer`, sent at the profile's position and filled from `Set-Cookie`.
- **`MaxConnectionsPerServer`**: HTTP/1.1 connections in use at once per host and proxy. Unlimited by default; browsers use 6, but
  then every response has to be read to the end or disposed, or later requests wait.
- **`RememberClientHints`**: sends the detailed client hints (`Sec-CH-UA-Arch`, ...) to origins that ask for them, as Chromium
  browsers do. Off by default.
- **`PublicSuffixRules`**: decides which hosts count as the same site for an `Initiator`. The built-in list is short; pass the lines
  of the [Public Suffix List](https://publicsuffix.org) when that matters.
- **`TlsSessionResumption`** (on by default) and **`TlsSessionCache`**: give the handler and the WebSocket connector
  the same cache and the WebSocket connection resumes the TLS session of earlier requests, as one OkHttpClient does.
- **`CertificateValidator`**: defaults to the OS trust store, and requires a certificate meant for server authentication.
- **`ClientCertificates`** and **`ClientCertificateSelector`**: for servers that ask for a certificate (mutual TLS), with RSA
  or ECDSA keys, which are never exported. Any target that asks gets one, redirects included; the selector can decide per host.
- **`EchConfigProvider`**: encrypts the ClientHello, host name included, for servers that publish a key (Encrypted ClientHello),
  see [below](#encrypted-clienthello).
- **`EnableHttp3`**: uses HTTP/3 where the server offers it, see [below](#http3).
- **`DnsResolver`** and **`LocalAddress`**: look host names up your own way, such as DNS over HTTPS, and choose the local
  address to connect from. They apply to targets and proxies alike.
- **`TcpFingerprintApplicator`**: shapes each socket after `ClientProfile.Transport` before it connects. `TtlFingerprintApplicator`
  sets the TTL. The built-in profiles have no `Transport`, so add one:
  `profile with { Transport = new TransportProfile(null, Ttl: 64, null, null) }`.
- **`ConnectTimeout`**, **`AllowAutoRedirect`**, **`MaxAutomaticRedirections`**, **`LoggerFactory`**.

### HTTP/3

`EnableHttp3` works for profiles that say what their client looks like over QUIC (`ClientProfile.Http3`); so far only
`Edge159Windows` does. Other profiles stay on TCP.

- As in browsers, the first requests to a host go over TCP, and later ones over HTTP/3 once a response announced it with `Alt-Svc`.
  Where UDP is blocked, TCP takes over after a moment.
- A request with `Version = HttpVersion.Version30` and `VersionPolicy = HttpVersionPolicy.RequestVersionExact` uses HTTP/3 right away,
  or fails.
- Requests through a proxy never use it, since UDP would go around the proxy. Nor do WebSockets, nor hosts whose name
  `EchConfigProvider` encrypts: over QUIC, only GREASE ECH is supported.

### Encrypted ClientHello

Browser profiles send GREASE ECH, as browsers do to servers without ECH. To use the real thing, say where the keys come from:

```csharp
var options = new ChameleonOptions
{
    ProfileSelector = new FixedProfileSelector(BuiltInProfiles.ChromeWindows),
    EchConfigProvider = new DnsOverHttpsEchConfigProvider(new Uri("https://cloudflare-dns.com/dns-query")),
};
```

- Hosts that publish no key still get GREASE ECH. Implement `IEchConfigProvider` to get the keys another way.
- A server that rejects the key must prove it owns the public name before its replacement is used, and never gets a client
  certificate. If it then says it has no ECH, the client connects without it, as the RFC asks.
- Host addresses still come from the OS, which usually asks for them in clear: set `DnsResolver` as well to hide the name there.

### An identity per request

One client can send each request as someone else, with its own profile, cookies and proxy:

```csharp
using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/");
request.Options.Set(ChameleonRequestOptions.Profile, BuiltInProfiles.FirefoxWindows);
request.Options.Set(ChameleonRequestOptions.Cookies, session.Cookies);
request.Options.Set(ChameleonRequestOptions.Proxy, session.Proxy);
```

- Each replaces the one in the options, and redirects keep them.
- A request that names a profile only uses connections and TLS sessions opened for that profile.
- Cookies alone don't separate connections: two sessions with the same profile and proxy share theirs. Give each a copy of the
  profile with another name to keep them apart: `profile with { Identity = profile.Identity with { Name = "session-42" } }`.

### A proxy per request

One client can send each request, or WebSocket, through its own proxy instead of the one in the options:

```csharp
using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/");
request.Options.Set(ChameleonRequestOptions.Proxy, new WebProxy("http://session-42:pass@proxy.example:8080"));
using var response = await client.SendAsync(request);

using var socket = await connector.ConnectAsync(uri, profile, new ChameleonWebSocketOptions { Proxy = new WebProxy("socks5://proxy.example") });
```

- `new WebProxy()`, without an address, goes direct. Redirects stay on the request's proxy.
- `ChameleonOptions.Proxy` is asked once per request, so an `IWebProxy` that rotates works too.
- Connections and TLS sessions are reused only through the same proxy with the same credentials: a connection or a
  resumed session never ties two exit addresses together. Cookies do, if both use the same `CookieContainer`. Without a
  profile of its own, a request still gets the one `ProfileSelector` chose for the connection.
- The pool keeps five idle connections in total, as OkHttp does, not five per proxy.

### IHttpClientFactory and dependency injection

The `Chameleon.Net.Extensions.Http` package plugs the handler into `IHttpClientFactory`:

```csharp
services.AddHttpClient("api", client => client.BaseAddress = new Uri("https://api.example.com/"))
    .UseChameleon(BuiltInProfiles.OkHttp4Android13, options => options.Cookies = new CookieContainer());

services.AddHttpClient<GitHubClient>()
    .UseChameleon(BuiltInProfiles.Chromium152Windows);

// Profile selection or options taken from the container:
services.AddHttpClient("rotating")
    .UseChameleon((provider, options) => options.ProfileSelector = provider.GetRequiredService<IProfileSelector>());

services.AddChameleonWebSocketConnector(); // ChameleonWebSocketConnector and IWebSocketConnector, as singletons
```

- Logging goes to the container's `ILoggerFactory`.
- Every client and the WebSocket connector share one `TlsSessionCache`, so a WebSocket resumes the TLS session of earlier
  requests to the same host, like one OkHttpClient used for both. Tickets are still kept apart per profile, per proxy,
  per certificate validator and per client certificate.
- `UseChameleon` sets the handler lifetime to infinite. The handler closes idle connections itself (OkHttp's pool
  rules), and IHttpClientFactory's default two-minute rotation would throw away its connections, TLS sessions and
  cookies, which the real clients keep. Call `SetHandlerLifetime` afterwards to change it.

### Telemetry

The handler emits traces and metrics that follow OpenTelemetry's HTTP client conventions. .NET's own come from
`SocketsHttpHandler`, so `AddHttpClientInstrumentation` doesn't see these; add their source and meter, both named `Chameleon.Net`:

```csharp
services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddSource(ChameleonTelemetry.ActivitySourceName))
    .WithMetrics(metrics => metrics.AddMeter(ChameleonTelemetry.MeterName));
```

- No `traceparent` or other header is ever added to a request, since the real clients send none: a trace ends at this client.
- Queries, user info and exception messages are left out.
- The metrics are `http.client.request.duration`, `active_requests`, `open_connections`, `connection.duration` and
  `request.time_in_queue`. WebSockets aren't reported.

### Trimming and Native AOT

Both packages work in trimmed and Native AOT apps, without warnings. BouncyCastle and ZstdSharp work there too, but aren't marked
so by their authors: an app that sets `VerifyReferenceAotCompatibility` or `VerifyReferenceTrimCompatibility` is warned about them.

### Profiles by name and from files

`ProfileRepository` finds the built-in profiles by name, `chrome_159_windows` or a "latest" alias such as `ChromeWindows`, and takes
your own. `JsonProfileSerializer` reads and writes profiles as JSON, so a new one doesn't need a new build:

```csharp
var profiles = new ProfileRepository();
using (var file = File.OpenRead("my-client.json"))
{
    profiles.Register(new JsonProfileSerializer().Read(file));
}

using var client = new HttpClient(new ChameleonHttpMessageHandler(profiles.Resolve("my_client")));
```

- A file says everything a profile does. Anything unknown, missing or impossible in it is an error that says where, since skipping it
  would change the fingerprint.
- Read a file once and keep the profile: connections and TLS sessions are shared per instance.
- The [inspector](#inspector) exports clients in this format too.

### Checking a fingerprint

`TlsFingerprinter.Compute(ClientHelloParser.Parse(bytes))` gives JA3, JA4 and JA4_r for a captured ClientHello
record; `AkamaiFingerprint.Compute(profile.Http2)` gives the Akamai HTTP/2 string. Services such as
<https://tls.peet.ws/api/all> show what a server sees.

### Inspector

`tools/Chameleon.Net.Inspector` is a local server that shows what a CDN can see of any client (Chameleon.Net, a browser, an
app on a phone, curl...) and where it contradicts its `User-Agent`:

```bash
dotnet run --project tools/Chameleon.Net.Inspector -- --port 8443
```

- **TLS**: JA3, JA4, JA4_r and every ClientHello field: cipher suites, extensions in order, groups and key shares,
  GREASE positions, ALPS, certificate compression, ECH, PSK. It also tracks whether the extension order changes between
  connections.
- **HTTP/2**: the Akamai fingerprint read from the frames as they arrived, every frame before the first request,
  HEADERS priority, first stream id and pseudo-header order.
- **HTTP**: header names in order with their casing, and JA4H. WebSocket upgrades are included.
- **Consistency**: which known client the TLS and HTTP/2 fingerprints match (the built-in profiles), and checks of the kind
  bot management runs on every request:
  - the TLS stack or HTTP/2 preface belongs to another client than the `User-Agent` claims;
  - Chrome without its extension shuffle or post-quantum key share;
  - `sec-ch-ua` contradicting the `User-Agent`;
  - header order, casing or defaults that differ from the claimed client;
  - SNI not matching the host.
  
  Findings are graded and summed up in a verdict. It's a heuristic: Cloudflare's and Akamai's real scoring also uses
  traffic statistics and JavaScript challenges, and TCP/IP fingerprints need a packet capture.

TLS and plain HTTP share the port: HTTP/2 over TLS through ALPN, HTTP/1.1, and h2c with prior knowledge. Every request
gets its report as JSON; a WebSocket gets it as its first message. The console prints a summary, and `--log` appends each
report to a JSON-lines file. The certificate is self-signed, so clients have to skip validation. One that rejects it
still gets its ClientHello reported. `--listen any` lets a phone on the same network connect.

**Exporting a profile.** The inspector can write what it saw of a client as a Chameleon.Net profile in C#, in the style of
the built-in ones. Open `https://localhost:8443/capture` in a browser (accept the certificate first). The page makes the
requests an export needs:
- a navigation, a `fetch()` GET and POST, and a WebSocket over TLS;
- a navigation and a `fetch()` over plain HTTP/1.1, for header casing and the headers sent only over HTTP/2.

It ends on the exported profile, ready to copy or download, in C# or as JSON. For other clients, such as an app on a phone, `/profiles`
lists every client seen (address and `User-Agent`), and `/profile/{id}` exports one of them. `/profile/all` exports
everything seen as one client, for tools that change or omit their `User-Agent`. Add `?format=json` to any of them for the JSON
file. What a client didn't show is listed in
comments at the top of the file, for example no WebSocket or only one TLS connection (so Chrome's shuffle can't be
detected). Review those before using the profile.

The tests run every built-in profile through the inspector over loopback, for HTTP/2, HTTP/1.1 and WebSockets. They
also export each one, compile the export, and check that it produces the same fingerprints as the original.

## Creating a profile

[docs/creating-a-profile.md](docs/creating-a-profile.md) covers capturing a client (packet capture, tls.peet.ws, or a
scripted headless browser), turning the capture into a profile, and verifying it.

### Automated profile updates

The `Profiles` workflow (`.github/workflows/profiles.yml`) runs every Monday:
1. It captures browsers: the latest Chrome, Edge, Firefox, Brave and Opera on GitHub's Windows, macOS and Linux runners,
   and Safari on macOS. Each one opens the inspector's `/capture` page (`eng/profile-capture/Capture.ps1`). Browsers run
   with a visible window, under a virtual display on Linux, because headless browsers identify themselves.
2. It captures HTTP tools, by having each one send the same kinds of requests (`eng/profile-capture/CaptureTool.ps1`):
   - curl and .NET's `HttpClient` on all three systems, because they use the system's TLS library;
   - wget, Node.js (`fetch` and `https`), Python (requests, httpx and aiohttp) and Go's `net/http` on Linux only.

   curl and wget are the versions the runner comes with. Libraries are captured with their default settings, which
   leave HTTP/2 off in `HttpClient` and httpx.
3. It captures phones, simulated ones:
   - on an Android emulator (`eng/profile-capture/CaptureAndroid.ps1`), the Chrome of the newest system image, Google's
     Chromium build of the current stable version, Firefox, and OkHttp 4 and 5 in a small app built for it;
   - on the iOS Simulator (`eng/profile-capture/CaptureIos.ps1`), Safari.

   The clients are the real ones, but the device isn't: compare the JA4, the cipher order and the headers with a real phone's
   before merging. The inspector refuses exports that couldn't come from a phone, and the pull request marks the others.
4. Every version that isn't built in yet goes into one rolling pull request, on the `profiles/pending` branch
   (`eng/profile-capture/Propose.ps1`). Each profile is one commit that adds it, points its "latest" alias at it and
   updates [docs/profiles.md](docs/profiles.md), after the offline tests have put it through the inspector end to end; a
   profile that fails them is left out and fails the run. A version that is already built in is updated when its capture
   differs by more than what varies by chance, such as the order of shuffled TLS extensions. While the pull request is
   open, later runs add to it, so profile pull requests never conflict.
5. The pull request description has a section per profile: the fingerprints, the inspector's findings, what the
   capture couldn't observe, and the changes from the previous version, or from the profile it updates. Nothing is
   merged without a review.

It can also be started by hand from the Actions tab, for a subset of captures (`only: chrome:windows,curl:linux`, or
`only: okhttp:android,safari:ios` for phones).

Setup:
- Allow GitHub Actions to create pull requests (Settings → Actions → General → Workflow permissions).
- Optionally, add a `PROFILE_BOT_TOKEN` secret: a fine-grained token with contents and pull request write access.
  Pull requests opened with the default `GITHUB_TOKEN` don't trigger CI. The workflow runs the build and tests itself
  either way.

Locally, `./eng/profile-capture/Capture.ps1 -Browser edge -SkipInstall -NoTrust` captures the installed Edge without
changing the machine. `./eng/profile-capture/CaptureTool.ps1 -Tool curl` does the same for a tool; the others are
`wget`, `dotnet`, `node-fetch`, `node-https`, `python-requests`, `python-httpx`, `python-aiohttp` and `go`.

## Limitations

- HTTP/3 is opt-in and needs a profile with an `Http3` section, which only `Edge159Windows` has. There is no 0-RTT, no connection
  migration and no real ECH over QUIC, and `TcpFingerprintApplicator` doesn't apply to it.
- Delegated credentials (offered by the Firefox profile) are not supported if a server uses them.
- TCP/IP-level fingerprints (window size, options) come from the OS, except the TTL (see `TcpFingerprintApplicator`). Behind a
  proxy, the target sees the proxy's.

## Building and testing

```bash
dotnet build Chameleon.Net.slnx
dotnet test --solution Chameleon.Net.slnx
```

The default test run is offline. Tests that talk to real servers (tls.peet.ws, Cloudflare, Google, ...) are marked
explicit and run with:

```bash
dotnet test --solution Chameleon.Net.slnx -- --explicit only
```

CI runs the offline tests on Linux and Windows for every push and pull request; the live tests can be started by hand
from the Actions tab.

## Versioning and releases

Versions come from git tags, through [MinVer](https://github.com/adamralph/minver), following
[semantic versioning](https://semver.org/). Nothing in the repository holds a version number.

- A commit tagged `v1.2.3` builds as `1.2.3`, and `v1.2.3-preview.1` as `1.2.3-preview.1`.
- Commits after the latest tag build as the next patch preview, e.g. `1.2.4-preview.0.5` five commits after `v1.2.3`.
  Before any tag it's `0.0.0-preview.0.N`.

To release, tag the commit and push the tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The `Release` workflow then builds, tests, packs, publishes the packages to nuget.org and creates a GitHub release with
the packages attached (marked as pre-release when the version has a suffix). It publishes through nuget.org
[trusted publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing), so no API key is stored. Both packages
(`Chameleon.Net` and `Chameleon.Net.Extensions.Http`) are released together, with the same version. Publishing needs
a trusted publishing policy on nuget.org for this repository and `release.yml`, and a `NUGET_USER` repository secret
with the nuget.org user name.

## License

[MIT](LICENSE).
