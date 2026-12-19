# Built-in profiles

<!-- Generated: dotnet run --project tools/Chameleon.Net.Inspector -- --profile-list docs/profiles.md -->

Every client Chameleon.Net can pass for without a capture of your own. Each one is a property of `BuiltInProfiles`:

```csharp
using var client = new HttpClient(new ChameleonHttpMessageHandler(BuiltInProfiles.ChromeWindows));
```

- A **latest** name, such as `ChromeWindows`, moves to each new version of that client on that system.
- A versioned name, such as `Edge153Windows`, always stays the same.

[Creating a profile](creating-a-profile.md) covers any other client.

## Versions

| Client | Windows | macOS | Linux | Android |
|---|---|---|---|---|
| [Brave](#brave) | 154–159 | 154–159 | 154–159 | |
| [Chrome](#chrome) | 154–159 | 154–159 | 154–159 | |
| [Chromium](#chromium) | 152 | | | |
| [Firefox](#firefox) | 156–162 | 157–162 | 157–162 | |
| [Microsoft Edge](#microsoft-edge) | 153–159 | 154–159 | 154–159 | |
| [Opera](#opera) | 136–140, 142 | 136–142 | 136–137, 139–142 | |
| [Safari](#safari) | | 26–27 | | |
| [OkHttp](#okhttp) | | | | 4 |
| [.NET HttpClient](#net-httpclient) | 11 | 11 | 11 | |
| [curl](#curl) | 8.21 | 8.7 | 8.18 | |
| [Go net/http](#go-nethttp) | | | 1.27 | |
| [Node.js fetch](#nodejs-fetch) | | | 26 | |
| [Node.js https](#nodejs-https) | | | 26 | |
| [Python aiohttp](#python-aiohttp) | | | 3.14 | |
| [Python httpx](#python-httpx) | | | 0.29 | |
| [Python requests](#python-requests) | | | 2.34 | |
| [Wget](#wget) | | | 1.25 | |

## Fingerprints

What a server sees of each profile, newest version first. JA4 is a new connection's; a resumed one adds an extension.
The Akamai fingerprint covers HTTP/2. Each name links to its source, which says what was captured, when and how.

### Brave

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Brave159Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave159Windows.cs) | `BraveWindows` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave159MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave159MacOS.cs) | `BraveMacOS` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave159Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave159Linux.cs) | `BraveLinux` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave158Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave158Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave158MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave158MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave158Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave158Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave157Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave157Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave157MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave157MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave157Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave157Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave156Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave156Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave156MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave156MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave156Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave156Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave155Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave155Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave155MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave155MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave155Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave155Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave154Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Brave154Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave154MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Brave154MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Brave154Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Brave154Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |

### Chrome

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Chrome159Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome159Windows.cs) | `ChromeWindows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome159MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome159MacOS.cs) | `ChromeMacOS` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome159Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome159Linux.cs) | `ChromeLinux` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome158Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome158Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome158MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome158MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome158Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome158Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome157Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome157Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome157MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome157MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome157Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome157Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome156Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome156Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome156MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome156MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome156Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome156Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome155Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome155Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome155MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome155MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome155Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome155Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome154Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome154Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome154MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome154MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Chrome154Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Chrome154Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |

### Chromium

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Chromium152Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Chromium152Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |

### Firefox

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Firefox162Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox162Windows.cs) | `FirefoxWindows` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox162MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox162MacOS.cs) | `FirefoxMacOS` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox162Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox162Linux.cs) | `FirefoxLinux` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox161Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox161Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox161MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox161MacOS.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox161Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox161Linux.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox160Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox160Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox160MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox160MacOS.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox160Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox160Linux.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox159Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox159Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox159MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox159MacOS.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox159Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox159Linux.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox158Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox158Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox158MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox158MacOS.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox158Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox158Linux.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox157Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox157Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox157MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox157MacOS.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox157Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox157Linux.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| [`Firefox156Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Firefox156Windows.cs) | | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |

### Microsoft Edge

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Edge159Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge159Windows.cs) | `EdgeWindows` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge159MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge159MacOS.cs) | `EdgeMacOS` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge159Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge159Linux.cs) | `EdgeLinux` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge158Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge158Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge158MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge158MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge158Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge158Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge157Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge157Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge157MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge157MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge157Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge157Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge156Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge156Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge156MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge156MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge156Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge156Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge155Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge155Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge155MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge155MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge155Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge155Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge154Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge154Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge154MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Edge154MacOS.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge154Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Edge154Linux.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Edge153Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Edge153Windows.cs) | | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |

### Opera

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Opera142Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera142Windows.cs) | `OperaWindows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera142MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera142MacOS.cs) | `OperaMacOS` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera142Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera142Linux.cs) | `OperaLinux` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera141MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera141MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera141Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera141Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera140Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera140Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera140MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera140MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera140Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera140Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera139Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera139Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera139MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera139MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera139Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera139Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera138Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera138Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera138MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera138MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera137Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera137Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera137MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera137MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera137Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera137Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera136Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Opera136Windows.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera136MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Opera136MacOS.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| [`Opera136Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Opera136Linux.cs) | | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |

### Safari

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Safari27MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Safari27MacOS.cs) | `SafariMacOS` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` |
| [`Safari26MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Safari26MacOS.cs) | | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` |

### OkHttp

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`OkHttp4Android13`](../src/Chameleon.Net/Profiles/BuiltIn/OkHttp4Android13.cs) | | `t13d1513h2_8daaf6152771_eca864cca44a` | `4:16777216\|16711681\|0\|m,p,a,s` |

### .NET HttpClient

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`DotNet11Windows`](../src/Chameleon.Net/Profiles/BuiltIn/DotNet11Windows.cs) | `DotNetWindows` | `t13d101100_01be160bb49b_36bf25f296df` | HTTP/1.1 only |
| [`DotNet11MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/DotNet11MacOS.cs) | `DotNetMacOS` | `t12d220700_0d4ca5d4ec72_3304d8368043` | HTTP/1.1 only |
| [`DotNet11Linux`](../src/Chameleon.Net/Profiles/BuiltIn/DotNet11Linux.cs) | `DotNetLinux` | `t13d111300_c5d436628c5c_d2ecb6802617` | HTTP/1.1 only |

### curl

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Curl8_21Windows`](../src/Chameleon.Net/Profiles/BuiltIn/Curl8_21Windows.cs) | `CurlWindows` | `t13d1013h1_01be160bb49b_e24568c0d440` | HTTP/1.1 only |
| [`Curl8_18Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Curl8_18Linux.cs) | `CurlLinux` | `t13d3013h2_1d37bd780c83_8537cf56674e` | `3:100;4:65536;2:0\|1048510465\|0\|m,s,a,p` |
| [`Curl8_7MacOS`](../src/Chameleon.Net/Profiles/BuiltIn/Curl8_7MacOS.cs) | `CurlMacOS` | `t13d4907h2_0d8feac7bc37_7395dae3b2f3` | `3:100;4:10485760;2:0\|1048510465\|0\|m,s,a,p` |

### Go net/http

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Go1_27Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Go1_27Linux.cs) | `GoLinux` | `t13d1312h2_f57a46bbacb6_f50d94e863eb` | `2:0;4:4194304;5:1048576;6:10485760\|1073741824\|0\|a,m,p,s` |

### Node.js fetch

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`NodeFetch26Linux`](../src/Chameleon.Net/Profiles/BuiltIn/NodeFetch26Linux.cs) | `NodeFetchLinux` | `t13d5212h1_b262b3658495_8e6e362c5eac` | `2:0;4:262144\|458753\|0\|a,m,p,s` |

### Node.js https

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`NodeHttps26Linux`](../src/Chameleon.Net/Profiles/BuiltIn/NodeHttps26Linux.cs) | `NodeHttpsLinux` | `t13d521100_b262b3658495_8e6e362c5eac` | HTTP/1.1 only |

### Python aiohttp

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`PythonAiohttp3_14Linux`](../src/Chameleon.Net/Profiles/BuiltIn/PythonAiohttp3_14Linux.cs) | `PythonAiohttpLinux` | `t13d1713h1_ab0a1bf427ad_ecd0401ec68b` | HTTP/1.1 only |

### Python httpx

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`PythonHttpx0_29Linux`](../src/Chameleon.Net/Profiles/BuiltIn/PythonHttpx0_29Linux.cs) | `PythonHttpxLinux` | `t13d1713h1_ab0a1bf427ad_ecd0401ec68b` | HTTP/1.1 only |

### Python requests

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`PythonRequests2_34Linux`](../src/Chameleon.Net/Profiles/BuiltIn/PythonRequests2_34Linux.cs) | `PythonRequestsLinux` | `t13d1713h1_ab0a1bf427ad_8537cf56674e` | HTTP/1.1 only |

### Wget

| Profile | Latest | JA4 | Akamai HTTP/2 |
|---|---|---|---|
| [`Wget1_25Linux`](../src/Chameleon.Net/Profiles/BuiltIn/Wget1_25Linux.cs) | `WgetLinux` | `t13d291300_723694b0fccc_74a6a6dea387` | HTTP/1.1 only |
