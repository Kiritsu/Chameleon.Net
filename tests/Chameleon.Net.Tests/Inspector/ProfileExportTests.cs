using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Chameleon.Net.Http;
using Chameleon.Net.Inspector.Analysis;
using Chameleon.Net.Inspector.Export;
using Chameleon.Net.Inspector.Reports;
using Chameleon.Net.Inspector.Server;
using Chameleon.Net.Profiles;
using Chameleon.Net.Tests.Support;
using Chameleon.Net.WebSockets;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Chameleon.Net.Tests.Inspector;

/// <summary>Export round trip: a built-in profile walks through the inspector's capture flow, the exported C# is compiled, and the
/// compiled profile walking through the same flow must look identical to the inspector.</summary>
public sealed class ProfileExportTests
{
    private static readonly X509Certificate2 Certificate = TestCertificates.SelfSigned();

    private static readonly Dictionary<string, ClientProfile> Profiles = KnownClients.BuiltIn().ToDictionary(static p => p.Identity.Name);

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    public static TheoryData<string> ProfileNames => new(Profiles.Keys);

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public async Task ExportedProfileCompilesAndReproducesTheClient(string name)
    {
        foreach (var actual in await AssertRoundTripsAsync(Profiles[name]))
        {
            if (actual.Tls is not null)
            {
                Assert.Contains(name, actual.Client.TlsMatches);
            }
        }
    }

    /// <summary>What sets tools apart from browsers: headers that differ between protocols, caller headers after the client's own, Go's
    /// HPACK and flow control, and WebSocket connections without ALPN.</summary>
    [Fact]
    public async Task ToolTraitsSurviveTheRoundTrip()
    {
        var okhttp = BuiltInProfiles.OkHttp4Android13;
        static HeaderProfile Headers(string version, string[] order) => new(order, new Dictionary<RequestKind, IReadOnlyList<string>>(),
            HeaderCasing.AsSpecified, new Dictionary<string, string> { ["User-Agent"] = $"Go-http-client/{version}", ["Accept-Encoding"] = "gzip" });
        var go = okhttp with
        {
            Http2 = okhttp.Http2 with { Hpack = new HpackProfile(Indexing: HpackIndexing.Go), FlowControl = Http2FlowControl.Go },
            Headers = Headers("2.0", ["*", "Cookie", "Content-Type", "Content-Length", "Accept-Encoding", "User-Agent"]) with
            {
                Http1 = Headers("1.1", ["Host", "User-Agent", "Content-Length", "*", "Content-Type", "Cookie", "Accept-Encoding"]),
            },
            WebSocket = new WebSocketProfile(["Host", "User-Agent", "Upgrade", "Connection", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Accept-Encoding", "Cookie"], null, Alpn: []),
        };

        var reports = await AssertRoundTripsAsync(go);

        var http1 = reports.Single(static r => r.Http!.Path == "/capture/fetch-plain").Http!.Headers.Select(static h => h.Name);
        Assert.Equal(["Host", "User-Agent", "X-Capture-B", "X-Capture-A", "Cookie", "Accept-Encoding"], http1);
        var http2 = reports.Single(static r => r.Http!.Path == "/capture/headers").Http!.Headers.Select(static h => h.Name);
        Assert.Equal(["x-capture-b", "x-capture-a", "cookie", "accept-encoding", "user-agent"], http2);
        Assert.Empty(reports.Single(static r => r.Http!.WebSocket).Tls!.Alpn);
    }

    /// <summary>The exported profile is compiled and must look identical to the inspector. Returns what it showed.</summary>
    private static async Task<List<InspectionReport>> AssertRoundTripsAsync(ClientProfile original)
    {
        var (originalReports, source) = await CaptureAsync(original, export: true);

        var exported = Compile(source!);
        var (exportedReports, _) = await CaptureAsync(exported, export: false);

        Assert.Equal(original.Tls.Shuffle, exported.Tls.Shuffle);
        Assert.Equal(original.Tls.Grease, exported.Tls.Grease);
        // The export states the HPACK rules it saw; a profile without them has the defaults. HTTP/1.1 clients show none.
        var http2 = originalReports.Any(static r => r.Http!.Version == "2");
        Assert.Equal(http2 ? original.Http2.Hpack ?? new HpackProfile() : null, exported.Http2.Hpack);
        // Known by the client's name rather than observed.
        Assert.Equal(original.WebSocket.Http2, exported.WebSocket.Http2);
        Assert.Equal(originalReports.Count, exportedReports.Count);
        foreach (var (expected, actual) in originalReports.Zip(exportedReports))
        {
            var request = $"{expected.Http!.Method} {expected.Http.Path} over HTTP/{expected.Http.Version}";
            Assert.True(Headers(expected).SequenceEqual(Headers(actual)),
                $"{request}:{Environment.NewLine}expected {string.Join(", ", Headers(expected))}{Environment.NewLine}actual   {string.Join(", ", Headers(actual))}");
            Assert.Equal(expected.Tls?.Ja4, actual.Tls?.Ja4);
            Assert.Equal(expected.Http.Ja4H, actual.Http!.Ja4H);
            Assert.Equal(expected.Http.Http2?.Akamai, actual.Http.Http2?.Akamai);
            Assert.Equal(expected.Http.Http2?.Priority, actual.Http.Http2?.Priority);
            Assert.Equal(expected.Http.Http2?.FirstStreamId, actual.Http.Http2?.FirstStreamId);
        }

        return exportedReports;
    }

    /// <summary>A scripted capture names the tool, since its User-Agent has no platform or, like .NET's, doesn't exist.</summary>
    [Fact]
    public async Task ToolsAreNamedByTheirCapture()
    {
        var directory = Directory.CreateTempSubdirectory("chameleon-export-");
        try
        {
            await using var server = await InspectorServer.StartAsync([new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.IPv6Loopback, 0)], Certificate,
                new ExportSettings(directory.FullName, BuiltIn: true, Client: "Curl", Label: "A tool", Platform: ClientPlatform.Linux, Version: "8.24"));
            var okhttp = BuiltInProfiles.OkHttp4Android13;
            var tool = okhttp with
            {
                Tls = okhttp.Tls.WithAlpn([]),
                Headers = new HeaderProfile(["Host"], new Dictionary<RequestKind, IReadOnlyList<string>>(), HeaderCasing.AsSpecified, new Dictionary<string, string>()),
            };
            using var client = Client(tool, new CookieContainer());
            await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
            await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/profile/all", RequestKind.Fetch);

            var source = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Curl8_24Linux.cs"), CancellationToken);
            var alias = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Latest", "CurlLinux.cs"), CancellationToken);
            var metadata = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Curl8_24Linux.json"), CancellationToken);

            var type = CompileAssembly(source, alias).GetType("Chameleon.Net.Profiles.BuiltInProfiles")!;
            var profile = (ClientProfile)type.GetProperty("CurlLinux")!.GetValue(null)!;
            Assert.Equal(new ProfileIdentity("curl_8_24_linux", ClientPlatform.Linux, "Curl", "8.24"), profile.Identity);
            Assert.Null(profile.Http2.Hpack);
            // Explicit nulls: the capture scripts read both.
            Assert.Contains("\"userAgent\": null", metadata, StringComparison.Ordinal);
            Assert.Contains("\"akamai\": null", metadata, StringComparison.Ordinal);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>What the automated capture proposes: a <c>BuiltInProfiles</c> member, its alias, and the metadata for the pull request.</summary>
    [Fact]
    public async Task BuiltInExportsCompileAsBuiltInProfilesWithTheirAlias()
    {
        var directory = Directory.CreateTempSubdirectory("chameleon-export-");
        try
        {
            await using var server = await InspectorServer.StartAsync([new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.IPv6Loopback, 0)], Certificate,
                new ExportSettings(directory.FullName, BuiltIn: true, Client: "Brave", Label: "Brave on a test runner"));
            using var client = Client(BuiltInProfiles.Chromium152Windows, new CookieContainer());
            await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
            // Past the connection window, as the capture page's downloads: shows when the connection is acknowledged.
            await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/capture/bytes/{16 << 20}", RequestKind.Fetch);
            await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/profile", RequestKind.Fetch);

            var source = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Brave152Windows.cs"), CancellationToken);
            var alias = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Latest", "BraveWindows.cs"), CancellationToken);
            var metadata = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Brave152Windows.json"), CancellationToken);

            var type = CompileAssembly(source, alias).GetType("Chameleon.Net.Profiles.BuiltInProfiles")!;
            var profile = (ClientProfile)type.GetProperty("Brave152Windows")!.GetValue(null)!;
            Assert.Same(profile, type.GetProperty("BraveWindows")!.GetValue(null));
            Assert.Equal("brave_152_windows", profile.Identity.Name);
            Assert.Contains("/// <summary>Brave on a test runner.", source, StringComparison.Ordinal);
            Assert.Equal(Http2FlowControl.Chromium, profile.Http2.FlowControl);
            Assert.Contains("\"alias\": \"BraveWindows\"", metadata, StringComparison.Ordinal);
            Assert.Contains("\"ja4\": \"t13d1516h2_8daaf6152771_806a8c22fdea\"", metadata, StringComparison.Ordinal);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static ClientProfile AndroidChrome(string userAgent = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36",
        string mobile = "?1")
    {
        var desktop = BuiltInProfiles.Chrome159Linux;
        return desktop with
        {
            Headers = desktop.Headers with
            {
                DefaultHeaders = Mobile(desktop.Headers.DefaultHeaders),
                DefaultHeaderOverrides = desktop.Headers.DefaultHeaderOverrides!.ToDictionary(static o => o.Key, o => Mobile(o.Value)),
            },
        };

        IReadOnlyDictionary<string, string> Mobile(IReadOnlyDictionary<string, string> headers) => headers.ToDictionary(static h => h.Key, h => h.Key switch
        {
            "User-Agent" => userAgent,
            "sec-ch-ua-mobile" => mobile,
            "sec-ch-ua-platform" => "\"Android\"",
            _ => h.Value,
        });
    }

    /// <summary>What the mobile captures propose: the profile says it came from an emulator, in its source and to the pull request.</summary>
    [Fact]
    public async Task EmulatorExportsSayWhereTheyCameFrom()
    {
        var directory = Directory.CreateTempSubdirectory("chameleon-export-");
        try
        {
            var response = await ExportAsync(AndroidChrome(), new ExportSettings(directory.FullName, BuiltIn: true, Client: "Chrome", VirtualDevice: VirtualDevice.Emulator));
            Assert.Equal(HttpStatusCode.OK, response.Status);

            var source = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Chrome159Android.cs"), CancellationToken);
            var alias = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Latest", "ChromeAndroid.cs"), CancellationToken);
            var metadata = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Chrome159Android.json"), CancellationToken);

            var profile = (ClientProfile)CompileAssembly(source, alias).GetType("Chameleon.Net.Profiles.BuiltInProfiles")!.GetProperty("ChromeAndroid")!.GetValue(null)!;
            Assert.Equal(new ProfileIdentity("chrome_159_android", ClientPlatform.Android, "Chrome", "159"), profile.Identity);
            Assert.Contains("Captured on an Android emulator, not on a phone", source, StringComparison.Ordinal);
            Assert.Contains("Sec-Fetch-Site 'none', Sec-Fetch-User '?1'", source, StringComparison.Ordinal);
            Assert.Contains("\"virtualDevice\": \"emulator\"", metadata, StringComparison.Ordinal);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>OkHttp uses the system's TLS library: the Android version is part of the profile's name, as in OkHttp4Android13.</summary>
    [Fact]
    public async Task SystemTlsClientsAreNamedAfterTheSystemVersion()
    {
        var directory = Directory.CreateTempSubdirectory("chameleon-export-");
        try
        {
            await ExportAsync(BuiltInProfiles.OkHttp4Android13, new ExportSettings(directory.FullName, BuiltIn: true, Client: "OkHttp", Platform: ClientPlatform.Android,
                Version: "4.12", PlatformVersion: "16", VirtualDevice: VirtualDevice.Emulator));

            var source = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "OkHttp4_12Android16.cs"), CancellationToken);
            var alias = await File.ReadAllTextAsync(Path.Combine(directory.FullName, "Latest", "OkHttpAndroid.cs"), CancellationToken);
            Assert.Contains("new ProfileIdentity(\"okhttp_4_12_android_16\", ClientPlatform.Android, \"OkHttp\", \"4.12\")", source, StringComparison.Ordinal);
            Assert.Contains("OkHttpAndroid => OkHttp4_12Android16;", alias, StringComparison.Ordinal);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>A profile only an emulator matches is worse than none: no export, and the reason where the capture scripts look for it.</summary>
    [Theory]
    [InlineData("chacha", "-xts")]
    [InlineData("model", "sdk_gphone64_x86_64")]
    [InlineData("tablet", "isn't a phone's")]
    public async Task WhatOnlyAnEmulatorSendsIsRefused(string tell, string reason)
    {
        var chrome = AndroidChrome();
        var profile = tell switch
        {
            // BoringSSL's order without AES instructions.
            "chacha" => chrome with { Tls = chrome.Tls with { CipherSuites = [4867, 4865, 4866, .. chrome.Tls.CipherSuites.Skip(3)] } },
            "model" => AndroidChrome("Mozilla/5.0 (Linux; Android 16; sdk_gphone64_x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"),
            _ => AndroidChrome(mobile: "?0"),
        };
        var directory = Directory.CreateTempSubdirectory("chameleon-export-");
        try
        {
            var response = await ExportAsync(profile, new ExportSettings(directory.FullName, BuiltIn: true, VirtualDevice: VirtualDevice.Emulator));

            Assert.Equal(HttpStatusCode.Conflict, response.Status);
            Assert.Contains(reason, response.Body, StringComparison.Ordinal);
            Assert.Equal(["export-refused.txt"], directory.EnumerateFileSystemInfos().Select(static f => f.Name));
            Assert.Equal(response.Body, await File.ReadAllTextAsync(Path.Combine(directory.FullName, "export-refused.txt"), CancellationToken));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>A navigation and a fetch(), then the export of everything seen.</summary>
    private static async Task<(HttpStatusCode Status, string Body)> ExportAsync(ClientProfile profile, ExportSettings settings)
    {
        await using var server = await InspectorServer.StartAsync([new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.IPv6Loopback, 0)], Certificate, settings);
        using var client = Client(profile, new CookieContainer());
        await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/capture", RequestKind.Navigate);
        await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/capture/fetch", RequestKind.Fetch);
        using var response = await client.GetAsync(new Uri($"https://localhost:{server.Port}/profile/all"), CancellationToken);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(CancellationToken));
    }

    /// <summary>Go sorts its caller's headers: noted also when, as Go's, the profile has headers of its own for HTTP/1.1.</summary>
    [Fact]
    public async Task AClientThatReordersItsCallersHeadersIsNoted()
    {
        var okhttp = BuiltInProfiles.OkHttp4Android13;
        var profile = okhttp with
        {
            Headers = okhttp.Headers with { Http1 = okhttp.Headers with { DefaultHeaders = new Dictionary<string, string> { ["User-Agent"] = "other" } } },
        };
        await using var server = await StartAsync();
        using var client = Client(profile, new CookieContainer());
        // A capture always adds B, then A.
        client.DefaultRequestHeaders.Add("X-Capture-A", "a");
        client.DefaultRequestHeaders.Add("X-Capture-B", "b");

        await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
        await SendAsync(client, HttpMethod.Get, $"http://localhost:{server.Port}/", RequestKind.Fetch);
        var source = await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/profile/all", RequestKind.Fetch);

        Assert.NotNull(Compile(source).Headers.Http1);
        Assert.Contains("The client doesn't keep the order of the headers its caller adds", source, StringComparison.Ordinal);
    }

    /// <summary>Brave picks its Accept-Language weight at random: another one over HTTP/1.1 doesn't make it a header profile of its own.</summary>
    [Fact]
    public async Task ARandomAcceptLanguageWeightIsNotAProtocolDifference()
    {
        await using var server = await StartAsync();
        using var http2 = Client(WithLanguage("en-US,en;q=0.9"), new CookieContainer());
        using var http1 = Client(WithLanguage("en-US,en;q=0.5"), new CookieContainer());

        await SendAsync(http2, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
        await SendAsync(http1, HttpMethod.Get, $"http://localhost:{server.Port}/", RequestKind.Fetch);
        var exported = Compile(await SendAsync(http2, HttpMethod.Get, $"https://localhost:{server.Port}/profile/all", RequestKind.Fetch));

        Assert.Null(exported.Headers.Http1);
        Assert.Equal("en-US,en;q=0.9", exported.Headers.DefaultHeaders["Accept-Language"]);

        static ClientProfile WithLanguage(string value)
        {
            var brave = BuiltInProfiles.Brave159Windows;
            return brave with
            {
                Headers = brave.Headers with { DefaultHeaders = new Dictionary<string, string>(brave.Headers.DefaultHeaders) { ["Accept-Language"] = value }, DefaultHeaderOverrides = null },
            };
        }
    }

    /// <summary>Edge adopts the user's languages a few seconds after it starts, whatever the protocol.</summary>
    [Fact]
    public async Task ASettingThatChangesDuringTheCaptureIsNotAProtocolDifference()
    {
        var original = BuiltInProfiles.Edge153Windows;
        var changed = original with
        {
            Headers = original.Headers with { DefaultHeaders = new Dictionary<string, string>(original.Headers.DefaultHeaders) { ["Accept-Language"] = "fr" }, DefaultHeaderOverrides = null },
        };
        await using var server = await StartAsync();
        using var before = Client(original, new CookieContainer());
        using var after = Client(changed, new CookieContainer());

        await SendAsync(before, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
        await SendAsync(after, HttpMethod.Get, $"https://localhost:{server.Port}/", RequestKind.Fetch);
        await SendAsync(after, HttpMethod.Get, $"http://localhost:{server.Port}/", RequestKind.Fetch);
        var exported = Compile(await SendAsync(after, HttpMethod.Get, $"https://localhost:{server.Port}/profile/all", RequestKind.Fetch));

        Assert.Null(exported.Headers.Http1);
    }

    [Fact]
    public async Task ProfilesListsClientsAndExportsAnyOfThem()
    {
        await using var server = await StartAsync();
        using var client = Client(BuiltInProfiles.Firefox156Windows, new CookieContainer());
        await client.GetAsync(new Uri($"https://localhost:{server.Port}/hello"), CancellationToken);

        using var other = new HttpClient();
        var list = await other.GetStringAsync(new Uri($"http://localhost:{server.Port}/profiles"), CancellationToken);
        var id = Assert.Single(server.Clients, static c => c.UserAgent?.Contains("Firefox", StringComparison.Ordinal) == true).Id;
        var source = await other.GetStringAsync(new Uri($"http://localhost:{server.Port}/profile/{id}"), CancellationToken);

        Assert.Contains($"\"profile\": \"/profile/{id}\"", list, StringComparison.Ordinal);
        Assert.Contains("public static ClientProfile Firefox156Windows", source, StringComparison.Ordinal);
        Assert.Contains("No WebSocket handshake was seen", source, StringComparison.Ordinal);
        Assert.Equal("firefox_156_windows", Compile(source).Identity.Name);
    }

    /// <summary>The same profile as the C# export's, whichever way it is asked for.</summary>
    [Fact]
    public async Task AnyExportIsAlsoAvailableAsJson()
    {
        await using var server = await StartAsync();
        using var client = Client(BuiltInProfiles.Chromium152Windows, new CookieContainer());
        await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/capture", RequestKind.Navigate);
        await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/capture/fetch", RequestKind.Fetch);
        var id = Assert.Single(server.Clients).Id;

        using var other = new HttpClient();
        foreach (var path in new[] { $"/profile/{id}", "/profile/all" })
        {
            var compiled = Compile(await other.GetStringAsync(new Uri($"http://localhost:{server.Port}{path}?format=csharp"), CancellationToken));
            using var response = await other.GetAsync(new Uri($"http://localhost:{server.Port}{path}?format=json"), CancellationToken);
            Assert.Equal("application/json", response.Content.Headers.ContentType!.MediaType);
            var json = await response.Content.ReadAsStringAsync(CancellationToken);
            using var file = new MemoryStream(Encoding.UTF8.GetBytes(json));

            ProfileAssert.Equal(compiled, new JsonProfileSerializer().Read(file));
            Assert.Contains("No WebSocket handshake was seen", json, StringComparison.Ordinal);
        }

        var own = await SendAsync(client, HttpMethod.Get, $"https://localhost:{server.Port}/profile?format=json", RequestKind.Fetch);
        Assert.Contains("\"name\": \"chrome_152_windows\"", own, StringComparison.Ordinal);
        using var unknown = await other.GetAsync(new Uri($"http://localhost:{server.Port}/profile/{id}?format=xml"), CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
    }

    [Fact]
    public async Task ExportingAClientWithoutTlsExplainsWhy()
    {
        await using var server = await StartAsync();
        using var client = new HttpClient();

        using var response = await client.GetAsync(new Uri($"http://localhost:{server.Port}/profile"), CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);

        await client.GetAsync(new Uri($"http://localhost:{server.Port}/hello"), CancellationToken);
        using var conflict = await client.GetAsync(new Uri($"http://localhost:{server.Port}/profile"), CancellationToken);
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        Assert.Contains("TLS", await conflict.Content.ReadAsStringAsync(CancellationToken), StringComparison.Ordinal);
    }

    /// <summary>What <c>/capture</c> makes a browser do: navigation, fetch() GET and POST, WebSocket over TLS, then a navigation and a
    /// fetch() over plain HTTP/1.1. Some requests also carry the headers a scripted capture adds as a tool's caller.</summary>
    private static async Task<(List<InspectionReport> Reports, string? Source)> CaptureAsync(ClientProfile profile, bool export)
    {
        await using var server = await StartAsync();
        var reports = new ConcurrentQueue<InspectionReport>();
        server.Inspected += reports.Enqueue;
        var cookies = new CookieContainer();
        using var client = Client(profile, cookies);
        var https = $"https://localhost:{server.Port}";
        var http = $"http://localhost:{server.Port}";

        await SendAsync(client, HttpMethod.Get, $"{https}/capture", RequestKind.Navigate);
        await SendAsync(client, HttpMethod.Get, $"{https}/capture/fetch", RequestKind.Fetch);
        await SendAsync(client, HttpMethod.Get, $"{https}/capture/headers", RequestKind.Fetch, callerHeaders: true);
        await SendAsync(client, HttpMethod.Post, $"{https}/capture/post", RequestKind.Fetch, "{\"capture\":true}");
        var connector = new ChameleonWebSocketConnector(Options(profile, cookies));
        using (var socket = await connector.ConnectAsync(new Uri($"wss://localhost:{server.Port}/capture/ws"), profile, cancellationToken: CancellationToken))
        {
            await socket.ReceiveTextAsync(CancellationToken);
        }

        await SendAsync(client, HttpMethod.Get, $"{http}/capture/plain", RequestKind.Navigate);
        await SendAsync(client, HttpMethod.Get, $"{http}/capture/fetch-plain", RequestKind.Fetch, callerHeaders: true);
        var source = export ? await SendAsync(client, HttpMethod.Get, $"{https}/profile/all", RequestKind.Fetch) : null;
        return ([.. reports], source);
    }

    private static async Task<string> SendAsync(HttpClient client, HttpMethod method, string url, RequestKind kind, string? json = null,
        bool callerHeaders = false)
    {
        using var request = new HttpRequestMessage(method, new Uri(url));
        request.Options.Set(ChameleonRequestOptions.Kind, kind);
        if (callerHeaders)
        {
            request.Headers.Add("X-Capture-B", "b");
            request.Headers.Add("X-Capture-A", "a");
        }

        if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var response = await client.SendAsync(request, CancellationToken);
        var body = await response.Content.ReadAsStringAsync(CancellationToken);
        Assert.True(response.IsSuccessStatusCode, body);
        return body;
    }

    private static ClientProfile Compile(string source)
    {
        var property = CompileAssembly(source).GetType("ExportedProfiles")!.GetProperties(BindingFlags.Public | BindingFlags.Static).Single();
        return (ClientProfile)property.GetValue(null)!;
    }

    /// <summary>Compiles like a project with implicit usings, as Chameleon.Net itself is built.</summary>
    private static Assembly CompileAssembly(params string[] sources)
    {
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator)
            .Select(static path => MetadataReference.CreateFromFile(path));
        const string implicitUsings = "global using System; global using System.Collections.Generic; global using System.Linq;";
        var compilation = CSharpCompilation.Create(
            $"Exported{Guid.NewGuid():N}",
            [.. sources.Append(implicitUsings).Select(static s => CSharpSyntaxTree.ParseText(s))],
            references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));

        using var assembly = new MemoryStream();
        var result = compilation.Emit(assembly);
        Assert.True(result.Success, string.Join(Environment.NewLine,
            result.Diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).Select(static d => d.ToString()).Concat(sources)));
        return Assembly.Load(assembly.ToArray());
    }

    /// <summary>Header names and values in order; the WebSocket key is random per handshake, and each run has its own port.</summary>
    private static IEnumerable<string> Headers(InspectionReport report) =>
        report.Http!.Headers.Select(static h => h.Name.ToLowerInvariant() is "sec-websocket-key" or "host" ? h.Name : $"{h.Name}: {h.Value}");

    private static async Task<InspectorServer> StartAsync() =>
        await InspectorServer.StartAsync([new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.IPv6Loopback, 0)], Certificate);

    private static ChameleonOptions Options(ClientProfile profile, CookieContainer cookies) => new()
    {
        ProfileSelector = new FixedProfileSelector(profile),
        CertificateValidator = new TrustAnyCertificate(),
        Cookies = cookies,
        TlsSessionResumption = false,
    };

    private static HttpClient Client(ClientProfile profile, CookieContainer cookies) => new(new ChameleonHttpMessageHandler(Options(profile, cookies)));
}
