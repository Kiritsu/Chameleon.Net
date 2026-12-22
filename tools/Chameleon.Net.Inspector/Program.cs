using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Chameleon.Net.Inspector;
using Chameleon.Net.Inspector.Export;
using Chameleon.Net.Inspector.Reports;
using Chameleon.Net.Inspector.Server;
using Chameleon.Net.Profiles;

const string usage = """
    Chameleon.Net Inspector: shows what a CDN can see of a client (JA3/JA4, Akamai HTTP/2, JA4H, header order) and where it contradicts its User-Agent.

    Usage: Chameleon.Net.Inspector [--port 8443] [--listen loopback|any|<address>] [--cert <file.pfx> [--cert-password <password>]] [--log <file.jsonl>]
                                   [--connection-log <file.jsonl>] [--export-dir <dir>] [--export-format standalone|builtin] [--export-client <name>]
                                   [--export-platform <platform>] [--export-version <version>] [--export-label <text>]
                                   [--export-platform-version <version>] [--export-virtual-device emulator|simulator]
           Chameleon.Net.Inspector --profile-list <file.md>

      --port      TLS and plain HTTP on the same port (default 8443). HTTP/2 over TLS via ALPN, or h2c with prior knowledge.
      --listen    loopback (default), any (to test a phone on the same network), or one address.
      --cert      PFX to serve instead of a fresh self-signed certificate.
      --log       Append every report to this file as one JSON line.
      --connection-log  Append every HTTP/2 connection, once closed, to this file: the frames after its first request (flow control).

      --export-dir     Also save every C# /profile export there: <Profile>.cs, Latest/<Alias>.cs (builtin) and <Profile>.json.
      --export-format  standalone (default): a class to paste into a project. builtin: a BuiltInProfiles member and its alias.
      --export-client  Name the client instead of reading its User-Agent (Brave sends Chrome's).
      --export-platform  Windows, MacOS, Linux, Android or IOS, instead of the User-Agent's (tools don't name one).
      --export-version   The version, such as 8.24, instead of the User-Agent's major one.
      --export-label   Where the capture came from, for the builtin profile's documentation.

      --export-platform-version  The system's version, such as 16, for clients using its TLS library: added to the profile's name.
      --export-virtual-device    The client runs on an Android emulator or the iOS Simulator: say so in the profile, and refuse to
                                 export one that couldn't be a real device's.

      --profile-list   Write the list of built-in profiles (docs/profiles.md) and exit.

    Every request is answered with its JSON report; a WebSocket upgrade gets it as the first text message.

    Profile export: open https://localhost:<port>/capture in a browser to export it as a Chameleon.Net profile (C#).
    /profiles lists every client seen and /profile/<id> exports one of them, such as an app on a phone. /profile/all exports everything
    seen as one client's, for a tool that sends no User-Agent or changes it.
    Add ?format=json to any of them for the JSON file JsonProfileSerializer loads at run time, instead of C# to compile.
    """;

var port = 8443;
var listen = "loopback";
string? certificatePath = null;
string? certificatePassword = null;
string? logPath = null;
string? connectionLogPath = null;
var export = new ExportSettings();
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--port" when i + 1 < args.Length && int.TryParse(args[i + 1], out port):
            i++;
            break;
        case "--listen" when i + 1 < args.Length:
            listen = args[++i];
            break;
        case "--cert" when i + 1 < args.Length:
            certificatePath = args[++i];
            break;
        case "--cert-password" when i + 1 < args.Length:
            certificatePassword = args[++i];
            break;
        case "--log" when i + 1 < args.Length:
            logPath = args[++i];
            break;
        case "--connection-log" when i + 1 < args.Length:
            connectionLogPath = args[++i];
            break;
        case "--export-dir" when i + 1 < args.Length:
            export = export with { Directory = args[++i] };
            break;
        case "--export-format" when i + 1 < args.Length && args[i + 1] is "standalone" or "builtin":
            export = export with { BuiltIn = args[++i] == "builtin" };
            break;
        case "--export-client" when i + 1 < args.Length:
            export = export with { Client = args[++i] };
            break;
        case "--export-platform" when i + 1 < args.Length && Enum.TryParse<ClientPlatform>(args[i + 1], ignoreCase: true, out var platform):
            export = export with { Platform = platform };
            i++;
            break;
        case "--export-version" when i + 1 < args.Length:
            export = export with { Version = args[++i] };
            break;
        case "--export-platform-version" when i + 1 < args.Length:
            export = export with { PlatformVersion = args[++i] };
            break;
        case "--export-virtual-device" when i + 1 < args.Length && Enum.TryParse<VirtualDevice>(args[i + 1], ignoreCase: true, out var device):
            export = export with { VirtualDevice = device };
            i++;
            break;
        case "--export-label" when i + 1 < args.Length:
            export = export with { Label = args[++i] };
            break;
        case "--profile-list" when i + 1 < args.Length:
            await File.WriteAllTextAsync(args[i + 1], await ProfileListWriter.WriteAsync());
            return 0;
        default:
            Console.WriteLine(usage);
            return args[i] is "-h" or "--help" ? 0 : 1;
    }
}

IPEndPoint[] endpoints = listen switch
{
    "loopback" => [new IPEndPoint(IPAddress.Loopback, port), new IPEndPoint(IPAddress.IPv6Loopback, port)],
    "any" => [new IPEndPoint(IPAddress.IPv6Any, port)],
    _ when IPAddress.TryParse(listen, out var address) => [new IPEndPoint(address, port)],
    _ => throw new ArgumentException($"--listen: '{listen}' is not loopback, any or an IP address."),
};

using var certificate = certificatePath is null ? InspectorCertificate.CreateSelfSigned() : InspectorCertificate.Load(certificatePath, certificatePassword);
await using var server = await InspectorServer.StartAsync(endpoints, certificate, export);

var compact = new JsonSerializerOptions(ReportJson.Options) { WriteIndented = false };
var output = new Lock();
server.Inspected += report =>
{
    lock (output)
    {
        ReportPrinter.Print(report, Console.Out);
        if (logPath is not null)
        {
            File.AppendAllText(logPath, JsonSerializer.Serialize(report, compact) + Environment.NewLine);
        }
    }
};
server.ConnectionClosed += closed =>
{
    if (connectionLogPath is not null)
    {
        lock (output)
        {
            File.AppendAllText(connectionLogPath, JsonSerializer.Serialize(closed, compact) + Environment.NewLine);
        }
    }
};
server.ConnectionFailed += exception =>
{
    lock (output)
    {
        Console.WriteLine($"! {exception.GetType().Name}: {exception.Message}");
    }
};

Console.WriteLine($"Listening on {string.Join(", ", server.EndPoints)} (TLS and plain HTTP).");
Console.WriteLine($"  https://localhost:{server.Port}/   http://localhost:{server.Port}/   wss://localhost:{server.Port}/");
Console.WriteLine($"Certificate SHA-256: {Convert.ToHexString(SHA256.HashData(certificate.RawData))} (self-signed unless --cert)");
Console.WriteLine($"Export a browser's profile: https://localhost:{server.Port}/capture   Any client's: http://localhost:{server.Port}/profiles");
Console.WriteLine("Ctrl+C to stop.");

var stopped = new TaskCompletionSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stopped.TrySetResult();
};
await stopped.Task;
return 0;
