// .NET's HttpClient and ClientWebSocket as they come: HTTP/1.1, without ALPN. Run by CaptureTool.ps1: no argument prints "<version>|<label>",
// otherwise the inspector's https and http addresses.
#:property PublishAot=false
#:property Nullable=enable

using System.Net;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

if (args.Length == 0)
{
    var tls = OperatingSystem.IsWindows() ? "SChannel" : OperatingSystem.IsMacOS() ? "macOS's TLS" : OpenSsl();
    Console.WriteLine($"{Environment.Version.Major}|{RuntimeInformation.FrameworkDescription} HttpClient ({tls})");
    return;
}

var (https, http) = (args[0], args[1]);
// Accepting the inspector's certificate this way doesn't change the ClientHello.
using var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator };
handler.CookieContainer.Add(new Cookie("a", "1", "/capture/post", "localhost"));
handler.CookieContainer.Add(new Cookie("b", "2", "/capture/post", "localhost"));
using var client = new HttpClient(handler);

foreach (var address in new[] { https, http })
{
    await SendAsync(HttpMethod.Get, $"{address}/capture/get");
    await SendAsync(HttpMethod.Get, $"{address}/capture/headers", callerHeaders: true);
    await SendAsync(HttpMethod.Post, $"{address}/capture/post", callerHeaders: true, "{\"capture\":true}");
}

await SendAsync(HttpMethod.Get, $"{https}/capture/bytes/{32 << 20}");

using var socket = new ClientWebSocket();
socket.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
socket.Options.SetRequestHeader("X-Capture-B", "b");
socket.Options.SetRequestHeader("X-Capture-A", "a");
await socket.ConnectAsync(new Uri($"{https.Replace("https:", "wss:")}/capture/ws"), CancellationToken.None);
await socket.ReceiveAsync(new byte[1024], CancellationToken.None);
socket.Abort();

async Task SendAsync(HttpMethod method, string url, bool callerHeaders = false, string? json = null)
{
    using var request = new HttpRequestMessage(method, url);
    if (callerHeaders)
    {
        request.Headers.Add("X-Capture-B", "b");
        request.Headers.Add("X-Capture-A", "a");
    }

    request.Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json");
    using var response = await client.SendAsync(request);
    response.EnsureSuccessStatusCode();
}

static string OpenSsl()
{
    var version = SafeEvpPKeyHandle.OpenSslVersion;
    return $"OpenSSL {version >> 28}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFFFF}";
}
