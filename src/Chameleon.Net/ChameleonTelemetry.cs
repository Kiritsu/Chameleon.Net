namespace Chameleon.Net;

/// <summary>Names of the traces and metrics <see cref="Http.ChameleonHttpMessageHandler"/> emits, following OpenTelemetry's HTTP client
/// semantic conventions. <c>HttpClient</c>'s own come from <see cref="SocketsHttpHandler"/>, which isn't involved here, so nothing is reported twice.
/// <code>
/// tracing.AddSource(ChameleonTelemetry.ActivitySourceName);
/// metrics.AddMeter(ChameleonTelemetry.MeterName);
/// </code></summary>
/// <remarks>
/// <para>Unlike <see cref="SocketsHttpHandler"/>, the handler never adds <c>traceparent</c>, <c>tracestate</c> or <c>baggage</c> to a request: no
/// emulated client sends them. Traces therefore end at the client span.</para>
/// <para>One span covers one request up to its response headers; each redirect followed gets its own. Query strings are replaced by
/// <c>*</c>, and user info, proxies and exception messages are not recorded.</para>
/// <para>Metrics: <c>http.client.request.duration</c>, <c>http.client.active_requests</c>, <c>http.client.open_connections</c>,
/// <c>http.client.connection.duration</c> and <c>http.client.request.time_in_queue</c>. WebSockets are not covered.</para>
/// </remarks>
public static class ChameleonTelemetry
{
    /// <summary>The <see cref="System.Diagnostics.ActivitySource"/> of the request spans.</summary>
    public const string ActivitySourceName = "Chameleon.Net";

    /// <summary>The <see cref="System.Diagnostics.Metrics.Meter"/> of the <c>http.client.*</c> metrics.</summary>
    public const string MeterName = "Chameleon.Net";
}
