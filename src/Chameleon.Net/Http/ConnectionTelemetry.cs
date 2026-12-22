using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Chameleon.Net.Http;

/// <summary>Reports one pooled connection to <c>http.client.open_connections</c> and <c>http.client.connection.duration</c>.</summary>
internal sealed class ConnectionTelemetry
{
    private static readonly UpDownCounter<long> OpenConnections = RequestTelemetry.Meter.CreateUpDownCounter<long>(
        "http.client.open_connections", "{connection}", "Number of outbound HTTP connections that are currently active or idle on the client.");

    /// <summary>The buckets <see cref="SocketsHttpHandler"/> uses.</summary>
    private static readonly Histogram<double> Duration = RequestTelemetry.Meter.CreateHistogram(
        "http.client.connection.duration", "s", "The duration of successfully established outbound HTTP connections.", tags: null,
        new InstrumentAdvice<double> { HistogramBucketBoundaries = [0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 120, 300] });

    private readonly Lock _lock = new();
    private readonly Origin _origin;
    private readonly string _protocolVersion;
    private readonly bool _counted = OpenConnections.Enabled;
    private readonly long _openedAt = Stopwatch.GetTimestamp();
    private bool _idle;
    private bool _closed;

    private ConnectionTelemetry(Origin origin, string protocolVersion, bool idle)
    {
        _origin = origin;
        _protocolVersion = protocolVersion;
        _idle = idle;
        Count(1);
    }

    /// <summary>Null when nobody listens; a connection opened before the first listener stays unreported.</summary>
    public static ConnectionTelemetry? Open(Origin origin, string protocolVersion, bool idle) =>
        OpenConnections.Enabled || Duration.Enabled ? new ConnectionTelemetry(origin, protocolVersion, idle) : null;

    public void SetIdle(bool idle)
    {
        lock (_lock)
        {
            if (_closed || _idle == idle)
            {
                return;
            }

            Count(-1);
            _idle = idle;
            Count(1);
        }
    }

    public void Closed()
    {
        lock (_lock)
        {
            if (_closed)
            {
                return;
            }

            _closed = true;
            Count(-1);
            Duration.Record(Stopwatch.GetElapsedTime(_openedAt).TotalSeconds, Tags());
        }
    }

    private void Count(int change)
    {
        if (_counted)
        {
            var tags = Tags();
            tags.Add("http.connection.state", _idle ? "idle" : "active");
            OpenConnections.Add(change, tags);
        }
    }

    private TagList Tags() => new()
    {
        { "network.protocol.version", _protocolVersion },
        { "server.address", _origin.Host },
        { "server.port", _origin.Port },
        { "url.scheme", _origin.Scheme },
    };
}
