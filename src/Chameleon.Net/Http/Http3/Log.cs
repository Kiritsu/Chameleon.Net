using Microsoft.Extensions.Logging;

namespace Chameleon.Net;

internal static partial class Log
{
    [LoggerMessage(EventId = 30, Level = LogLevel.Information, Message = "HTTP/3 connection to {Host} is going away (first unprocessed stream {StreamId})")]
    public static partial void Http3GoAway(ILogger logger, string host, long streamId);

    [LoggerMessage(EventId = 31, Level = LogLevel.Debug, Message = "HTTP/3 connection to {Host} closed")]
    public static partial void Http3Closed(ILogger logger, string host, Exception reason);

    [LoggerMessage(EventId = 32, Level = LogLevel.Warning, Message = "{Host} broke the HTTP/3 protocol")]
    public static partial void Http3ProtocolError(ILogger logger, string host, Exception exception);

    [LoggerMessage(EventId = 33, Level = LogLevel.Debug, Message = "No HTTP/3 connection to {Host}")]
    public static partial void Http3ConnectFailed(ILogger logger, string host, Exception exception);
}
