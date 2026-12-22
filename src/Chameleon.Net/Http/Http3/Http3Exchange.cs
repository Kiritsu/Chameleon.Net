using System.Buffers;
using System.Globalization;
using System.Net;
using Chameleon.Net.Http.Http3.Qpack;
using Chameleon.Net.Quic;

namespace Chameleon.Net.Http.Http3;

/// <summary>One request and its response, on one stream (RFC 9114 §4.1).</summary>
internal sealed class Http3Exchange(Http3Connection connection, QuicStream stream, HttpRequestMessage request)
{
    /// <summary>Of an encoded HEADERS frame.</summary>
    private const int MaxHeadersFrame = 1024 * 1024;

    private const int MaxInterimResponses = 100;

    private static readonly SearchValues<char> FieldNameChars = SearchValues.Create("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz");

    private readonly Http3FrameReader _reader = new(stream);
    private bool _inData;
    private bool _trailersSeen;
    private long? _contentLength;
    private long _received;
    private int _finished;

    public long Id => stream.Id;

    /// <summary>The server's GOAWAY said it won't process this request.</summary>
    public bool Rejected { get; private set; }

    /// <summary>False: the server can't have seen anything of the request.</summary>
    public bool HeadersSent { get; private set; }

    /// <summary>The final response's headers arrived: too late to replay.</summary>
    public bool Responded { get; private set; }

    /// <summary>Takes the trailers.</summary>
    public HttpResponseMessage? Response { get; set; }

    public async ValueTask SendHeadersAsync(byte[] section, bool finish, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(Http3Frame.Create(Http3FrameType.Headers, section), finish, cancellationToken).ConfigureAwait(false);
        HeadersSent = true;
    }

    public ValueTask SendDataAsync(ReadOnlyMemory<byte> data, bool finish, CancellationToken cancellationToken) =>
        stream.WriteAsync(data.IsEmpty ? data : Http3Frame.Create(Http3FrameType.Data, data.Span), finish, cancellationToken);

    /// <summary>The final response's fields, <c>:status</c> first.</summary>
    public async Task<List<KeyValuePair<string, string>>> ReadResponseHeadersAsync(CancellationToken cancellationToken)
    {
        for (var interim = 0; interim <= MaxInterimResponses; interim++)
        {
            if (!await NextFrameAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new HttpIOException(HttpRequestError.InvalidResponse, "The stream ended without a final response.");
            }

            if (_inData)
            {
                throw new Http3ConnectionException(Http3ErrorCode.FrameUnexpected, "DATA came before the response's headers.");
            }

            var headers = await ReadFieldSectionAsync(cancellationToken).ConfigureAwait(false);
            var status = ValidateResponse(headers);
            if (status[0] == '1')
            {
                // Interim responses (100 Continue, 103 Early Hints) are skipped; the final one follows.
                continue;
            }

            Responded = true;
            if (HasBody(status))
            {
                _contentLength = ContentLength(headers);
            }

            return headers;
        }

        throw new Http3ConnectionException(Http3ErrorCode.ExcessiveLoad, "Too many interim responses.");
    }

    public bool HasBody(string status) => request.Method != HttpMethod.Head && status is not ("204" or "304");

    /// <returns>0 at the end of the body, once the trailers are in the response.</returns>
    public async ValueTask<int> ReadBodyAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                if (_inData && _reader.Remaining > 0)
                {
                    var read = await _reader.ReadPayloadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    _received += read;
                    return _received <= (_contentLength ?? long.MaxValue) ? read : throw Malformed("The body is longer than Content-Length.");
                }

                if (!await NextFrameAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (_contentLength is { } expected && _received != expected)
                    {
                        throw Malformed($"The body ended after {_received} of {expected} bytes.");
                    }

                    Finish();
                    return 0;
                }

                if (_trailersSeen)
                {
                    throw new Http3ConnectionException(Http3ErrorCode.FrameUnexpected, "A frame came after the trailers.");
                }

                if (!_inData)
                {
                    _trailersSeen = true;
                    ApplyTrailers(await ReadFieldSectionAsync(cancellationToken).ConfigureAwait(false));
                }
            }
        }
        catch (Exception exception) when (connection.OnProtocolError(exception) || exception is IOException)
        {
            Abort(exception is Http3MalformedException ? Http3ErrorCode.MessageError : Http3ErrorCode.RequestCancelled);
            throw new HttpIOException(HttpRequestError.HttpProtocolError, "The HTTP/3 stream failed before the response body was complete.", exception);
        }
        catch
        {
            Abort(Http3ErrorCode.RequestCancelled);
            throw;
        }
    }

    /// <summary>Waits for the end of a response without a body, so the stream closes cleanly.</summary>
    public async Task DrainAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            if (await ReadBodyAsync(new byte[1], timeout.Token).ConfigureAwait(false) != 0)
            {
                Abort(Http3ErrorCode.MessageError);
            }
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException)
        {
            // Nobody waits for it, and ReadBodyAsync aborted the stream.
        }
    }

    /// <summary>The server won't process this request nor any after it.</summary>
    public void Reject()
    {
        if (!Responded)
        {
            Rejected = true;
            Abort(Http3ErrorCode.RequestCancelled);
        }
    }

    /// <summary>Gives up whatever is left of the exchange, in both directions.</summary>
    public void Abort(long code)
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0)
        {
            return;
        }

        stream.Reset(code);
        stream.StopReceiving(code);
        connection.Release(this, abandoned: true);
    }

    private void Finish()
    {
        if (Interlocked.Exchange(ref _finished, 1) == 0)
        {
            connection.Release(this, abandoned: false);
        }
    }

    /// <summary>Moves to the next DATA or HEADERS frame.</summary>
    /// <returns>False at the end of the stream.</returns>
    private async ValueTask<bool> NextFrameAsync(CancellationToken cancellationToken)
    {
        while (await _reader.ReadHeaderAsync(cancellationToken).ConfigureAwait(false) is { } type)
        {
            switch (type)
            {
                case Http3FrameType.Data or Http3FrameType.Headers:
                    _inData = type == Http3FrameType.Data;
                    return true;
                case Http3FrameType.PushPromise:
                    throw new Http3ConnectionException(Http3ErrorCode.IdError, "The server pushed, which was never allowed.");
                case Http3FrameType.CancelPush or Http3FrameType.Settings or Http3FrameType.GoAway or Http3FrameType.MaxPushId:
                case var _ when Http3FrameType.IsReservedHttp2(type):
                    throw new Http3ConnectionException(Http3ErrorCode.FrameUnexpected, $"Frame 0x{type:x} on a request stream.");
                default:
                    await _reader.SkipPayloadAsync(cancellationToken).ConfigureAwait(false);
                    break;
            }
        }

        _inData = false;
        return false;
    }

    private async ValueTask<List<KeyValuePair<string, string>>> ReadFieldSectionAsync(CancellationToken cancellationToken)
    {
        var section = await _reader.ReadWholePayloadAsync(MaxHeadersFrame, cancellationToken).ConfigureAwait(false);
        return await connection.Decoder.DecodeAsync(stream.Id, section, cancellationToken).ConfigureAwait(false);
    }

    private void ApplyTrailers(List<KeyValuePair<string, string>> trailers)
    {
        ValidateFields(trailers);
        foreach (var (name, value) in trailers)
        {
            Response?.TrailingHeaders.TryAddWithoutValidation(name, value);
        }
    }

    /// <returns>The status.</returns>
    private static string ValidateResponse(List<KeyValuePair<string, string>> headers)
    {
        if (headers is not [{ Key: ":status", Value: { Length: 3 } status }, ..] || status.AsSpan().ContainsAnyExceptInRange('0', '9') || status[0] == '0' || status == "101")
        {
            throw Malformed("The response has no valid :status.");
        }

        ValidateFields(headers.Skip(1));
        return status;
    }

    private static void ValidateFields(IEnumerable<KeyValuePair<string, string>> fields)
    {
        foreach (var (name, value) in fields)
        {
            // Refuses pseudo-headers and upper case too.
            if (name.Length == 0 || name.AsSpan().ContainsAnyExcept(FieldNameChars) || value.AsSpan().ContainsAny('\r', '\n', '\0'))
            {
                throw Malformed("Invalid header field.");
            }
        }
    }

    private static long? ContentLength(List<KeyValuePair<string, string>> headers)
    {
        long? length = null;
        foreach (var (name, value) in headers)
        {
            if (name != "content-length")
            {
                continue;
            }

            if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || (length ?? parsed) != parsed)
            {
                throw Malformed("Invalid Content-Length.");
            }

            length = parsed;
        }

        return length;
    }

    private static Http3MalformedException Malformed(string message) => new(message);
}

/// <summary>A malformed response: only its own stream fails (RFC 9114 §4.1.2).</summary>
internal sealed class Http3MalformedException(string message) : IOException(message);
