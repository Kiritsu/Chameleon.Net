namespace Chameleon.Net.Http.Http3;

internal sealed class Http3ResponseBodyStream(Http3Exchange exchange) : Stream
{
    private bool _finished;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_finished || buffer.IsEmpty)
        {
            return 0;
        }

        try
        {
            var read = await exchange.ReadBodyAsync(buffer, cancellationToken).ConfigureAwait(false);
            _finished = read == 0;
            return read;
        }
        catch
        {
            _finished = true;
            throw;
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_finished)
        {
            _finished = true;
            exchange.Abort(Http3ErrorCode.RequestCancelled);
        }

        base.Dispose(disposing);
    }
}

/// <summary>Sends DATA frames of 16 KiB while writing, and the remainder on completion.</summary>
internal sealed class Http3RequestBodyStream(Http3Exchange exchange) : Stream
{
    private readonly byte[] _buffer = new byte[16 * 1024];
    private int _count;

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (!buffer.IsEmpty)
        {
            var count = Math.Min(_buffer.Length - _count, buffer.Length);
            buffer[..count].CopyTo(_buffer.AsMemory(_count));
            _count += count;
            buffer = buffer[count..];

            if (_count == _buffer.Length)
            {
                await exchange.SendDataAsync(_buffer, finish: false, cancellationToken).ConfigureAwait(false);
                _count = 0;
            }
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public ValueTask CompleteAsync(CancellationToken cancellationToken) =>
        exchange.SendDataAsync(_buffer.AsMemory(0, _count), finish: true, cancellationToken);

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}
