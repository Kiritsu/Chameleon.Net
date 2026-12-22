using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Chameleon.Net.Profiles.Json;

namespace Chameleon.Net.Profiles;

/// <summary>Profiles as JSON files, to load at run time instead of compiling them in. A file says everything the profile does, extensions,
/// frames and headers in the order they are sent.
/// <para>Reading is strict, since anything skipped would be a wrong fingerprint: an unknown member, extension, frame or name, a missing
/// or repeated member and an impossible value are all errors that say where they are. Only <c>notes</c>, a list of strings for people, is
/// ignored; comments and trailing commas are allowed.</para>
/// <para>Files are treated as untrusted data: at most <see cref="MaxLength"/> bytes, and they can't name .NET types.</para>
/// <para>Read a file once and keep the profile: TLS sessions are shared per instance.</para></summary>
public sealed class JsonProfileSerializer : IProfileSerializer
{
    /// <summary>The format's version, a file's <c>schemaVersion</c>. A file of any other version is refused. It changes when the meaning of
    /// an existing member does; a new member doesn't need it, since versions that don't know the member refuse the file anyway.</summary>
    public const int SchemaVersion = 1;

    /// <summary>The largest file read, in bytes. Built-in profiles are around 10 KB.</summary>
    public const int MaxLength = 1024 * 1024;

    /// <summary>Quotes in client hints and the like stay readable as <c>\"</c>: files aren't meant to be embedded in HTML.</summary>
    private static readonly JsonTypeInfo<ClientProfileJson> Format = (JsonTypeInfo<ClientProfileJson>)new JsonSerializerOptions(ProfileJsonContext.Default.Options)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    }.GetTypeInfo(typeof(ClientProfileJson));

    /// <summary>Reads one profile, to the end of the stream.</summary>
    /// <exception cref="JsonException">The file is not a valid profile. The message and <see cref="JsonException.Path"/> say where.</exception>
    public ClientProfile Read(Stream source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var file = ReadToEnd(source);
        try
        {
            CheckStructure(file);
            var json = JsonSerializer.Deserialize(file.Span, Format) ?? throw new JsonException("Invalid profile: $ is null.", "$", null, null);
            ProfileJsonValidator.Validate(json);
            return ProfileJsonMapper.FromJson(json);
        }
        catch (JsonException exception) when (exception.Path is { } path && !exception.Message.Contains(path, StringComparison.Ordinal))
        {
            // The serializer adds the path to its own messages only, not to the converters'.
            throw new JsonException($"Invalid profile: {path}: {exception.Message}", path, exception.LineNumber, exception.BytePositionInLine, exception);
        }
        catch (InvalidOperationException exception)
        {
            // JsonDocument's, for an escape such as \ud800 alone. The serializer turns its own into a JsonException.
            throw new JsonException($"Invalid profile: {exception.Message}", exception);
        }
    }

    /// <exception cref="ArgumentException">The profile has a value <see cref="Read"/> would refuse.</exception>
    /// <exception cref="NotSupportedException">The profile has an extension or a frame of a type the format doesn't know.</exception>
    public void Write(ClientProfile profile, Stream destination) => Write(profile, destination, notes: null);

    /// <param name="notes">For whoever opens the file: <see cref="Read"/> ignores them.</param>
    internal static void Write(ClientProfile profile, Stream destination, IReadOnlyList<string>? notes)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(destination);
        byte[] file;
        try
        {
            var json = ProfileJsonMapper.ToJson(profile, SchemaVersion, notes);
            ProfileJsonValidator.Validate(json);
            // In memory first: a value without a name fails here, and must not leave half a file.
            file = JsonSerializer.SerializeToUtf8Bytes(json, Format);
        }
        catch (JsonException exception)
        {
            throw new ArgumentException(exception.Message, nameof(profile), exception);
        }

        destination.Write(file);
        destination.WriteByte((byte)'\n');
    }

    private static ReadOnlyMemory<byte> ReadToEnd(Stream source)
    {
        using var file = new MemoryStream();
        var buffer = new byte[16384];
        int read;
        while ((read = source.Read(buffer)) > 0)
        {
            if (file.Length + read > MaxLength)
            {
                throw new JsonException($"Invalid profile: larger than {MaxLength} bytes.");
            }

            file.Write(buffer, 0, read);
        }

        var bytes = file.GetBuffer().AsMemory(0, (int)file.Length);
        return bytes.Span.StartsWith("\uFEFF"u8) ? bytes[3..] : bytes;
    }

    /// <summary>What the serializer would report badly: another version, before anything that version has and this one doesn't, and
    /// extensions or frames without a type.</summary>
    private static void CheckStructure(ReadOnlyMemory<byte> file)
    {
        using var document = JsonDocument.Parse(file, new JsonDocumentOptions
        {
            AllowTrailingCommas = true,
            CommentHandling = JsonCommentHandling.Skip,
            MaxDepth = ProfileJsonContext.MaxDepth,
        });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("schemaVersion", out var version))
        {
            throw new JsonException("Invalid profile: $.schemaVersion is missing.", "$.schemaVersion", null, null);
        }

        if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out var number) || number != SchemaVersion)
        {
            throw new JsonException(
                $"Invalid profile: $.schemaVersion is {version.GetRawText()}, and this version of Chameleon.Net reads {SchemaVersion}.", "$.schemaVersion", null, null);
        }

        CheckTypes(root, "tls", "extensions");
        CheckTypes(root, "http2", "preface");
        CheckTypes(root, "http3", "tls", "extensions");
        CheckTypes(root, "http3", "quic", "transportParameters");
    }

    private static void CheckTypes(JsonElement root, params ReadOnlySpan<string> list)
    {
        var items = root;
        foreach (var name in list)
        {
            if (items.ValueKind != JsonValueKind.Object || !items.TryGetProperty(name, out items))
            {
                // Reported by the serializer.
                return;
            }
        }

        if (items.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        var index = 0;
        foreach (var item in items.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object && (!item.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String))
            {
                var path = $"$.{string.Join('.', list)}[{index}].type";
                throw new JsonException($"Invalid profile: {path} is missing or not a string.", path, null, null);
            }

            index++;
        }
    }
}
