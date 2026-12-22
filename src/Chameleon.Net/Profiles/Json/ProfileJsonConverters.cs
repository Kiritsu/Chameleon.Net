using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chameleon.Net.Profiles.Json;

/// <summary>A TLS registry value (cipher suite, group, signature scheme, version), written as the registries do: <c>"0x1301"</c>. Plain
/// numbers, as in a JA3 string, are read too.</summary>
[JsonConverter(typeof(CodepointConverter))]
internal readonly record struct Codepoint(ushort Value);

internal sealed class CodepointConverter : JsonConverter<Codepoint>
{
    public override Codepoint Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetUInt16(out var number))
        {
            return new Codepoint(number);
        }

        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: > 2 and <= 6 } text && text.StartsWith("0x", StringComparison.Ordinal)
            && ushort.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value))
        {
            return new Codepoint(value);
        }

        throw new JsonException("Expected a value from 0x0000 to 0xFFFF, such as \"0x1301\" or 4865.");
    }

    public override void Write(Utf8JsonWriter writer, Codepoint value, JsonSerializerOptions options) =>
        writer.WriteStringValue(string.Create(CultureInfo.InvariantCulture, $"0x{value.Value:X4}"));
}

/// <summary>Bytes sent as they are, written as hex.</summary>
[JsonConverter(typeof(HexBytesConverter))]
internal readonly record struct HexBytes(ReadOnlyMemory<byte> Value);

internal sealed class HexBytesConverter : JsonConverter<HexBytes>
{
    public override HexBytes Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        try
        {
            if (reader.TokenType == JsonTokenType.String)
            {
                return new HexBytes(Convert.FromHexString(reader.GetString()!));
            }
        }
        catch (FormatException)
        {
            // Reported below.
        }

        throw new JsonException("Expected bytes as a string of hexadecimal digits, two per byte, such as \"00ff\".");
    }

    public override void Write(Utf8JsonWriter writer, HexBytes value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Convert.ToHexStringLower(value.Value.Span));
}

/// <summary>An enum as its camelCase name, and nothing else: the framework's converter also takes other casings and, for flags, lists.</summary>
internal sealed class NameConverter<TEnum> : JsonConverter<TEnum>
    where TEnum : struct, Enum
{
    private static readonly Dictionary<string, TEnum> Values =
        Enum.GetNames<TEnum>().ToDictionary(JsonNamingPolicy.CamelCase.ConvertName, Enum.Parse<TEnum>, StringComparer.Ordinal);

    private static readonly Dictionary<TEnum, string> Names = Values.ToDictionary(static entry => entry.Value, static entry => entry.Key);

    public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        Parse(reader.TokenType == JsonTokenType.String ? reader.GetString() : null);

    public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options) => writer.WriteStringValue(Name(value));

    public override TEnum ReadAsPropertyName(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => Parse(reader.GetString());

    public override void WriteAsPropertyName(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options) => writer.WritePropertyName(Name(value));

    private static TEnum Parse(string? name) => name is not null && Values.TryGetValue(name, out var value)
        ? value
        : throw new JsonException($"{(name is null ? "Expected a string" : $"'{name}' is not known")}: one of {string.Join(", ", Values.Keys)}.");

    private static string Name(TEnum value) =>
        Names.TryGetValue(value, out var name) ? name : throw new JsonException($"{typeof(TEnum).Name} {value} has no name.");
}
