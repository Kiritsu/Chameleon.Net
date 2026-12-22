using System.Collections;
using System.Reflection;
using Chameleon.Net.Profiles;

namespace Chameleon.Net.Tests.Support;

/// <summary>Compares profiles by everything in them: records holding lists don't compare by value.</summary>
internal static class ProfileAssert
{
    public static void Equal(ClientProfile expected, ClientProfile actual) => Equal(expected, actual, "profile");

    private static void Equal(object? expected, object? actual, string path)
    {
        if (expected is null || actual is null)
        {
            Assert.True(expected is null && actual is null, $"{path}: expected {expected ?? "null"}, got {actual ?? "null"}.");
            return;
        }

        switch (expected)
        {
            case ReadOnlyMemory<byte> bytes:
                Assert.True(bytes.Span.SequenceEqual(((ReadOnlyMemory<byte>)actual).Span), path);
                return;
            case string or ValueType when expected is not (ProfileIdentity or Http2Setting or Http2HeadersPriority or Http3Setting):
                // Key/value pairs of a dictionary come here too when both are plain.
                if (!IsPair(expected))
                {
                    Assert.True(expected.Equals(actual), $"{path}: expected {expected}, got {actual}.");
                    return;
                }

                break;
            case IEnumerable expectedItems:
                // In order, dictionaries included.
                var left = expectedItems.Cast<object?>().ToList();
                var right = ((IEnumerable)actual).Cast<object?>().ToList();
                Assert.True(left.Count == right.Count, $"{path}: expected {left.Count} items, got {right.Count}.");
                for (var i = 0; i < left.Count; i++)
                {
                    Equal(left[i], right[i], $"{path}[{i}]");
                }

                return;
        }

        Assert.True(expected.GetType() == actual.GetType(), $"{path}: expected a {expected.GetType()}, got a {actual.GetType()}.");
        foreach (var property in expected.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            Equal(property.GetValue(expected), property.GetValue(actual), $"{path}.{property.Name}");
        }
    }

    private static bool IsPair(object value) => value.GetType() is { IsGenericType: true } type && type.GetGenericTypeDefinition() == typeof(KeyValuePair<,>);
}
