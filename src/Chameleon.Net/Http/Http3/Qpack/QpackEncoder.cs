using Chameleon.Net.Http.Http2.Hpack;

namespace Chameleon.Net.Http.Http3.Qpack;

/// <summary>Encodes field sections against the static table only: always allowed, never blocks, and leaves the encoder stream silent.</summary>
internal static class QpackEncoder
{
    /// <param name="headers">Lower-case names, pseudo-headers first.</param>
    public static byte[] Encode(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        // Required Insert Count and Base, both 0: no dynamic table.
        var section = new List<byte>(256) { 0, 0 };
        foreach (var (name, value) in headers)
        {
            var index = QpackStaticTable.IndexOf(name, value);
            if (index >= 0)
            {
                HpackInteger.Write(section, index, 6, 0xC0);
                continue;
            }

            index = QpackStaticTable.IndexOfName(name);
            if (index >= 0)
            {
                HpackInteger.Write(section, index, 4, 0x50);
            }
            else
            {
                QpackPrimitives.WriteString(section, name, 3, 0x20);
            }

            QpackPrimitives.WriteString(section, value, 7, 0);
        }

        return [.. section];
    }
}
