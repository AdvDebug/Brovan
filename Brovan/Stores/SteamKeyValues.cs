using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Brovan.Stores
{
    // Entries keep their order, which is the depot mount order and the launch entry order.
    internal sealed class KeyValues
    {
        private const int MaxDepth = 64;

        private readonly List<(string Key, object Value)> _entries = new();
        private readonly Dictionary<string, int> _index = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<(string Key, object Value)> Entries => _entries;

        public string Text(string key) => _index.TryGetValue(key, out int at) ? _entries[at].Value as string : null;

        public KeyValues Node(string key) => _index.TryGetValue(key, out int at) ? _entries[at].Value as KeyValues : null;

        private void Add(string key, object value)
        {
            _index[key] = _entries.Count;
            _entries.Add((key, value));
        }

        public static KeyValues ParseText(ReadOnlySpan<byte> utf8)
        {
            string text = Encoding.UTF8.GetString(utf8);
            int position = 0;
            return ParseTextNode(text, ref position, 0);
        }

        private static KeyValues ParseTextNode(string text, ref int position, int depth)
        {
            if (depth > MaxDepth)
                throw new InvalidDataException("Steam's key values nest too deep.");
            KeyValues node = new();
            while (true)
            {
                (string key, bool quoted) = Token(text, ref position);
                if (key == null)
                {
                    if (depth == 0)
                        return node;
                    throw new InvalidDataException("Steam's key values end inside a section.");
                }
                if (!quoted && key == "}")
                {
                    if (depth == 0)
                        throw new InvalidDataException("Steam's key values close a section that is not open.");
                    return node;
                }
                (string value, bool valueQuoted) = Token(text, ref position);
                if (value == null)
                    throw new InvalidDataException("Steam's key values have a key without a value.");
                if (!valueQuoted && value == "{")
                    node.Add(key, ParseTextNode(text, ref position, depth + 1));
                else if (!valueQuoted && value == "}")
                    throw new InvalidDataException("Steam's key values have a key without a value.");
                else
                    node.Add(key, value);
            }
        }

        private static (string Text, bool Quoted) Token(string text, ref int position)
        {
            while (position < text.Length)
            {
                char next = text[position];
                if (char.IsWhiteSpace(next) || next == '\0')
                {
                    position++;
                    continue;
                }
                if (next == '/' && position + 1 < text.Length && text[position + 1] == '/')
                {
                    while (position < text.Length && text[position] != '\n')
                        position++;
                    continue;
                }
                break;
            }
            if (position >= text.Length)
                return (null, false);
            if (text[position] is '{' or '}')
                return (text[position++].ToString(), false);

            StringBuilder token = new();
            if (text[position] == '"')
            {
                position++;
                while (true)
                {
                    if (position >= text.Length)
                        throw new InvalidDataException("Steam's key values end inside a string.");
                    char next = text[position++];
                    if (next == '"')
                        return (token.ToString(), true);
                    if (next == '\\' && position < text.Length)
                    {
                        char escaped = text[position++];
                        token.Append(escaped switch { 'n' => '\n', 't' => '\t', _ => escaped });
                    }
                    else
                    {
                        token.Append(next);
                    }
                }
            }
            while (position < text.Length && !char.IsWhiteSpace(text[position]) && text[position] is not ('{' or '}' or '"'))
                token.Append(text[position++]);
            return (token.ToString(), false);
        }

        public static KeyValues ParseBinary(ReadOnlySpan<byte> data)
        {
            int position = 0;
            KeyValues node = ParseBinaryNode(data, ref position, 0);
            return node;
        }

        private static KeyValues ParseBinaryNode(ReadOnlySpan<byte> data, ref int position, int depth)
        {
            if (depth > MaxDepth)
                throw new InvalidDataException("Steam's key values nest too deep.");
            KeyValues node = new();
            while (position < data.Length)
            {
                byte type = data[position++];
                if (type is 8 or 11)
                    return node;
                string key = CString(data, ref position);
                switch (type)
                {
                    case 0:
                        node.Add(key, ParseBinaryNode(data, ref position, depth + 1));
                        break;
                    case 1:
                        node.Add(key, CString(data, ref position));
                        break;
                    case 2:
                    case 4:
                    case 6:
                        node.Add(key, BinaryPrimitives.ReadInt32LittleEndian(Take(data, ref position, 4)).ToString(CultureInfo.InvariantCulture));
                        break;
                    case 3:
                        node.Add(key, BinaryPrimitives.ReadSingleLittleEndian(Take(data, ref position, 4)).ToString(CultureInfo.InvariantCulture));
                        break;
                    case 7:
                        node.Add(key, BinaryPrimitives.ReadUInt64LittleEndian(Take(data, ref position, 8)).ToString(CultureInfo.InvariantCulture));
                        break;
                    case 10:
                        node.Add(key, BinaryPrimitives.ReadInt64LittleEndian(Take(data, ref position, 8)).ToString(CultureInfo.InvariantCulture));
                        break;
                    default:
                        throw new InvalidDataException("Steam's key values have an unknown value type.");
                }
            }
            if (depth > 0)
                throw new InvalidDataException("Steam's key values end inside a section.");
            return node;
        }

        private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> data, ref int position, int count)
        {
            if (count > data.Length - position)
                throw new InvalidDataException("Steam's key values end inside a value.");
            ReadOnlySpan<byte> value = data.Slice(position, count);
            position += count;
            return value;
        }

        private static string CString(ReadOnlySpan<byte> data, ref int position)
        {
            int end = data[position..].IndexOf((byte)0);
            if (end < 0)
                throw new InvalidDataException("Steam's key values end inside a string.");
            string text = Encoding.UTF8.GetString(data.Slice(position, end));
            position += end + 1;
            return text;
        }
    }
}
