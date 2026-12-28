using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Text;

namespace Brovan.Stores
{
    internal sealed class ProtoWriter
    {
        private readonly ArrayBufferWriter<byte> _buffer = new();

        public ReadOnlySpan<byte> Written => _buffer.WrittenSpan;

        public ProtoWriter UInt(int field, ulong value)
        {
            Tag(field, 0);
            Varint(value);
            return this;
        }

        public ProtoWriter Int(int field, long value) => UInt(field, (ulong)value);

        public ProtoWriter Bool(int field, bool value) => UInt(field, value ? 1u : 0u);

        public ProtoWriter Fixed32(int field, uint value)
        {
            Tag(field, 5);
            BinaryPrimitives.WriteUInt32LittleEndian(_buffer.GetSpan(4), value);
            _buffer.Advance(4);
            return this;
        }

        public ProtoWriter Fixed64(int field, ulong value)
        {
            Tag(field, 1);
            BinaryPrimitives.WriteUInt64LittleEndian(_buffer.GetSpan(8), value);
            _buffer.Advance(8);
            return this;
        }

        public ProtoWriter Bytes(int field, ReadOnlySpan<byte> value)
        {
            Tag(field, 2);
            Varint((ulong)value.Length);
            value.CopyTo(_buffer.GetSpan(value.Length));
            _buffer.Advance(value.Length);
            return this;
        }

        public ProtoWriter String(int field, string value) => Bytes(field, Encoding.UTF8.GetBytes(value));

        public ProtoWriter Message(int field, ProtoWriter message) => Bytes(field, message.Written);

        private void Tag(int field, int wire) => Varint((ulong)(uint)((field << 3) | wire));

        private void Varint(ulong value) => _buffer.Advance(WriteVarint(_buffer.GetSpan(10), value));

        public static int VarintSize(ulong value) => value < 0x80 ? 1 : (70 - BitOperations.LeadingZeroCount(value)) / 7;

        public static int WriteVarint(Span<byte> span, ulong value)
        {
            int length = 0;
            while (value >= 0x80)
            {
                span[length++] = (byte)(value | 0x80);
                value >>= 7;
            }
            span[length++] = (byte)value;
            return length;
        }
    }

    internal readonly record struct ProtoField(int Number, int Wire, ulong Value, ReadOnlyMemory<byte> Data);

    internal sealed class ProtoMessage
    {
        private readonly List<ProtoField> _fields;

        private ProtoMessage(List<ProtoField> fields)
        {
            _fields = fields;
        }

        public static ProtoMessage Parse(ReadOnlyMemory<byte> data, int without = 0)
        {
            List<ProtoField> fields = new();
            int position = 0;
            while (TryRead(data, ref position, out ProtoField field))
            {
                if (field.Number != without)
                    fields.Add(field);
            }
            return new ProtoMessage(fields);
        }

        public static IEnumerable<ReadOnlyMemory<byte>> Blobs(ReadOnlyMemory<byte> data, int number)
        {
            int position = 0;
            while (TryRead(data, ref position, out ProtoField field))
            {
                if (field.Number == number && field.Wire == 2)
                    yield return field.Data;
            }
        }

        public static bool TryRead(ReadOnlyMemory<byte> data, ref int position, out ProtoField field)
        {
            ReadOnlySpan<byte> span = data.Span;
            if (position >= span.Length)
            {
                field = default;
                return false;
            }
            ulong tag = Varint(span, ref position);
            if (tag >> 3 is 0 or > int.MaxValue)
                throw new InvalidDataException("A Steam message has a bad field number.");
            int number = (int)(tag >> 3);
            int wire = (int)(tag & 7);
            switch (wire)
            {
                case 0:
                    field = new ProtoField(number, wire, Varint(span, ref position), default);
                    return true;
                case 1:
                    Need(span, position, 8);
                    field = new ProtoField(number, wire, BinaryPrimitives.ReadUInt64LittleEndian(span[position..]), default);
                    position += 8;
                    return true;
                case 5:
                    Need(span, position, 4);
                    field = new ProtoField(number, wire, BinaryPrimitives.ReadUInt32LittleEndian(span[position..]), default);
                    position += 4;
                    return true;
                case 2:
                    ulong length = Varint(span, ref position);
                    if (length > (ulong)(span.Length - position))
                        throw new InvalidDataException("A Steam message field runs past its end.");
                    field = new ProtoField(number, wire, 0, data.Slice(position, (int)length));
                    position += (int)length;
                    return true;
                default:
                    throw new InvalidDataException("A Steam message has an unknown field type.");
            }
        }

        private static void Need(ReadOnlySpan<byte> span, int position, int count)
        {
            if (count > span.Length - position)
                throw new InvalidDataException("A Steam message field runs past its end.");
        }

        private static ulong Varint(ReadOnlySpan<byte> span, ref int position)
        {
            ulong value = 0;
            for (int shift = 0; shift < 64; shift += 7)
            {
                if (position >= span.Length)
                    throw new InvalidDataException("A Steam message ends inside a number.");
                byte next = span[position++];
                value |= (ulong)(next & 0x7F) << shift;
                if ((next & 0x80) == 0)
                    return value;
            }
            throw new InvalidDataException("A Steam message has a number that is too long.");
        }

        // A singular field seen more than once takes its last value, as protobuf does.
        private bool TryScalar(int number, out ulong value)
        {
            for (int i = _fields.Count - 1; i >= 0; i--)
            {
                if (_fields[i].Number == number && _fields[i].Wire != 2)
                {
                    value = _fields[i].Value;
                    return true;
                }
            }
            value = 0;
            return false;
        }

        public bool Has(int number)
        {
            foreach (ProtoField field in _fields)
            {
                if (field.Number == number)
                    return true;
            }
            return false;
        }

        public ulong UInt(int number, ulong fallback = 0) => TryScalar(number, out ulong value) ? value : fallback;

        public int Int32(int number, int fallback = 0) => TryScalar(number, out ulong value) ? (int)(long)value : fallback;

        public bool Bool(int number) => TryScalar(number, out ulong value) && value != 0;

        public float Float(int number) => TryScalar(number, out ulong value) ? BitConverter.Int32BitsToSingle((int)(uint)value) : 0;

        public ReadOnlyMemory<byte>? Bytes(int number)
        {
            for (int i = _fields.Count - 1; i >= 0; i--)
            {
                if (_fields[i].Number == number && _fields[i].Wire == 2)
                    return _fields[i].Data;
            }
            return null;
        }

        public string String(int number) => Bytes(number) is { } bytes ? Encoding.UTF8.GetString(bytes.Span) : null;

        public IEnumerable<ProtoMessage> Messages(int number)
        {
            foreach (ProtoField field in _fields)
            {
                if (field.Number == number && field.Wire == 2)
                    yield return Parse(field.Data);
            }
        }

        public List<ulong> UInts(int number)
        {
            List<ulong> values = new();
            foreach (ProtoField field in _fields)
            {
                if (field.Number != number)
                    continue;
                if (field.Wire != 2)
                {
                    values.Add(field.Value);
                    continue;
                }
                ReadOnlySpan<byte> packed = field.Data.Span;
                int position = 0;
                while (position < packed.Length)
                    values.Add(Varint(packed, ref position));
            }
            return values;
        }
    }
}
