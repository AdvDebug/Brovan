// The input is the choices a generator makes, not the wire, so every mutation still decodes to a
// well-formed program. An exhausted input reads as zeros, which keeps decoding deterministic.

using System.Buffers.Binary;

namespace Brovan.Fuzz;

internal sealed class Choices
{
    public static readonly uint[] BoundaryU32 =
    {
        0, 1, 2, 3, 4, 8, 16, 31, 32, 33, 63, 64, 255, 256, 1023, 1024,
        0xFFFF, 0x10000, 1u << 20, (1u << 20) + 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
    };

    private byte[] _data = Array.Empty<byte>();
    private int _length;
    private int _at;

    public bool Exhausted => _at >= _length;

    public void Reset(ReadOnlySpan<byte> data)
    {
        if (_data.Length < data.Length)
            _data = new byte[Math.Max(data.Length, _data.Length * 2)];
        data.CopyTo(_data);
        _length = data.Length;
        _at = 0;
    }

    public byte Byte() => _at < _length ? _data[_at++] : (byte)0;

    public ushort U16() => (ushort)(Byte() | Byte() << 8);

    public uint U32() => U16() | (uint)U16() << 16;

    public bool Bool(int percent) => Byte() * 100 >= (100 - percent) * 256;

    public int Below(int n) => n <= 1 ? 0 : U16() % n;

    public T Pick<T>(IReadOnlyList<T> list) => list[Below(list.Count)];

    // Small counts reach the array paths, edge counts reach their bounds.
    public uint Count()
    {
        byte b = Byte();
        return b < 160 ? (uint)(b & 3)
            : b < 240 ? (uint)(b & 31)
            : BoundaryU32[b % BoundaryU32.Length];
    }

    public ulong Value(int size)
    {
        ulong value = (Byte() >> 5) switch
        {
            0 => 0,
            1 => 1,
            2 => Byte(),
            3 => 1UL << (Byte() % (size * 8)),
            4 => BoundaryU32[Byte() % BoundaryU32.Length],
            5 => ulong.MaxValue,
            _ => size <= 4 ? U32() : U32() | (ulong)U32() << 32,
        };
        return size >= 8 ? value : value & ((1UL << (size * 8)) - 1);
    }

    public void Fill(Span<byte> bytes)
    {
        Span<byte> word = stackalloc byte[4];
        for (int at = 0; at < bytes.Length; at += 4)
        {
            int n = Math.Min(4, bytes.Length - at);
            BinaryPrimitives.WriteUInt32LittleEndian(word, (uint)Value(n));
            word[..n].CopyTo(bytes[at..]);
        }
    }
}
