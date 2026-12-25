using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Memory of the sender behind a message to another process. Tag is COPYDATASTRUCT.dwData. An item with a size is one of an
    // owner drawn box without strings, which has data in place of text.
    internal readonly record struct SentBlock(TextThunk Kind, ulong Address = 0, uint Bytes = 0, byte Unit = 1, ulong Tag = 0)
    {
        // The structure of the receiver lies in front of its data.
        internal const uint CopyDataHead = 32;

        internal uint InputBytes => Kind switch
        {
            TextThunk.In => Bytes,
            TextThunk.Line => sizeof(ushort),
            TextThunk.CopyData => Address == 0 ? 0 : Bytes,
            _ => 0,
        };

        // 0 for the text of an item, whose room is made when its length is known.
        internal ulong MappedBytes => Kind switch
        {
            TextThunk.In => Bytes,
            TextThunk.Out => Math.Max(Bytes, Unit),
            TextThunk.Line => Math.Max(Bytes, sizeof(ushort)),
            TextThunk.BoxItem when Bytes != 0 => sizeof(ulong),
            TextThunk.CopyData => CopyDataHead + Math.Max((ulong)InputBytes, 1),
            _ => 0,
        };

        // How much of the receiver's memory answers the sender. A text has its terminator when the room takes it.
        internal uint AnswerBytes(ulong Result, ulong Mapped) => Kind switch
        {
            TextThunk.Out => (uint)Math.Min(Bytes, ((ulong)(uint)Result + 1) * Unit),
            TextThunk.Line => (uint)Math.Min(Bytes, (ulong)(uint)Result * Unit),
            TextThunk.BoxItem when (int)Result >= 0 => Bytes != 0 ? Bytes : (uint)Math.Min(Mapped, ((ulong)(uint)Result + 1) * Unit),
            _ => 0,
        };

        // An item has the length that the sender was told, so its text takes what comes.
        internal bool Takes(uint AnswerBytes) => Kind switch
        {
            TextThunk.Out or TextThunk.Line => AnswerBytes <= Bytes,
            TextThunk.BoxItem => Bytes == 0 || AnswerBytes <= Bytes,
            _ => false,
        };

        // False when the message cannot be sent, because its memory cannot be read or because its pointer means nothing in another process.
        internal static bool TryTake(BinaryEmulator Instance, WinWindow Target, uint Message, ref ulong WParam, ulong LParam, bool Ansi, out SentBlock Block)
        {
            Block = default;
            if (Message == Win32kHelper.WM_COPYDATA)
                return TryTakeCopyData(Instance, LParam, out Block);

            byte Unit = (byte)(Ansi ? 1 : 2);
            switch (MessageText.ThunkOf(Message))
            {
                case TextThunk.In when LParam != 0 && MessageText.HasText(Target, Message):
                    if (!MessageText.TryMeasure(Instance, LParam, Ansi, out uint Bytes))
                        return false;

                    Block = new SentBlock(TextThunk.In, LParam, Bytes, Unit);
                    return true;

                case TextThunk.Out:
                    WParam = LParam == 0 ? 0 : (ulong)MessageText.LimitCharacters(WParam);
                    Block = new SentBlock(TextThunk.Out, LParam, (uint)WParam * Unit, Unit);
                    return true;

                case TextThunk.Line:
                    Span<byte> Count = stackalloc byte[sizeof(ushort)];
                    if (!Instance.ReadMemory(LParam, Count))
                        return false;

                    Block = new SentBlock(TextThunk.Line, LParam, (uint)BinaryPrimitives.ReadUInt16LittleEndian(Count) * Unit, Unit);
                    return true;

                case TextThunk.BoxItem:
                    Block = new SentBlock(TextThunk.BoxItem, LParam, MessageText.HasText(Target, Message) ? 0 : (uint)Instance.WinHelper.PointerSize, Unit);
                    return true;

                case TextThunk.None when Win32kHelper.NamesMemory(Message, WParam, LParam):
                    if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                        Instance.TriggerEventMessage($"[!] Message 0x{Message:X} names memory in a way that does not go to another process.", LogFlags.Issues);
                    return false;

                default:
                    return true;
            }
        }

        private static bool TryTakeCopyData(BinaryEmulator Instance, ulong LParam, out SentBlock Block)
        {
            Block = default;
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Data = stackalloc byte[24];
            Data = Data.Slice(0, (int)PointerSize * 3);
            if (LParam == 0 || !Instance.ReadMemory(LParam, Data))
                return false;

            uint Bytes = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice((int)PointerSize));
            ulong Address = WinSysHelper.ReadPointerField(Data, 2, PointerSize);
            if (Address != 0 && Bytes > MemoryBudget.SentMessageBytes)
            {
                Utils.LogError($"[-] WM_COPYDATA with {Bytes} bytes for another process is refused.");
                return false;
            }

            if (Address != 0 && Instance.AccessibleLength(Address, Bytes, false) != Bytes)
                return false;

            Block = new SentBlock(TextThunk.CopyData, Address, Bytes, 1, WinSysHelper.ReadPointerField(Data, 0, PointerSize));
            return true;
        }

        internal bool TryWriteCopyData(BinaryEmulator Instance, ulong Mapped)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Data = stackalloc byte[24];
            Data.Clear();
            WinSysHelper.WritePointerField(Data, 0, PointerSize, Tag);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice((int)PointerSize), Bytes);
            WinSysHelper.WritePointerField(Data, 2, PointerSize, Address == 0 ? 0 : Mapped + CopyDataHead);
            return Instance.WriteMemory(Mapped, Data.Slice(0, (int)PointerSize * 3));
        }
    }

    // Bytes that go with a request, inside it or in memory beside it when they are too many for a lane. The memory lives until the request ends.
    internal static class SentBytes
    {
        internal static bool TryAttach(BinaryEmulator Instance, ReadOnlySpan<byte> Head, ulong Address, uint Bytes, out byte[] Request, out GuestSharedMemory Beside)
        {
            Beside = null;
            Request = null;
            if (Bytes <= GuestSessionMailbox.MaxPayloadBytes - Head.Length)
            {
                Request = new byte[Head.Length + (int)Bytes];
                Head.CopyTo(Request);
                return Bytes == 0 || Instance.ReadMemory(Address, Request.AsSpan(Head.Length));
            }

            Beside = Bytes > int.MaxValue ? null : GuestSharedMemory.Create(Bytes);
            if (Beside == null)
                return false;

            if (!Instance.ReadMemory(Address, SpanOf(Beside, Bytes), Bytes))
            {
                Beside.Dispose();
                Beside = null;
                return false;
            }

            Request = [.. Head, .. Encoding.UTF8.GetBytes(Beside.Location)];
            return true;
        }

        internal static bool TryDeliver(BinaryEmulator Instance, ReadOnlySpan<byte> Attached, uint Bytes, bool IsBeside, ulong Address)
        {
            if (!IsBeside)
                return Attached.Length == Bytes && (Bytes == 0 || Instance.WriteMemory(Address, Attached));

            if (Bytes > int.MaxValue)
                return false;

            using GuestSharedMemory Beside = GuestSharedMemory.Open(Encoding.UTF8.GetString(Attached), Bytes);
            return Beside != null && Instance.WriteMemory(Address, SpanOf(Beside, Bytes));
        }

        private static unsafe Span<byte> SpanOf(GuestSharedMemory Memory, uint Bytes) => new Span<byte>((byte*)Memory.Pointer, (int)Bytes);
    }
}
