using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal enum TextKind : byte
    {
        // The parameters are no message, or user32 has converted them.
        None,
        Unicode,
        Ansi,
    }

    // NT: the Sfn functions of gapfnScSendMessage that carry text, and SfnCOPYDATA for a message to another process.
    internal enum TextThunk : byte
    {
        None,
        Character,
        In,
        Out,
        Line,
        Length,
        BoxItem,
        BoxLength,
        CopyData,
    }

    // One entry into a window procedure. The parameters are still those of the sender.
    internal readonly record struct WindowProcEntry(ulong Callback, ulong ArgumentBuffer, ulong Hwnd, WinWindow Window, ulong Procedure, uint Message, ulong WParam,
        ulong LParam, TextKind Sender, bool ToAnsi)
    {
        internal bool FromAnsi => Sender == TextKind.Ansi;
    }

    // devdocs/architecture.md, Text in messages.
    internal static class MessageText
    {
        private const uint WM_DEVMODECHANGE = 0x001B;
        private const uint EM_REPLACESEL = 0x00C2;
        private const uint EM_GETLINE = 0x00C4;
        private const uint EM_SETPASSWORDCHAR = 0x00CC;
        private const uint WM_IME_COMPOSITION = 0x010F;
        private const uint WM_MENUCHAR = 0x0120;
        private const uint CB_ADDSTRING = 0x0143;
        private const uint CB_DIR = 0x0145;
        private const uint CB_GETLBTEXT = 0x0148;
        private const uint CB_GETLBTEXTLEN = 0x0149;
        private const uint CB_INSERTSTRING = 0x014A;
        private const uint CB_FINDSTRING = 0x014C;
        private const uint CB_SELECTSTRING = 0x014D;
        private const uint CB_FINDSTRINGEXACT = 0x0158;
        private const uint LB_ADDSTRING = 0x0180;
        private const uint LB_INSERTSTRING = 0x0181;
        private const uint LB_GETTEXT = 0x0189;
        private const uint LB_GETTEXTLEN = 0x018A;
        private const uint LB_SELECTSTRING = 0x018C;
        private const uint LB_DIR = 0x018D;
        private const uint LB_FINDSTRING = 0x018F;
        private const uint LB_ADDFILE = 0x0196;
        private const uint LB_FINDSTRINGEXACT = 0x01A2;
        private const uint WM_IME_CHAR = 0x0286;

        private const uint BoxOwnerDrawn = 0x0030;
        private const uint ListHasStrings = 0x0040;
        private const uint ComboHasStrings = 0x0200;

        internal static TextThunk ThunkOf(uint Message) => Message switch
        {
            Win32kHelper.WM_SETTEXT or Win32kHelper.WM_SETTINGCHANGE or WM_DEVMODECHANGE or EM_REPLACESEL or CB_DIR or LB_DIR or LB_ADDFILE => TextThunk.In,
            CB_ADDSTRING or CB_INSERTSTRING or CB_FINDSTRING or CB_SELECTSTRING or CB_FINDSTRINGEXACT => TextThunk.In,
            LB_ADDSTRING or LB_INSERTSTRING or LB_SELECTSTRING or LB_FINDSTRING or LB_FINDSTRINGEXACT => TextThunk.In,
            Win32kHelper.WM_GETTEXT => TextThunk.Out,
            Win32kHelper.WM_GETTEXTLENGTH => TextThunk.Length,
            EM_GETLINE => TextThunk.Line,
            CB_GETLBTEXT or LB_GETTEXT => TextThunk.BoxItem,
            CB_GETLBTEXTLEN or LB_GETTEXTLEN => TextThunk.BoxLength,
            Win32kHelper.WM_CHARTOITEM or EM_SETPASSWORDCHAR or Win32kHelper.WM_CHAR or Win32kHelper.WM_DEADCHAR or Win32kHelper.WM_SYSCHAR or Win32kHelper.WM_SYSDEADCHAR => TextThunk.Character,
            WM_IME_COMPOSITION or WM_MENUCHAR or WM_IME_CHAR => TextThunk.Character,
            _ => TextThunk.None,
        };

        private static bool IsBoxMessage(uint Message) => Message is >= CB_ADDSTRING and <= CB_FINDSTRINGEXACT or >= LB_ADDSTRING and <= LB_FINDSTRINGEXACT;

        private static bool IsComboMessage(uint Message) => Message <= CB_FINDSTRINGEXACT;

        // An owner drawn box without strings has data where others have text.
        internal static bool HasText(WinWindow Window, uint Message) => !IsBoxMessage(Message) || Message is CB_DIR or LB_DIR or LB_ADDFILE
            || (Window.Style & BoxOwnerDrawn) == 0 || (Window.Style & (IsComboMessage(Message) ? ComboHasStrings : ListHasStrings)) != 0;

        private static uint MaxTextBytes => MemoryBudget.PooledIoBytes;

        // No data means that the target takes the pointer of the sender. False when the text cannot be read, or is too long to convert.
        internal static bool TryConvertInput(BinaryEmulator Instance, WinWindow Window, uint Message, ulong LParam, bool FromAnsi, bool ToAnsi, out byte[] Data)
        {
            Data = null;
            if (FromAnsi == ToAnsi || LParam == 0 || ThunkOf(Message) != TextThunk.In || !HasText(Window, Message))
                return true;

            if (!TryReadText(Instance, LParam, FromAnsi, out string Text))
                return false;

            Data = Instance.WinHelper.EncodeText(Text, ToAnsi);
            return true;
        }

        internal static bool Enter(BinaryEmulator Instance, WindowProcEntry Entry, in WindowHookFrame Frame, WinCallbackContinuation Then)
        {
            TextThunk Thunk = Entry.Sender == TextKind.None || Entry.Window == null ? TextThunk.None : ThunkOf(Entry.Message);
            switch (Thunk)
            {
                case TextThunk.None:
                    break;

                case TextThunk.Character:
                    Entry = Entry with { WParam = ConvertCharacter(Instance, Entry.Message, Entry.WParam, Entry.FromAnsi, Entry.ToAnsi) };
                    break;

                case TextThunk.In:
                    if (!TryConvertInput(Instance, Entry.Window, Entry.Message, Entry.LParam, Entry.FromAnsi, Entry.ToAnsi, out byte[] Data))
                        return false;

                    if (Data == null)
                        break;

                    return new WinMessageTextReply(Entry, Frame, Then, Thunk).EnterWith(Instance, Entry.Message, Entry.WParam, Data, Data.Length);

                default:
                    return new WinMessageTextReply(Entry, Frame, Then, Thunk).Begin(Instance);
            }

            return EnterProcedure(Instance, Entry, Frame, Then, Entry.Message, Entry.WParam, Entry.LParam);
        }

        internal static bool EnterProcedure(BinaryEmulator Instance, in WindowProcEntry Entry, in WindowHookFrame Frame, WinCallbackContinuation Then,
            uint Message, ulong WParam, ulong LParam, ulong TextBuffer = 0)
        {
            Win32kHelper.WriteWindowProcCallbackArguments(Instance, Entry.ArgumentBuffer, Entry.Hwnd, Entry.Procedure, Message, WParam, LParam);
            return Instance.WinHelper.EnterUserCallback(Entry.Callback, Win32kHelper.WindowProcCallbackIndex, Entry.ArgumentBuffer, Then, Frame.SyscallRetryRip,
                Frame.DeferredSyscallResult, Frame.ReceivedSend, Entry.Window, TextBuffer: TextBuffer);
        }

        // NT: the kernel holds a character as Unicode, and both conversions take two at once.
        private static ulong ConvertCharacter(BinaryEmulator Instance, uint Message, ulong WParam, bool FromAnsi, bool ToAnsi)
        {
            // user32 has converted these two before the call.
            if (Message is Win32kHelper.WM_CHAR or EM_SETPASSWORDCHAR)
                FromAnsi = false;

            bool HasIndex = Message is Win32kHelper.WM_CHARTOITEM or WM_MENUCHAR;
            ulong Character = HasIndex ? (ushort)WParam : WParam;
            Span<byte> Bytes = stackalloc byte[4];
            Bytes.Clear();
            if (FromAnsi)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(Bytes, (ushort)Character);
                string Text = Instance.WinHelper.FromAnsiBytes(Bytes.Slice(0, 2));
                Character = (uint)(Text.Length > 0 ? Text[0] : 0) | (uint)(Text.Length > 1 ? Text[1] : 0) << 16;
            }

            if (ToAnsi)
            {
                Span<char> Pair = [(char)(ushort)Character, (char)(ushort)(Character >> 16)];
                byte[] Converted = Instance.WinHelper.ToAnsiBytes(new string(Pair));
                Bytes.Clear();
                Converted.AsSpan(0, Math.Min(Converted.Length, Bytes.Length)).CopyTo(Bytes);
                Character = BinaryPrimitives.ReadUInt32LittleEndian(Bytes);
            }

            return HasIndex ? (WParam & 0xFFFF0000) | (ushort)Character : Character;
        }

        internal static bool TryMeasure(BinaryEmulator Instance, ulong Address, bool Ansi, out uint Bytes)
        {
            Bytes = 0;
            int Unit = Ansi ? 1 : 2;
            uint Room = (uint)Instance.AccessibleLength(Address, MaxTextBytes, false) & (uint)-Unit;
            Span<byte> Part = stackalloc byte[0x200];
            for (uint Done = 0; Done < Room; Done += (uint)Part.Length)
            {
                Part = Part.Slice(0, (int)Math.Min((uint)Part.Length, Room - Done));
                if (!Instance.ReadMemory(Address + Done, Part))
                    return false;

                int Units = Ansi ? Part.IndexOf((byte)0) : MemoryMarshal.Cast<byte, char>(Part).IndexOf('\0');
                if (Units < 0)
                    continue;

                Bytes = Done + (uint)((Units + 1) * Unit);
                return true;
            }

            return false;
        }

        internal static bool TryReadText(BinaryEmulator Instance, ulong Address, bool Ansi, out string Text)
        {
            Text = null;
            int Unit = Ansi ? 1 : 2;
            int Room = (int)Instance.AccessibleLength(Address, MaxTextBytes, false) & -Unit;
            byte[] Data = new byte[Math.Min(Room, 0x100)];
            for (int Done = 0; Done < Room;)
            {
                if (!Instance.ReadMemory(Address + (uint)Done, Data.AsSpan(Done)))
                    return false;

                for (; Done < Data.Length; Done += Unit)
                {
                    if (Data[Done] != 0 || (!Ansi && Data[Done + 1] != 0))
                        continue;

                    ReadOnlySpan<byte> Bytes = Data.AsSpan(0, Done);
                    Text = Ansi ? Instance.WinHelper.FromAnsiBytes(Bytes) : Encoding.Unicode.GetString(Bytes);
                    return true;
                }

                Array.Resize(ref Data, (int)Math.Min(Room, 2L * Data.Length));
            }

            return false;
        }

        // For a hook, which sees the text that goes in.
        internal static bool TryConvertForHook(BinaryEmulator Instance, WindowHookEvent Event, bool ToAnsi, out ulong WParam, out byte[] Data)
        {
            WParam = Event.WParam;
            Data = null;
            if (Event.Sender == TextKind.None)
                return true;

            bool FromAnsi = Event.Sender == TextKind.Ansi;
            if (ThunkOf(Event.Message) == TextThunk.Character)
                WParam = ConvertCharacter(Instance, Event.Message, WParam, FromAnsi, ToAnsi);

            return TryConvertInput(Instance, Event.Window, Event.Message, Event.LParam, FromAnsi, ToAnsi, out Data);
        }

        // How many characters an output buffer takes, with room for the terminator that NT adds.
        internal static int LimitCharacters(ulong Count) => (int)Math.Min(Count, MaxTextBytes / sizeof(char) - 2);
    }

    // The way back of one entry into a procedure that carries text.
    internal sealed class WinMessageTextReply : WinCallbackContinuation
    {
        private const ulong BoxError = ulong.MaxValue;

        private WindowProcEntry Entry;
        private readonly WindowHookFrame Frame;
        private readonly WinCallbackContinuation Then;
        private TextThunk Thunk;
        private ulong Buffer;
        private int BufferSize;
        private bool Doubled;
        private bool Counts;
        private bool HasItemLength;
        private int Capacity;
        private ulong Length;

        internal WinMessageTextReply(in WindowProcEntry Entry, in WindowHookFrame Frame, WinCallbackContinuation Then, TextThunk Thunk)
        {
            this.Entry = Entry;
            this.Frame = Frame;
            this.Then = Then;
            this.Thunk = Thunk;
        }

        internal override bool AnswersSender => true;

        private bool Crosses => Entry.FromAnsi != Entry.ToAnsi;

        private int TargetUnit => Entry.ToAnsi ? 1 : 2;

        internal bool Begin(BinaryEmulator Instance)
        {
            switch (Thunk)
            {
                case TextThunk.Out:
                    return BeginOutput(Instance, WinEmulatedThread.GetState(Instance.CurrentThread));

                case TextThunk.Line:
                    byte[] Count = new byte[2];
                    if (!Crosses || !Instance.ReadMemory(Entry.LParam, Count))
                        break;

                    Capacity = BinaryPrimitives.ReadUInt16LittleEndian(Count);
                    return EnterWith(Instance, Entry.Message, Entry.WParam, Count, Math.Max(Capacity, 2) * 2);

                // NT asks for the length first, also between windows of one kind.
                case TextThunk.BoxItem:
                    return EnterPlain(Instance, Entry.Message + 1, 0);

                default:
                    return EnterPlain(Instance, Entry.Message, 0);
            }

            return EnterPlain(Instance, Entry.Message, Entry.LParam);
        }

        // NT: SfnOUTSTRING. An ANSI procedure gets the size of the buffer in bytes. One that hands the message on to a Unicode procedure
        // hands on that number, which is halved again there.
        private bool BeginOutput(BinaryEmulator Instance, WindowsThreadState State)
        {
            ulong Room = Entry.WParam;
            if (!Entry.ToAnsi && State.TextRoomDoubled)
            {
                State.TextRoomDoubled = false;
                Room /= 2;
            }

            if (!Crosses)
                return MessageText.EnterProcedure(Instance, Entry, Frame, this, Entry.Message, Room, Entry.LParam);

            Capacity = MessageText.LimitCharacters(Entry.WParam);
            Room = Math.Min(Room, (ulong)Capacity);
            if (Entry.ToAnsi)
            {
                Room *= 2;
                State.TextRoomDoubled = Doubled = true;
            }

            if (EnterWith(Instance, Entry.Message, Room, null, (Capacity + 2) * 2))
                return true;

            if (Doubled)
                State.TextRoomDoubled = Doubled = false;
            return false;
        }

        private bool EnterPlain(BinaryEmulator Instance, uint Message, ulong LParam)
            => MessageText.EnterProcedure(Instance, Entry, Frame, this, Message, Entry.WParam, LParam);

        // The text lies above the arguments of the callback, or in memory of its own that goes with the frame.
        internal bool EnterWith(BinaryEmulator Instance, uint Message, ulong WParam, byte[] Data, int Size)
        {
            BufferSize = Size;
            if (Size > Win32kHelper.WindowProcTextRoom)
            {
                Buffer = Instance.WinHelper.MapCallbackText(Data, Size);
                return Buffer != 0 && MessageText.EnterProcedure(Instance, Entry, Frame, this, Message, WParam, Buffer, TextBuffer: Buffer);
            }

            Buffer = Entry.ArgumentBuffer + Win32kHelper.WindowProcArgumentHeaderSize;
            Instance.WinHelper.WriteZeroMemory(Buffer, (uint)Size);
            return (Data == null || Instance.WriteMemory(Buffer, Data)) && MessageText.EnterProcedure(Instance, Entry, Frame, this, Message, WParam, Buffer);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Emulator.CurrentThread);
            if (Doubled)
                State.TextRoomDoubled = Doubled = false;

            if (GoOn(Emulator, State, ref Value))
                return true;

            if (Then is not { AnswersSender: true })
                Frame.ReceivedSend?.EndDelivery(Emulator, Value);

            return Then != null && Then.Resume(Emulator, ref Value);
        }

        // True while another entry of the same message runs.
        private bool GoOn(BinaryEmulator Instance, WindowsThreadState State, ref ulong Value)
        {
            if (Counts)
            {
                Counts = State.CountsText = false;
                Value = (int)Value > 0 ? Win32kHelper.WindowTextLength(Instance, ReadOutput(Instance, Value), Entry.FromAnsi) : 0;
                return HasItemLength && TakeItemLength(Instance, ref Value);
            }

            switch (Thunk)
            {
                case TextThunk.Length:
                case TextThunk.BoxLength:
                case TextThunk.BoxItem when !HasItemLength:
                    HasItemLength = Thunk == TextThunk.BoxItem;
                    if (CountsItself(Instance, State, ref Value))
                        return true;

                    return HasItemLength && TakeItemLength(Instance, ref Value);

                case TextThunk.Out when Crosses:
                case TextThunk.Line when Crosses && BufferSize != 0:
                    TakeText(Instance, ref Value);
                    return false;

                case TextThunk.BoxItem:
                    TakeItem(Instance, ref Value);
                    return false;

                default:
                    return false;
            }
        }

        // NT: SfnGETDBCSTEXTLENGTHS. A length in the other kind takes the text itself.
        private bool CountsItself(BinaryEmulator Instance, WindowsThreadState State, ref ulong Value)
        {
            if (!Crosses || (int)Value <= 0)
                return false;

            if (Instance.WinHelper.GetWindow(Entry.Window.Hwnd) != Entry.Window)
            {
                Value = Thunk == TextThunk.Length ? Value : 0;
                return false;
            }

            if (!MessageText.HasText(Entry.Window, Entry.Message))
            {
                Value = (ulong)Instance.WinHelper.PointerSize;
                return false;
            }

            if (State.CountsText)
            {
                Value *= Entry.FromAnsi ? 2u : 1u;
                return false;
            }

            uint Message = Thunk == TextThunk.BoxItem ? Entry.Message : Entry.Message - 1;
            int Count = MessageText.LimitCharacters(Value + 1);
            Counts = State.CountsText = true;
            if (EnterWith(Instance, Message, Thunk == TextThunk.Length ? (ulong)Count : Entry.WParam, null, Count * TargetUnit))
                return true;

            Counts = State.CountsText = false;
            return false;
        }

        private bool TakeItemLength(BinaryEmulator Instance, ref ulong Value)
        {
            if ((int)Value == -1 || Instance.WinHelper.GetWindow(Entry.Window.Hwnd) != Entry.Window)
            {
                Value = BoxError;
                return false;
            }

            ulong Item = Entry.LParam;
            if (Frame.ReceivedSend?.TryMakeRoom(Instance, (uint)Value, ref Item) == false)
            {
                Value = BoxError;
                return false;
            }

            Entry = Entry with { LParam = Item };
            Length = Value;
            Capacity = MessageText.LimitCharacters((uint)Value + 1UL);
            bool Entered = Crosses
                ? EnterWith(Instance, Entry.Message, Entry.WParam, null, (Capacity + 2) * 2)
                : EnterPlain(Instance, Entry.Message, Entry.LParam);
            if (!Entered)
                Value = BoxError;
            return Entered;
        }

        private void TakeItem(BinaryEmulator Instance, ref ulong Value)
        {
            if ((int)Value < 0)
                return;

            if (!MessageText.HasText(Entry.Window, Entry.Message))
            {
                if (Crosses && !IsAbandoned && Instance.WinHelper.TryReadPointer(Buffer, out ulong Item))
                    Instance.WinHelper.WritePointer(Entry.LParam, Item);
                Value = Entry.FromAnsi ? 8u : 4u;
                return;
            }

            if (Crosses)
                TakeText(Instance, ref Value);
            Value = Math.Min(Value, Length);
        }

        private bool IsAbandoned => Frame.ReceivedSend is { Abandoned: true };

        // NT: CalcOutputStringSize and CopyOutputString. The result counts the whole text, also when the buffer of the sender takes less.
        private void TakeText(BinaryEmulator Instance, ref ulong Value)
        {
            if (IsAbandoned)
                return;

            int Unit = Entry.FromAnsi ? 1 : 2;
            string Text = (int)Value <= 0 ? string.Empty : ReadOutput(Instance, Value);
            byte[] Data = Entry.FromAnsi ? Instance.WinHelper.ToAnsiBytes(Text) : Encoding.Unicode.GetBytes(Text);
            int Fits = Math.Min(Data.Length, Capacity * Unit);
            Value = (ulong)(Data.Length / Unit);
            if (Thunk != TextThunk.Line && Fits < Capacity * Unit)
            {
                Array.Resize(ref Data, Fits + Unit);
                Data.AsSpan(Fits).Clear();
                Fits += Unit;
            }

            Instance.WriteMemory(Entry.LParam, Data.AsSpan(0, Fits));
        }

        private string ReadOutput(BinaryEmulator Instance, ulong Count)
        {
            byte[] Data = new byte[(int)Math.Min((uint)Count * (ulong)TargetUnit, (ulong)BufferSize)];
            if (!Instance.ReadMemory(Buffer, Data))
                return string.Empty;

            return Entry.ToAnsi ? Instance.WinHelper.FromAnsiBytes(Data) : Encoding.Unicode.GetString(Data);
        }
    }
}
