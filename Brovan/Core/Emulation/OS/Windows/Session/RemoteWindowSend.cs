using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum WindowMessageParameterKind : byte
    {
        Value,

        // A clipboard format or a registered message. The number of a registered name is each process's own.
        RegisteredName,
    }

    // No pointer can cross here. What a message of the guest points to goes along as a SentBlock.
    internal readonly record struct WindowMessageParameters(ulong WParam, ulong LParam, WindowMessageParameterKind WKind = WindowMessageParameterKind.Value,
        WindowMessageParameterKind LKind = WindowMessageParameterKind.Value);

    /// <summary>
    /// Messages that a thread of one guest process sends to a window of another. The window's thread runs its procedure when
    /// it reads its queue, long after the request was answered, so the result comes back as a request of its own. The sender
    /// waits on its <see cref="WinSentMessageReply"/> as for a window of another thread. All of it runs under KernelLock.
    /// </summary>
    internal static class RemoteWindowSend
    {
        private const int MessageOffset = 0;
        private const int NamedOffset = 4;
        private const int BlockOffset = 5;
        private const int FlagsOffset = 6;
        private const int UnitOffset = 7;
        private const int SenderOffset = 8;
        private const int NameBytesOffset = 12;
        private const int WParamOffset = 16;
        private const int LParamOffset = 24;
        private const int TagOffset = 32;
        private const int BlockBytesOffset = 40;
        private const int NameOffset = 44;

        private const byte FlagAnsi = 1;
        private const byte FlagUnanswered = 2;
        private const byte FlagHasData = 4;
        private const byte FlagBeside = 8;

        private const int AnswerBytesOffset = 0;
        private const int AnswerFlagsOffset = 4;
        private const int AnswerHead = 5;
        private const byte AnswerBeside = 1;
        private const byte AnswerReceiverDied = 2;
        private const byte AnswerLost = 4;

        private const int CheckMilliseconds = 50;

        private enum Named : byte
        {
            None,
            Message,
            WParam,
            LParam,
        }

        private readonly record struct Send(WinSentMessageReply Reply, RemoteGuestProcess Target, SentBlock Block);

        private static readonly Dictionary<ulong, Send> Waiting = new Dictionary<ulong, Send>();
        private static ulong _lastId;
        private static long _nextCheck;

        // What messages of other processes hold in this one.
        private static ulong _mappedBytes;

        internal static bool HasWaiting => Waiting.Count != 0;

        internal static bool IsDue => DelayMs == HostWorkDelay.Due;

        internal static int DelayMs => Waiting.Count != 0 ? HostWorkDelay.Until(Volatile.Read(ref _nextCheck), HostWorkDelay.FineClock) : HostWorkDelay.Quiet;

        // NT: a 32-bit lParam goes to a 64-bit process with its sign, and wParam does not.
        internal static ulong WidenLParam(BinaryEmulator Instance, ulong LParam) => Instance.IsX86Guest ? (ulong)(int)LParam : LParam;

        internal static ulong NarrowParameter(BinaryEmulator Instance, ulong Value) => Instance.IsX86Guest ? (uint)Value : Value;

        internal static void Start(BinaryEmulator Instance, in SessionWindow Window, uint Message, in WindowMessageParameters Parameters, WinSentMessageReply Reply)
            => Start(Instance, Window, Message, Parameters, default, false, Reply, false);

        // Without a reply nobody waits. False when such a message did not go.
        internal static bool StartFromGuest(BinaryEmulator Instance, in SessionWindow Window, uint Message, ulong WParam, ulong LParam, in SentBlock Block, bool Ansi,
            WinSentMessageReply Reply)
            => Start(Instance, Window, Message, new WindowMessageParameters(WParam, WidenLParam(Instance, LParam)), Block, Ansi, Reply, true);

        private static bool Start(BinaryEmulator Instance, in SessionWindow Window, uint Message, in WindowMessageParameters Parameters, in SentBlock Block, bool Ansi,
            WinSentMessageReply Reply, bool WhileAlive)
        {
            Named Which = WinSysHelper.IsRegisteredAtom(Message) ? Named.Message
                : Parameters.WKind == WindowMessageParameterKind.RegisteredName ? Named.WParam
                : Parameters.LKind == WindowMessageParameterKind.RegisteredName ? Named.LParam : Named.None;
            string Name = Which switch
            {
                Named.Message => NameOf(Instance, Message),
                Named.WParam => NameOf(Instance, Parameters.WParam),
                Named.LParam => NameOf(Instance, Parameters.LParam),
                _ => "",
            };

            byte[] Head = new byte[NameOffset + Encoding.Unicode.GetByteCount(Name)];
            BinaryPrimitives.WriteUInt32LittleEndian(Head.AsSpan(MessageOffset), Message);
            Head[NamedOffset] = (byte)(Name.Length == 0 ? Named.None : Which);
            Head[BlockOffset] = (byte)Block.Kind;
            Head[FlagsOffset] = (byte)((Ansi ? FlagAnsi : 0) | (Reply == null ? FlagUnanswered : 0) | (Block.Address != 0 ? FlagHasData : 0));
            Head[UnitOffset] = Block.Unit;
            BinaryPrimitives.WriteUInt32LittleEndian(Head.AsSpan(SenderOffset), Instance.WinHelper.PID);
            BinaryPrimitives.WriteInt32LittleEndian(Head.AsSpan(NameBytesOffset), Head.Length - NameOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(Head.AsSpan(WParamOffset), Parameters.WParam);
            BinaryPrimitives.WriteUInt64LittleEndian(Head.AsSpan(LParamOffset), Parameters.LParam);
            BinaryPrimitives.WriteUInt64LittleEndian(Head.AsSpan(TagOffset), Block.Tag);
            BinaryPrimitives.WriteUInt32LittleEndian(Head.AsSpan(BlockBytesOffset), Block.Bytes);
            Encoding.Unicode.GetBytes(Name, Head.AsSpan(NameOffset));

            // An answer needs a slot at both ends.
            if (Window.Slot < 0 || GuestSession.OwnSlot < 0
                || !SentBytes.TryAttach(Instance, Head, Block.Address, Block.InputBytes, out byte[] Input, out GuestSharedMemory Beside))
            {
                Reply?.Refuse(Instance);
                return false;
            }

            if (Beside != null)
                Input[FlagsOffset] |= FlagBeside;

            ulong Id = ++_lastId;
            RemoteGuestProcess Target = RemoteGuestProcess.ForQuery(Window.ProcessId, Window.Member, Instance);
            if (Reply != null)
                Waiting.Add(Id, new Send(Reply, Target, Block));

            RemoteCalls.Post(Instance, new Request(Target, SessionOperation.SendWindowMessage, Window.Hwnd, Id, Input, Beside, Reply == null) { NoDeadline = WhileAlive });
            return true;
        }

        private static string NameOf(BinaryEmulator Instance, ulong Value)
            => WinSysHelper.IsRegisteredAtom((uint)Value) && Instance.WinHelper.TryGetAtomName((ushort)Value, out string Name) ? Name : "";

        internal static NTSTATUS Receive(BinaryEmulator Instance, in MemberIncarnation Sender, ulong Hwnd, ulong Id, ReadOnlySpan<byte> Input)
        {
            if (Instance.WinHelper == null)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            if (Input.Length < NameOffset || Sender.Slot < 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int NameBytes = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(NameBytesOffset));
            if (NameBytes < 0 || NameBytes > Input.Length - NameOffset)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            byte Flags = Input[FlagsOffset];
            Named Which = (Named)Input[NamedOffset];
            ulong Own = Which == Named.None ? 0 : (uint)Instance.WinHelper.RegisterWindowMessageAtom(Encoding.Unicode.GetString(Input.Slice(NameOffset, NameBytes)));
            uint Message = Which == Named.Message ? (uint)Own : BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(MessageOffset));
            ulong WParam = Which == Named.WParam ? Own : NarrowParameter(Instance, BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(WParamOffset)));
            ulong LParam = Which == Named.LParam ? Own : NarrowParameter(Instance, BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(LParamOffset)));
            if ((Flags & FlagUnanswered) != 0)
            {
                Win32kHelper.PostForeignNotification(Instance, Window.Hwnd, Message, WParam, LParam);
                return NTSTATUS.STATUS_SUCCESS;
            }

            SentBlock Block = new SentBlock((TextThunk)Input[BlockOffset], (Flags & FlagHasData) != 0 ? 1UL : 0,
                BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(BlockBytesOffset)), Input[UnitOffset], BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(TagOffset)));
            Received Sent = new Received(Sender, BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(SenderOffset)), Id, Window.Hwnd, Message, (Flags & FlagAnsi) != 0, Block);
            if (!Sent.TryTake(Instance, Input.Slice(NameOffset + NameBytes), (Flags & FlagBeside) != 0, ref LParam))
                return NTSTATUS.STATUS_COMMITMENT_LIMIT;

            Win32kHelper.QueueSend(Instance, Window.Hwnd, Message, WParam, LParam, Sent);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Answered(BinaryEmulator Instance, in MemberIncarnation Sender, ulong Id, ulong Result, ReadOnlySpan<byte> Input)
        {
            if (Input.Length < AnswerHead || !Waiting.TryGetValue(Id, out Send Send) || Send.Target.Incarnation != Sender)
                return NTSTATUS.STATUS_SUCCESS;

            uint Bytes = BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(AnswerBytesOffset));
            byte Flags = Input[AnswerFlagsOffset];
            bool Lost = (Flags & AnswerLost) != 0 || (Bytes != 0 && Send.Block.Takes(Bytes)
                && !SentBytes.TryDeliver(Instance, Input.Slice(AnswerHead), Bytes, (Flags & AnswerBeside) != 0, Send.Block.Address));
            if (Lost)
                Refuse(Instance, Id, Send);
            else
                End(Instance, Id, Send, Result, (Flags & AnswerReceiverDied) != 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void End(BinaryEmulator Instance, ulong Id, in Send Send, ulong Result, bool ReceiverDied = false)
        {
            Waiting.Remove(Id);
            Send.Reply.EndDelivery(Instance, Result, ReceiverDied);
        }

        private static void Refuse(BinaryEmulator Instance, ulong Id, in Send Send)
        {
            Waiting.Remove(Id);
            Send.Reply.Refuse(Instance);
        }

        // NT ends a send with 0 when the thread that would run it ends.
        internal static void Service(BinaryEmulator Instance)
        {
            _nextCheck = HostWorkDelay.FineClock + CheckMilliseconds;
            foreach (KeyValuePair<ulong, Send> Each in Waiting)
            {
                if (Each.Value.Target.HasExited)
                    End(Instance, Each.Key, Each.Value, 0, ReceiverDied: true);
            }
        }

        internal static void Release() => Waiting.Clear();

        // The sender waits no longer. An answer that still comes finds nothing.
        internal static bool TryForget(WinSentMessageReply Reply)
        {
            foreach (KeyValuePair<ulong, Send> Each in Waiting)
            {
                if (Each.Value.Reply == Reply)
                    return Waiting.Remove(Each.Key);
            }

            return false;
        }

        internal static void EndFrom(BinaryEmulator Instance, EmulatedThread Sender)
        {
            foreach (KeyValuePair<ulong, Send> Each in Waiting)
            {
                if (Each.Value.Reply.Sender != Sender)
                    continue;

                // A callback has no thread left to run on.
                if (Each.Value.Reply is WinCallbackSend)
                    Waiting.Remove(Each.Key);
                else
                    End(Instance, Each.Key, Each.Value, 0);
            }
        }

        private sealed class Request : RemoteCall
        {
            private readonly GuestSharedMemory Beside;

            internal override bool MustArrive { get; }

            internal Request(RemoteGuestProcess Target, SessionOperation Operation, ulong Address, ulong Argument, byte[] Input, GuestSharedMemory Beside, bool MustArrive)
                : base(Target, Operation, Address, Argument, Input, 0)
            {
                this.Beside = Beside;
                this.MustArrive = MustArrive;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                Beside?.Dispose();

                // The target did not take the message, so no answer follows.
                bool Taken = Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS;
                if (Taken || Operation != SessionOperation.SendWindowMessage || !Waiting.TryGetValue(Argument, out Send Send))
                    return NTSTATUS.STATUS_SUCCESS;

                if (Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_COMMITMENT_LIMIT)
                    Refuse(Instance, Argument, Send);
                else
                    End(Instance, Argument, Send, 0, ReceiverDied: Outcome == MailboxOutcome.TargetGone);
                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private sealed class Received : WinSentMessageReply
        {
            private readonly MemberIncarnation From;
            private readonly uint ProcessId;
            private readonly ulong Id;
            private readonly SentBlock Block;
            private ulong Mapped;
            private ulong MappedBytes;

            internal Received(in MemberIncarnation From, uint ProcessId, ulong Id, ulong Hwnd, uint Message, bool Ansi, in SentBlock Block)
                : base(null, 0, Hwnd, Message, Ansi)
            {
                this.From = From;
                this.ProcessId = ProcessId;
                this.Id = Id;
                this.Block = Block;
            }

            internal bool TryTake(BinaryEmulator Instance, ReadOnlySpan<byte> Attached, bool IsBeside, ref ulong LParam)
            {
                // An item has no room yet, and the address of the sender means nothing here.
                if (Block.Kind == TextThunk.BoxItem)
                    LParam = 0;

                if (Block.MappedBytes == 0)
                    return true;

                if (!TryMap(Instance, Block.MappedBytes))
                    return false;

                LParam = Mapped;
                bool IsCopyData = Block.Kind == TextThunk.CopyData;
                if (SentBytes.TryDeliver(Instance, Attached, Block.InputBytes, IsBeside, IsCopyData ? Mapped + SentBlock.CopyDataHead : Mapped)
                    && (!IsCopyData || Block.TryWriteCopyData(Instance, Mapped))
                    && (Block.Kind != TextThunk.In || TryTerminate(Instance)))
                    return true;

                Unmap(Instance);
                return false;
            }

            // Another thread of the sender can have changed the text after it was measured.
            private bool TryTerminate(BinaryEmulator Instance)
                => Block.Bytes >= Block.Unit && Instance.WinHelper.WriteZeroMemory(Mapped + Block.Bytes - Block.Unit, Block.Unit);

            private bool TryMap(BinaryEmulator Instance, ulong Wanted)
            {
                ulong Bytes = Instance.AlignToPageSize(Wanted);
                if (Bytes > MemoryBudget.SentMessageBytes - Math.Min(_mappedBytes, MemoryBudget.SentMessageBytes))
                {
                    Utils.LogError($"[-] A message of another process with {Bytes} bytes is refused, because messages hold {_mappedBytes} bytes already.");
                    return false;
                }

                Mapped = Instance.MapUniqueAddress(Wanted, MemoryProtection.ReadWrite);
                if (Mapped == 0)
                    return false;

                MappedBytes = Bytes;
                _mappedBytes += Bytes;
                return true;
            }

            private void Unmap(BinaryEmulator Instance)
            {
                if (Mapped == 0)
                    return;

                Instance.UnmapMemoryRegion(Mapped);
                _mappedBytes -= MappedBytes;
                Mapped = 0;
            }

            internal override bool TryMakeRoom(BinaryEmulator Instance, uint Characters, ref ulong LParam)
            {
                if (Block.Kind != TextThunk.BoxItem || Mapped != 0)
                    return true;

                if (!TryMap(Instance, ((ulong)Characters + 1) * sizeof(char)))
                    return false;

                LParam = Mapped;
                return true;
            }

            // NT never runs a send whose sender died before a thread received it (SenderDied).
            internal override bool TryPrepare(BinaryEmulator Emulator) => GuestSession.MayHolderBeAlive(From.Holder) && !GuestSession.IsSlotEnding(From.Slot);

            protected override void Answer(BinaryEmulator Instance)
            {
                uint Bytes = Mapped == 0 || ReceiverDied ? 0 : Block.AnswerBytes(Result, MappedBytes);
                Span<byte> Head = stackalloc byte[AnswerHead];
                BinaryPrimitives.WriteUInt32LittleEndian(Head, Bytes);
                Head[AnswerFlagsOffset] = ReceiverDied ? AnswerReceiverDied : (byte)0;
                if (!SentBytes.TryAttach(Instance, Head, Mapped, Bytes, out byte[] Input, out GuestSharedMemory Beside))
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Head, 0);
                    Head[AnswerFlagsOffset] = AnswerLost;
                    Input = Head.ToArray();
                }

                if (Beside != null)
                    Input[AnswerFlagsOffset] |= AnswerBeside;

                Unmap(Instance);
                RemoteCalls.Post(Instance, new Request(RemoteGuestProcess.ForQuery(ProcessId, From, Instance), SessionOperation.AnswerWindowMessage, Id, Result, Input,
                    Beside, MustArrive: true) { NoDeadline = true });
            }
        }
    }
}
