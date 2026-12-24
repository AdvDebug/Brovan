using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum WindowMessageParameterKind : byte
    {
        Value,

        // A clipboard format or a registered message. The number of a registered name is each process's own.
        RegisteredName,
    }

    // No pointer can cross, so a message with one has no kind here.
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
        private const int WKindOffset = 4;
        private const int LKindOffset = 5;
        private const int SenderOffset = 8;
        private const int WParamOffset = 16;
        private const int LParamOffset = 24;
        private const int NameOffset = 32;

        private const int CheckMilliseconds = 50;

        private readonly record struct Send(WinSentMessageReply Reply, RemoteGuestProcess Target);

        private static readonly Dictionary<ulong, Send> Waiting = new Dictionary<ulong, Send>();
        private static ulong _lastId;
        private static long _nextCheck;

        internal static bool HasWaiting => Waiting.Count != 0;

        internal static bool IsDue => DelayMs == HostWorkDelay.Due;

        internal static int DelayMs => Waiting.Count != 0 ? HostWorkDelay.Until(Volatile.Read(ref _nextCheck), HostWorkDelay.FineClock) : HostWorkDelay.Quiet;

        internal static void Start(BinaryEmulator Instance, in SessionWindow Window, uint Message, in WindowMessageParameters Parameters, WinSentMessageReply Reply)
        {
            // An answer needs a slot at both ends.
            if (Window.Slot < 0 || GuestSession.OwnSlot < 0)
            {
                Reply.EndDelivery(Instance, 0);
                return;
            }

            string Name = NameOf(Instance, Parameters.WParam, Parameters.WKind) ?? NameOf(Instance, Parameters.LParam, Parameters.LKind) ?? "";
            byte[] Input = new byte[NameOffset + Encoding.Unicode.GetByteCount(Name)];
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(MessageOffset), Message);
            Input[WKindOffset] = (byte)Parameters.WKind;
            Input[LKindOffset] = (byte)Parameters.LKind;
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(SenderOffset), Instance.WinHelper.PID);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(WParamOffset), Parameters.WParam);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(LParamOffset), Parameters.LParam);
            Encoding.Unicode.GetBytes(Name, Input.AsSpan(NameOffset));

            ulong Id = ++_lastId;
            RemoteGuestProcess Target = RemoteGuestProcess.ForQuery(Window.ProcessId, Window.Member, Instance);
            Waiting.Add(Id, new Send(Reply, Target));
            RemoteCalls.Post(Instance, new Request(Target, SessionOperation.SendWindowMessage, Window.Hwnd, Id, Input));
        }

        private static string NameOf(BinaryEmulator Instance, ulong Value, WindowMessageParameterKind Kind)
            => Kind == WindowMessageParameterKind.RegisteredName && WinSysHelper.IsRegisteredAtom((uint)Value)
                && Instance.WinHelper.TryGetAtomName((ushort)Value, out string Name) ? Name : null;

        private static ulong ReadParameter(BinaryEmulator Instance, ReadOnlySpan<byte> Input, int KindOffset, int ValueOffset)
        {
            if ((WindowMessageParameterKind)Input[KindOffset] == WindowMessageParameterKind.RegisteredName && Input.Length > NameOffset)
                return Instance.WinHelper.RegisterWindowMessageAtom(Encoding.Unicode.GetString(Input.Slice(NameOffset)));

            return BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(ValueOffset));
        }

        internal static NTSTATUS Receive(BinaryEmulator Instance, in MemberIncarnation Sender, ulong Hwnd, ulong Id, ReadOnlySpan<byte> Input)
        {
            if (Instance.WinHelper == null)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            if (Input.Length < NameOffset || Sender.Slot < 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            uint Message = BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(MessageOffset));
            uint ProcessId = BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(SenderOffset));
            ulong WParam = ReadParameter(Instance, Input, WKindOffset, WParamOffset);
            ulong LParam = ReadParameter(Instance, Input, LKindOffset, LParamOffset);
            Win32kHelper.QueueSend(Instance, Window.Hwnd, Message, WParam, LParam, new Received(Sender, ProcessId, Id, Window.Hwnd, Message));
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Answered(BinaryEmulator Instance, in MemberIncarnation Sender, ulong Id, ulong Result)
        {
            if (Waiting.TryGetValue(Id, out Send Send) && Send.Target.Incarnation == Sender)
                End(Instance, Id, Send, Result);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void End(BinaryEmulator Instance, ulong Id, in Send Send, ulong Result, bool ReceiverDied = false)
        {
            Waiting.Remove(Id);
            Send.Reply.EndDelivery(Instance, Result, ReceiverDied);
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
                if (Each.Value.Reply.Sender == Sender)
                    End(Instance, Each.Key, Each.Value, 0);
            }
        }

        private sealed class Request : RemoteCall
        {
            internal Request(RemoteGuestProcess Target, SessionOperation Operation, ulong Address, ulong Argument, byte[] Input)
                : base(Target, Operation, Address, Argument, Input, 0)
            {
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                // The target did not take the message, so no answer follows.
                bool Taken = Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS;
                if (!Taken && Operation == SessionOperation.SendWindowMessage && Waiting.TryGetValue(Argument, out Send Send))
                    End(Instance, Argument, Send, 0);
                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private sealed class Received : WinSentMessageReply
        {
            private readonly MemberIncarnation From;
            private readonly uint ProcessId;
            private readonly ulong Id;

            internal Received(in MemberIncarnation From, uint ProcessId, ulong Id, ulong Hwnd, uint Message)
                : base(null, 0, Hwnd, Message, false)
            {
                this.From = From;
                this.ProcessId = ProcessId;
                this.Id = Id;
            }

            protected override void Answer(BinaryEmulator Instance)
                => RemoteCalls.Post(Instance, new Request(RemoteGuestProcess.ForQuery(ProcessId, From, Instance), SessionOperation.AnswerWindowMessage, Id, Result,
                    Array.Empty<byte>()) { NoDeadline = true });
        }
    }
}
