using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: a post never waits, so posts to one process gather in one request while an earlier one is on its lane. Runs under KernelLock.
    internal static class RemoteWindowPost
    {
        private const int HwndOffset = 0;
        private const int WParamOffset = 8;
        private const int LParamOffset = 16;
        private const int MessageOffset = 24;
        private const int NameBytesOffset = 28;
        private const int NameOffset = 32;

        private sealed class Receiver
        {
            internal MemberIncarnation Member;
            internal int UnderWay;

            // Posts in all queues of the process when it answered last, so no thread of it had more.
            internal int Held;
            internal Batch Open;
        }

        private static readonly Receiver[] Receivers = new Receiver[GuestSession.SlotCount];

        internal static NTSTATUS Post(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam)
        {
            if (!Instance.WinHelper.TryFindUserHandleOwner(Window.Hwnd, out MemberIncarnation Owner, out uint ProcessId))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            LParam = RemoteWindowSend.WidenLParam(Instance, LParam);
            if (Owner.Slot < 0 || GuestSession.OwnSlot < 0)
                return RemoteWindowChange.PostMessage(Instance, Window, Message, WParam, LParam);

            Receiver To = Receivers[Owner.Slot];
            if (To == null || To.Member != Owner)
                Receivers[Owner.Slot] = To = new Receiver { Member = Owner };

            if (To.UnderWay >= Win32kHelper.PostLimit)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_QUOTA);

            // Only the thread's own count refuses a post, so near the limit the post itself asks for it.
            if (To.UnderWay + To.Held >= Win32kHelper.PostLimit)
                return RemoteWindowChange.PostMessage(Instance, Window, Message, WParam, LParam);

            byte[] Entry = Pack(Instance, Window.Hwnd, Message, WParam, LParam);
            To.UnderWay++;

            // A later call to the process, such as a send or a move, keeps its place behind the posts before it.
            if (To.Open == null || !RemoteCalls.IsLastFor(To.Open) || !To.Open.TryAdd(Entry))
            {
                To.Open = new Batch(RemoteGuestProcess.ForQuery(ProcessId, Owner, Instance), To, Entry);
                RemoteCalls.Post(Instance, To.Open);
            }

            Instance.SetLastWinError(0);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void NoteHeld(in MemberIncarnation Member, int Held)
        {
            if (Receivers[Member.Slot] is { } To && To.Member == Member)
                To.Held = Held;
        }

        // The number of a registered message is each process's own, so its name goes along.
        internal static byte[] Pack(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            string Name = WinSysHelper.IsRegisteredAtom(Message) && Instance.WinHelper.TryGetAtomName((ushort)Message, out string Registered) ? Registered : string.Empty;
            byte[] Entry = new byte[NameOffset + Encoding.Unicode.GetByteCount(Name)];
            BinaryPrimitives.WriteUInt64LittleEndian(Entry.AsSpan(HwndOffset), Hwnd);
            BinaryPrimitives.WriteUInt64LittleEndian(Entry.AsSpan(WParamOffset), WParam);
            BinaryPrimitives.WriteUInt64LittleEndian(Entry.AsSpan(LParamOffset), LParam);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry.AsSpan(MessageOffset), Message);
            BinaryPrimitives.WriteInt32LittleEndian(Entry.AsSpan(NameBytesOffset), Entry.Length - NameOffset);
            Encoding.Unicode.GetBytes(Name, Entry.AsSpan(NameOffset));
            return Entry;
        }

        internal static int Unpack(BinaryEmulator Instance, ReadOnlySpan<byte> Input, out ulong Hwnd, out uint Message, out ulong WParam, out ulong LParam)
        {
            Hwnd = WParam = LParam = 0;
            Message = 0;
            int NameBytes = Input.Length < NameOffset ? -1 : BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(NameBytesOffset));
            if (NameBytes < 0 || NameBytes > Input.Length - NameOffset)
                return 0;

            Hwnd = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(HwndOffset));
            WParam = RemoteWindowSend.NarrowParameter(Instance, BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(WParamOffset)));
            LParam = RemoteWindowSend.NarrowParameter(Instance, BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(LParamOffset)));
            Message = NameBytes == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(MessageOffset))
                : Instance.WinHelper.RegisterWindowMessageAtom(Encoding.Unicode.GetString(Input.Slice(NameOffset, NameBytes)));
            return NameOffset + NameBytes;
        }

        // The sender has its answer already, so a post to a window that is gone is lost, as one that waits in the queue of that window.
        internal static NTSTATUS Receive(BinaryEmulator Instance, ReadOnlySpan<byte> Input, out ulong Result)
        {
            Result = 0;
            if (Instance.WinHelper == null)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            using BinaryEmulator.NoCurrentThread Scope = new BinaryEmulator.NoCurrentThread(Instance);
            while (Input.Length != 0)
            {
                int Bytes = Unpack(Instance, Input, out ulong Hwnd, out uint Message, out ulong WParam, out ulong LParam);
                if (Bytes == 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Win32kHelper.PostMessage(Instance, Hwnd, Message, WParam, LParam);
                Input = Input.Slice(Bytes);
            }

            Result = (ulong)Win32kHelper.CountPosted(Instance);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class Batch : RemoteCall
        {
            private readonly Receiver To;
            private byte[] Entries;
            private int Used;
            private int Count = 1;

            internal Batch(RemoteGuestProcess Target, Receiver To, byte[] Entry) : base(Target, SessionOperation.PostWindowMessages, 0, 0, Entry, 0)
            {
                this.To = To;
                Entries = Entry;
                Used = Entry.Length;
                NoDeadline = true;
            }

            internal override ReadOnlySpan<byte> Payload => Entries.AsSpan(0, Used);

            internal override bool MustArrive => true;

            internal bool TryAdd(byte[] Entry)
            {
                if (Posted || Used + Entry.Length > GuestSessionMailbox.MaxPayloadBytes)
                    return false;

                if (Used + Entry.Length > Entries.Length)
                    Array.Resize(ref Entries, Math.Min(Math.Max(Entries.Length * 2, Used + Entry.Length), GuestSessionMailbox.MaxPayloadBytes));

                Entry.CopyTo(Entries, Used);
                Used += Entry.Length;
                Count++;
                return true;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                To.UnderWay -= Count;
                if (To.Open == this)
                    To.Open = null;

                if (Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS)
                    To.Held = (int)Result;
                else if (Outcome != MailboxOutcome.TargetGone)
                    Utils.LogError($"[-] {Count} posts to another process are lost ({Outcome}, 0x{(uint)Status:X8}).");
                return NTSTATUS.STATUS_SUCCESS;
            }
        }
    }
}
