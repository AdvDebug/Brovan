using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum WindowChangeKind : uint
    {
        Parent,
        Position,
        Post,
    }

    internal static class RemoteWindowChange
    {
        private const int PositionBytes = 32;
        private const int PostBytes = 24;

        private readonly record struct Answer(bool Again, uint Error, ulong Result);

        internal static NTSTATUS SetParent(BinaryEmulator Instance, WinWindow Window, ulong NewParentHwnd)
        {
            byte[] Input = new byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64LittleEndian(Input, NewParentHwnd);
            return Ask(Instance, Window, WindowChangeKind.Parent, Input);
        }

        internal static NTSTATUS SetPosition(BinaryEmulator Instance, WinWindow Window, in Win32kDeferredWindowPos Position)
            => Ask(Instance, Window, WindowChangeKind.Position, Pack(Position));

        internal static void PostPosition(BinaryEmulator Instance, WinWindow Window, in Win32kDeferredWindowPos Position)
        {
            if (TryMakeCall(Instance, Window, WindowChangeKind.Position, Pack(Position), out Call Change))
                RemoteCalls.Post(Instance, Change);
        }

        // The number of a registered message is each process's own, so its name goes along.
        internal static NTSTATUS PostMessage(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam)
        {
            string Name = WinSysHelper.IsRegisteredAtom(Message) && Instance.WinHelper.TryGetAtomName((ushort)Message, out string Registered) ? Registered : string.Empty;
            byte[] Input = new byte[PostBytes + Encoding.Unicode.GetByteCount(Name)];
            BinaryPrimitives.WriteUInt64LittleEndian(Input, WParam);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(8), LParam);
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(16), Message);
            Encoding.Unicode.GetBytes(Name, Input.AsSpan(PostBytes));
            return Ask(Instance, Window, WindowChangeKind.Post, Input);
        }

        private static byte[] Pack(in Win32kDeferredWindowPos Position)
        {
            byte[] Input = new byte[PositionBytes];
            BinaryPrimitives.WriteUInt64LittleEndian(Input, Position.InsertAfter);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(8), Position.X);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(12), Position.Y);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(16), Position.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(20), Position.Height);
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(24), Position.Flags);
            return Input;
        }

        private static bool TryMakeCall(BinaryEmulator Instance, WinWindow Window, WindowChangeKind Kind, byte[] Input, out Call Change)
        {
            Change = null;
            if (!Instance.WinHelper.TryFindUserHandleOwner(Window.Hwnd, out MemberIncarnation Owner, out uint ProcessId))
                return false;

            Change = new Call(RemoteGuestProcess.ForQuery(ProcessId, Owner, Instance), Window.Hwnd, Kind, Input);
            return true;
        }

        private static NTSTATUS Ask(BinaryEmulator Instance, WinWindow Window, WindowChangeKind Kind, byte[] Input)
        {
            if (!TryMakeCall(Instance, Window, Kind, Input, out Call Change))
                return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            // NT: the two others wait for the thread of the window. A post fails when the process does not take it.
            Change.NoDeadline = Kind != WindowChangeKind.Post;
            RemoteCalls.Post(Instance, Change);
            return Finish(Instance, Change.Answered.Task);
        }

        // A handler asks this first, because the window can be gone when the answer is there.
        internal static bool TryFinish(BinaryEmulator Instance, out NTSTATUS Status)
        {
            Task<Answer> Asked = Instance.WinHelper.TakeRetriedHostWork<Task<Answer>>();
            Status = Asked == null ? NTSTATUS.STATUS_SUCCESS : Finish(Instance, Asked);
            return Asked != null;
        }

        private static NTSTATUS Finish(BinaryEmulator Instance, Task<Answer> Asked)
        {
            if (!Asked.IsCompleted)
                return Instance.WinHelper.TryRetrySyscallWhenDone(Asked) ? NTSTATUS.STATUS_PENDING : FailWithError(Instance, ERROR_NOT_ENOUGH_MEMORY);

            Answer Given = Asked.Result;
            if (Given.Again && Instance.WinHelper.TryRetrySyscallAfterSlice(1))
                return NTSTATUS.STATUS_PENDING;

            Instance.SetLastWinError(Given.Again ? ERROR_NOT_ENOUGH_MEMORY : Given.Error);
            Instance.SetRawSyscallReturn(Given.Again ? 0 : Given.Result);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Receive(BinaryEmulator Instance, ulong Hwnd, WindowChangeKind Kind, ReadOnlySpan<byte> Input, Span<byte> Output,
            out ulong Result, out int OutputLength)
        {
            Result = 0;
            OutputLength = 0;
            if (Instance.WinHelper == null || Output.Length < sizeof(uint))
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            using BinaryEmulator.NoCurrentThread Scope = new BinaryEmulator.NoCurrentThread(Instance);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            uint Error = ERROR_INVALID_WINDOW_HANDLE;
            if (Window is { Destroyed: false } && !TryApply(Instance, Window, Kind, Input, out Error, out Result))
                return NTSTATUS.STATUS_RETRY;

            BinaryPrimitives.WriteUInt32LittleEndian(Output, Error);
            OutputLength = sizeof(uint);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // False when another process holds the session lock, before anything changed.
        private static bool TryApply(BinaryEmulator Instance, WinWindow Window, WindowChangeKind Kind, ReadOnlySpan<byte> Input, out uint Error, out ulong Result)
        {
            Error = ERROR_INVALID_PARAMETER;
            Result = 0;
            switch (Kind)
            {
                case WindowChangeKind.Parent when Input.Length >= sizeof(ulong):
                    return TryChangeParent(Instance, Window, BinaryPrimitives.ReadUInt64LittleEndian(Input), out Error, out Result);

                case WindowChangeKind.Position when Input.Length >= PositionBytes:
                    SendWindowPos(Instance, Window, new Win32kDeferredWindowPos
                    {
                        Hwnd = Window.Hwnd,
                        InsertAfter = BinaryPrimitives.ReadUInt64LittleEndian(Input),
                        X = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(8)),
                        Y = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(12)),
                        Width = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(16)),
                        Height = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(20)),
                        Flags = BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(24)),
                    });
                    Error = 0;
                    Result = 1;
                    return true;

                case WindowChangeKind.Post when Input.Length >= PostBytes:
                {
                    uint Message = Input.Length == PostBytes ? BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(16))
                        : Instance.WinHelper.RegisterWindowMessageAtom(Encoding.Unicode.GetString(Input.Slice(PostBytes)));
                    bool Posted = Win32kHelper.PostMessage(Instance, Window.Hwnd, Message, BinaryPrimitives.ReadUInt64LittleEndian(Input),
                        BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(8)));
                    Error = Posted ? 0 : ERROR_INVALID_WINDOW_HANDLE;
                    Result = Posted ? 1UL : 0;
                    return true;
                }
            }

            return true;
        }

        private sealed class Call : RemoteCall
        {
            internal readonly TaskCompletionSource<Answer> Answered = new();

            internal Call(RemoteGuestProcess Target, ulong Hwnd, WindowChangeKind Kind, byte[] Input)
                : base(Target, SessionOperation.ChangeWindow, Hwnd, (ulong)Kind, Input, sizeof(uint))
            {
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Output)
            {
                bool Taken = Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS && Output.Length >= sizeof(uint);
                Answered.SetResult(Taken ? new Answer(false, BinaryPrimitives.ReadUInt32LittleEndian(Output), Result)
                    : new Answer(Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_RETRY,
                        Outcome == MailboxOutcome.TimedOut ? ERROR_NOT_ENOUGH_QUOTA : ERROR_INVALID_WINDOW_HANDLE, 0));
                Instance.WakeSignal.Bump();
                return NTSTATUS.STATUS_SUCCESS;
            }
        }
    }
}
