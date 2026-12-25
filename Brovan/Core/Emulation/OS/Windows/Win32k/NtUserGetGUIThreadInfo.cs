using System;
using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetGUIThreadInfo : IWinSyscall
    {
        private const uint GUI_CARETBLINKING = 0x00000001;
        private const uint GUI_INMENUMODE = 0x00000004;
        private const uint GUI_SYSTEMMENUMODE = 0x00000008;
        private const uint GUI_POPUPMENUMODE = 0x00000010;
        private const int CaretRectSize = 16;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint ThreadId = (uint)Instance.WinHelper.GetArg(0);
            ulong InfoPtr = Instance.WinHelper.GetArg(1);
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            // GUITHREADINFO is the size, the flags, six window handles and the caret rectangle.
            Span<byte> Info = stackalloc byte[8 + 6 * (int)PointerSize + CaretRectSize];
            if (ThreadId != 0 && (!Instance.Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread is not { State: not EmulatedThreadState.Terminated }))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Instance.ReadMemory(InfoPtr, Info.Slice(0, 4)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Info) != (uint)Info.Length)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (ThreadId == 0)
            {
                // Without a foreground queue NT fails and sets no error.
                ThreadId = Instance.WinHelper.GetWindow(Instance.WinHelper.GetForegroundWindow())?.OwnerThreadId ?? 0;
                if (ThreadId == 0)
                {
                    Instance.SetBooleanSyscallReturn(false);
                    return NTSTATUS.STATUS_SUCCESS;
                }
            }

            Info.Slice(4).Clear();
            Span<byte> Windows = Info.Slice(8);
            WinSysHelper.WritePointerField(Windows, 0, PointerSize, OfThread(Instance, Instance.WinHelper.ActiveWindow, ThreadId));
            WinSysHelper.WritePointerField(Windows, 1, PointerSize, OfThread(Instance, Instance.WinHelper.FocusWindow, ThreadId));
            WinSysHelper.WritePointerField(Windows, 2, PointerSize, Win32kHelper.GetCaptureOfThread(Instance, ThreadId));

            uint Flags = 0;
            MenuLoop.Describe(Instance.Threads.GetValueOrDefault(ThreadId), out ulong MenuOwner, out bool Popup, out bool System);
            if (MenuOwner != 0)
            {
                Flags = GUI_INMENUMODE | (Popup ? GUI_POPUPMENUMODE : 0) | (System ? GUI_SYSTEMMENUMODE : 0);
                WinSysHelper.WritePointerField(Windows, 3, PointerSize, MenuOwner);
            }

            Win32kHelper.Win32kCaret Caret = Win32kHelper.GetOwnedCaret(Instance, 0);
            if (Caret != null && OfThread(Instance, Caret.Hwnd, ThreadId) != 0)
            {
                WinSysHelper.WritePointerField(Windows, 5, PointerSize, Caret.Hwnd);
                Span<byte> Rect = Info.Slice(Info.Length - CaretRectSize);
                BinaryPrimitives.WriteInt32LittleEndian(Rect, Caret.X);
                BinaryPrimitives.WriteInt32LittleEndian(Rect.Slice(4), Caret.Y);
                BinaryPrimitives.WriteInt32LittleEndian(Rect.Slice(8), Caret.X + Caret.Width);
                BinaryPrimitives.WriteInt32LittleEndian(Rect.Slice(12), Caret.Y + Caret.Height);
                if (Caret.ShowCount > 0)
                    Flags |= GUI_CARETBLINKING;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(Info.Slice(4), Flags);

            if (!Instance.WriteMemory(InfoPtr, Info))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static ulong OfThread(BinaryEmulator Instance, ulong Hwnd, uint ThreadId)
            => Instance.WinHelper.GetWindow(Hwnd) is { } Window && Win32kHelper.SharesInputQueue(Instance, Window, ThreadId) ? Hwnd : 0;
    }
}
