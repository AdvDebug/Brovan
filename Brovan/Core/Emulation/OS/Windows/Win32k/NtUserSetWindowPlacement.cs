using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowPlacement : IWinSyscall
    {
        private const int WindowPlacementSize = 44;
        private const uint SwShowMinimized = 2;
        private const uint SwShowMaximized = 3;
        private const uint SwShowMinNoActive = 7;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong PlacementPtr = Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null || PlacementPtr == 0 || !Instance.IsRegionMapped(PlacementPtr, WindowPlacementSize))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(WindowPlacementSize).Slice(0, WindowPlacementSize);
            if (!Instance.ReadMemory(PlacementPtr, Buffer))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            uint ShowCommand = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x08, 4));
            int Left = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x1C, 4));
            int Top = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x20, 4));
            int Right = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x24, 4));
            int Bottom = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x28, 4));

            // NT: xxxSetWindowPlacement moves a window that is neither minimized nor maximized, then runs the show command.
            if (ShowCommand != SwShowMinimized && ShowCommand != SwShowMinNoActive && ShowCommand != SwShowMaximized)
                Win32kHelper.SetShowState(Window, false, false);

            Instance.SetLastWinError(0);
            WinWindowShow Show = new WinWindowShow { Hwnd = Hwnd, Step = WinWindowShowStep.Command, Command = ShowCommand, Result = 1 };
            if (!Window.Minimized && !Window.Maximized && Win32kHelper.SendWindowPos(Instance, Window, new WinWindowPosChange
            {
                Position = new Win32kHelper.Win32kDeferredWindowPos
                {
                    Hwnd = Hwnd,
                    X = Left,
                    Y = Top,
                    Width = Right - Left,
                    Height = Bottom - Top,
                    Flags = Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate,
                },
                Then = Show,
            }))
            {
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Win32kHelper.ContinueShowWindow(Instance, Show))
                Win32kHelper.ReturnAfterNotifications(Instance, 1);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
