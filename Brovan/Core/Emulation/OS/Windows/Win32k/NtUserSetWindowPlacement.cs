using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowPlacement : IWinSyscall
    {
        private const int WindowPlacementSize = 44;
        private const uint RestoreToMaximized = 2;
        private const uint SwShowMinimized = 2;
        private const uint SwMinimize = 6;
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

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x04, 4));
            uint ShowCommand = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x08, 4));
            int Left = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x1C, 4));
            int Top = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x20, 4));
            int Right = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x24, 4));
            int Bottom = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x28, 4));

            Instance.SetLastWinError(0);
            WinWindowShow Show = new WinWindowShow
            {
                Hwnd = Hwnd,
                Step = WinWindowShowStep.Command,
                Command = ShowCommand,
                RestoresToMaximized = (Flags & RestoreToMaximized) != 0 && ShowCommand is SwShowMinimized or SwMinimize or SwShowMinNoActive,
                Result = 1,
            };

            // NT: xxxSetWindowPlacement moves a window that is neither minimized nor maximized. Another window gets the normal
            // place, and the show command puts it there.
            Window.WasMaximized = false;
            if (Window.Minimized)
                Win32kHelper.SetShowState(Window, true, false);

            if (Window.Minimized || Window.Maximized)
                Window.NormalPlace = new WindowPlace(Left, Top, (uint)Math.Max(Right - Left, 0), (uint)Math.Max(Bottom - Top, 0));
            else if (Win32kHelper.SendWindowPos(Instance, Window, new WinWindowPosChange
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
