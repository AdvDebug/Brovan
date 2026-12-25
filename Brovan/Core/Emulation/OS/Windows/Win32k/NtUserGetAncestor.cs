using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetAncestor : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            const uint GA_PARENT = 1;
            const uint GA_ROOT = 2;
            const uint GA_ROOTOWNER = 3;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Flags = (uint)Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Hwnd);
            if (Window == null)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Result = 0;

            switch (Flags)
            {
                case GA_PARENT:
                    Result = Window.ParentHwnd != 0 ? Window.ParentHwnd : Instance.WinHelper.DesktopWindowHandle;
                    break;

                case GA_ROOT:
                    Result = GetRoot(Instance, Window);
                    break;

                case GA_ROOTOWNER:
                    Result = GetRootOwner(Instance, Window);
                    break;

                default:
                    Result = 0;
                    break;
            }

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static ulong GetRoot(BinaryEmulator Instance, WinWindow Window)
        {
            WinWindow Current = Window;
            for (int Depth = 0; Current.ParentHwnd != 0 && Depth < WinSysHelper.MaxWindowNesting; Depth++)
            {
                WinWindow Parent = Instance.WinHelper.GetSessionWindow(Current.ParentHwnd);
                if (Parent == null)
                    break;

                Current = Parent;
            }

            return Current.Hwnd;
        }

        private static ulong GetRootOwner(BinaryEmulator Instance, WinWindow Window)
        {
            WinWindow Current = Window;
            for (int Depth = 0; Depth < 2 * WinSysHelper.MaxWindowNesting; Depth++)
            {
                if (Current.ParentHwnd != 0)
                {
                    WinWindow Parent = Instance.WinHelper.GetSessionWindow(Current.ParentHwnd);
                    if (Parent != null)
                    {
                        Current = Parent;
                        continue;
                    }
                }

                if (Current.OwnerHwnd != 0)
                {
                    WinWindow Owner = Instance.WinHelper.GetSessionWindow(Current.OwnerHwnd);
                    if (Owner != null)
                    {
                        Current = Owner;
                        continue;
                    }
                }

                break;
            }

            return Current.Hwnd;
        }
    }
}