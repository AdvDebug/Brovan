using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowLongPtr : IWinSyscall
    {
        private const uint ERROR_INVALID_INDEX = 1413;
        private const int GWLP_WNDPROC = -4;
        private const int GWLP_HINSTANCE = -6;
        private const int GWLP_ID = -12;
        private const int GWL_STYLE = -16;
        private const int GWL_EXSTYLE = -20;
        private const int GWLP_USERDATA = -21;
        private const uint WM_STYLECHANGING = 0x007C;
        private const uint WM_STYLECHANGED = 0x007D;
        private const int StyleNew = 4;

        public NTSTATUS Handle(BinaryEmulator Instance) => Set(Instance, sizeof(ulong));

        internal static NTSTATUS Set(BinaryEmulator Instance, uint Size)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            WinWindow Window = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            int Index = unchecked((int)Instance.WinHelper.GetArg32(1));
            ulong Value = Size == sizeof(ulong) ? Instance.WinHelper.GetArg(2) : Instance.WinHelper.GetArg32(2);
            if (Index is GWL_STYLE or GWL_EXSTYLE)
                return Win32kRoutine.Start(Instance, Routine => SetStyle(Instance, Routine, Window, Index, (uint)Value));

            if (Index == GWLP_WNDPROC && Instance.WinHelper.BeginClientPfnFetch())
                return NTSTATUS.STATUS_SUCCESS;

            ulong Previous;
            switch (Index)
            {
                case GWLP_USERDATA:
                    Previous = Window.UserData;
                    Window.UserData = Value;
                    break;

                case GWLP_WNDPROC:
                    Previous = ExchangeProcedure(Instance, Window, Value, Instance.WinHelper.GetArg32(3) != 0);
                    break;

                case GWLP_HINSTANCE:
                    Previous = Window.InstanceHandle;
                    Window.InstanceHandle = Value;
                    break;

                case GWLP_ID when Win32kHelper.IsChild(Window):
                    Previous = Window.MenuHandle;
                    Window.MenuHandle = Value;
                    break;

                case GWLP_ID:
                    Previous = Win32kMenu.ExchangeWindowMenu(Instance, Window, Value);
                    break;

                default:
                    if (!Win32kHelper.TryExchangeWindowExtra(Instance, Window, Index, Value, Size, out Previous))
                        return Win32kHelper.FailWithError(Instance, ERROR_INVALID_INDEX);

                    Instance.SetRawSyscallReturn(Size == sizeof(ulong) ? Previous : (uint)Previous);
                    return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.WinHelper.MaterializeUserWindow(Window);
            Instance.WinHelper.PresentDesktop();
            Instance.SetRawSyscallReturn(Size == sizeof(ulong) ? Previous : (uint)Previous);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static ulong ExchangeProcedure(BinaryEmulator Instance, WinWindow Window, ulong Value, bool Ansi)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ushort FunctionId = Helper.GetWindowClassFunctionId(Window);

            // NT keeps the two procedures of an edit control apart.
            ulong Previous = FunctionId == Win32kHelper.FnidEdit ? Window.WndProc : Helper.GetProcedureOfKind(Window.WndProc, FunctionId, Ansi);
            if (Previous == Window.WndProc && Ansi != Window.Ansi)
                Previous = Helper.GetForeignProcedure(Window.ClassAtom, Previous, WinSysHelper.CallProcOfWindow, Ansi);

            Value = Helper.ResolveProcedure(Value, ref Ansi);
            Window.Ansi = Ansi;
            Window.WndProc = Helper.GetProcedureOfKind(Value, FunctionId, Ansi);
            return Previous;
        }

        // NT: xxxSetWindowStyle.
        private static IEnumerator<RoutineStep> SetStyle(BinaryEmulator Instance, Win32kRoutine R, WinWindow Window, int Index, uint New)
        {
            const uint FrameChanged = Win32kHelper.SwpNoSize | Win32kHelper.SwpNoMove | Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate | Win32kHelper.SwpFrameChanged;

            bool Extended = Index == GWL_EXSTYLE;
            uint Old = Extended ? Window.ExStyle & Win32kHelper.SetWindowLongExStyleMask : Window.Style;
            byte[] Styles = new byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(Styles, Old);
            BinaryPrimitives.WriteUInt32LittleEndian(Styles.AsSpan(StyleNew), New);
            R.ReturnValue = Old;
            yield return RoutineStep.SendData(Window.Hwnd, WM_STYLECHANGING, (ulong)Index, Styles);
            if (Instance.WinHelper.GetWindow(Window.Hwnd) != Window)
                yield break;

            New = BinaryPrimitives.ReadUInt32LittleEndian(Styles.AsSpan(StyleNew));
            if (Extended)
                New = Win32kHelper.GetChangedExStyle(Window, New);
            else if (Window.ParentHwnd == 0)
                New |= Win32kHelper.WindowStyleClipSiblings;

            if (Extended && !Win32kHelper.CanChangeExStyle(Window, New))
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                R.ReturnValue = 0;
                yield break;
            }

            if (Extended)
                Win32kHelper.SetWindowLongExStyle(Instance, Window, New);
            else
                Win32kHelper.SetWindowLongStyle(Instance, Window, New);

            Instance.WinHelper.MaterializeUserWindow(Window);
            if (Extended && ((Old ^ New) & Win32kHelper.MirrorExStyles) != 0)
                yield return RoutineStep.Do(E => Win32kHelper.SendWindowPos(E, Window, new Win32kHelper.Win32kDeferredWindowPos { Hwnd = Window.Hwnd, Flags = FrameChanged }));

            if (Instance.WinHelper.GetWindow(Window.Hwnd) != Window)
                yield break;

            // NT computes the frame above without WS_EX_WINDOWEDGE.
            if (Extended)
            {
                Win32kHelper.RestoreWindowEdge(Instance, Window);
                Instance.WinHelper.MaterializeUserWindow(Window);
            }

            Instance.WinHelper.PresentDesktop();
            BinaryPrimitives.WriteUInt32LittleEndian(Styles, Old);
            BinaryPrimitives.WriteUInt32LittleEndian(Styles.AsSpan(StyleNew), New);
            yield return RoutineStep.SendData(Window.Hwnd, WM_STYLECHANGED, (ulong)Index, Styles);
        }
    }
}
