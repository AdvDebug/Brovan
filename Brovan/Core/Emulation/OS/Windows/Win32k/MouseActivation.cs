namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: xxxMouseActivate. It runs when a read takes mouse input, after the mouse hook.
    internal sealed class MouseActivation : WinCallbackContinuation
    {
        internal const uint Activate = 1;
        private const uint ActivateAndEat = 2;
        internal const uint NoActivate = 3;
        private const uint NoActivateAndEat = 4;

        private readonly Win32kMessage Input;
        private readonly uint Press;
        private readonly uint Hit;
        private readonly ulong RetryRip;
        private ulong Notified;
        private Step Current;
        private bool Eaten;

        private enum Step { TellParents, Activate, Cursor }

        internal MouseActivation(in Win32kMessage Input, ulong RetryRip)
        {
            this.Input = Input;
            this.RetryRip = RetryRip;
            Press = Win32kHelper.GetPress(Input);
            Hit = Win32kHelper.IsNonClientMouse(Input.Message) ? (ushort)Input.WParam : Win32kHelper.HtClient;
            Notified = Input.Hwnd;
        }

        internal static bool Applies(BinaryEmulator Instance, in Win32kMessage Message)
            => Win32kHelper.IsQueuedPointerInput(Message) && Win32kHelper.GetCaptureWindow(Instance) == 0;

        internal bool Begin(BinaryEmulator Instance)
        {
            if (Press != 0)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Notified);
                bool Tells = Instance.WinHelper.GetWindow(Input.Hwnd) is { } Pressed && (Pressed.ExStyle & Win32kHelper.WindowExStyleNoParentNotify) == 0;
                while (Window != null && Win32kHelper.IsChild(Window))
                {
                    Window = Instance.WinHelper.GetWindow(Window.ParentHwnd);
                    if (Window == null)
                        break;

                    Notified = Window.Hwnd;
                    if (Tells && Win32kHelper.TellPress(Instance, Window, Input, Press, this, RetryRip))
                        return true;
                }

                if (Window != null && Instance.WinHelper.GetWindow(Input.Hwnd) is { } Target && Target.Hwnd != Instance.WinHelper.ActiveWindow)
                {
                    Current = Step.Activate;
                    if (Win32kHelper.InvokeWindowProc(Instance, Target.Hwnd, Target.WndProc, Win32kHelper.WM_MOUSEACTIVATE, Window.Hwnd, Press << 16 | Hit, this, RetryRip))
                        return true;
                }
            }

            return AskCursor(Instance);
        }

        private bool AskCursor(BinaryEmulator Instance)
        {
            Current = Step.Cursor;
            return Win32kHelper.GetCaptureWindow(Instance) == 0 && Win32kHelper.AskCursor(Instance, Input, Input.Hwnd, Hit, this, RetryRip);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (Current == Step.TellParents)
            {
                if (Begin(Emulator))
                    return true;
            }
            else if (Current == Step.Activate)
            {
                Eaten = Eats(Emulator, (uint)Value);
                if (AskCursor(Emulator))
                    return true;
            }

            if (!Eaten)
                WinEmulatedThread.GetState(Emulator.CurrentThread).ApprovedInput = Input;

            return false;
        }

        private bool Eats(BinaryEmulator Instance, uint Answer)
        {
            if (Answer is NoActivate or NoActivateAndEat)
                return Answer == NoActivateAndEat;

            WinWindow Root = Instance.WinHelper.GetWindow(Notified);
            if (Root != null && Root.Hwnd != Instance.WinHelper.ActiveWindow && Win32kHelper.CanActivateImplicitly(Root))
                Win32kHelper.ActivateWindow(Instance, Root, false);

            return Answer == ActivateAndEat || (Root != null && (Root.Style & Win32kHelper.WindowStyleDisabled) != 0);
        }
    }

    internal sealed class MouseActivationDefault : WinCallbackContinuation
    {
        private readonly ulong LParam;

        internal MouseActivationDefault(ulong LParam)
        {
            this.LParam = LParam;
        }

        internal static uint Answer(ulong LParam)
        {
            const uint OnCaption = Win32kHelper.WM_LBUTTONDOWN << 16 | Win32kHelper.HtCaption;
            return (uint)LParam == OnCaption ? MouseActivation.NoActivate : MouseActivation.Activate;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            // NT: DefWindowProc replaces only an answer of 0.
            if ((uint)Value == 0)
                Value = Answer(LParam);

            return false;
        }
    }
}
