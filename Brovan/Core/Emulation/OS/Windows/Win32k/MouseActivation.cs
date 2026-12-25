namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: xxxMouseActivate. It runs when a read takes the press of a button, after the mouse hook.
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
        private bool Asked;

        internal MouseActivation(in Win32kMessage Input, ulong RetryRip)
        {
            this.Input = Input;
            this.RetryRip = RetryRip;
            Press = Win32kHelper.GetPress(Input);
            Hit = Win32kHelper.IsNonClientMouse(Input.Message) ? (ushort)Input.WParam : Win32kHelper.HtClient;
            Notified = Input.Hwnd;
        }

        internal static bool Applies(BinaryEmulator Instance, in Win32kMessage Message)
            => Message.IsInput && Win32kHelper.GetPress(Message) != 0 && Win32kHelper.GetCaptureWindow(Instance) == 0;

        internal bool Begin(BinaryEmulator Instance)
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

            WinWindow Target = Instance.WinHelper.GetWindow(Input.Hwnd);
            if (Window == null || Target == null || Target.Hwnd == Instance.WinHelper.ActiveWindow)
                return false;

            Asked = true;
            return Win32kHelper.InvokeWindowProc(Instance, Target.Hwnd, Target.WndProc, Win32kHelper.WM_MOUSEACTIVATE, Window.Hwnd, Press << 16 | Hit, this, RetryRip);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            bool Answered = Asked;
            if (!Answered && Begin(Emulator))
                return true;

            if (!Answered || !Eats(Emulator, (uint)Value))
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
