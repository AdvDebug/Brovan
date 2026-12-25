namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static class ModalLoop
    {
        internal static bool TryPeek(BinaryEmulator Instance, out Win32kMessage Message)
            => Win32kHelper.TryGetMessage(Instance, 0, 0, 0, Win32kHelper.QS_ALLINPUT, false, Instance.CurrentThread.ThreadId, out Message);

        // For an operation of a routine. StepResult is not zero when a hook took the message.
        internal static bool CallFilter(BinaryEmulator Instance, in Win32kMessage Message, int Code)
        {
            if (!Instance.WinHelper.Hooks.Watches(WindowHookKind.MessageFilter) && !Instance.WinHelper.Hooks.Watches(WindowHookKind.SystemMessageFilter))
                return false;

            byte[] Data = new byte[Win32kHelper.MessageSize(Instance.WinHelper.PointerSize == 8)];
            Win32kHelper.FormatMessage(Instance, Message, WinEmulatedThread.TryGetState(Instance.CurrentThread), Data);
            return new WinMessageFilter(new WindowHookEvent { Code = Code, Data = Data }).Begin(Instance);
        }

        internal static IEnumerator<RoutineStep> Dispatch(BinaryEmulator Instance, Win32kMessage Message)
        {
            Win32kHelper.TranslateMessage(Instance, Message, 0);
            if (Message.Message == Win32kHelper.WM_SYSTIMER)
                yield return RoutineStep.Call(ScrollBarTrack.RunTimer(Instance, Message.Hwnd, Message.WParam));
            else
                yield return RoutineStep.Do(E => DispatchToProcedure(E, Message));
        }

        private static bool DispatchToProcedure(BinaryEmulator Instance, in Win32kMessage Message)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Message.Hwnd);
            ulong Procedure = Message.Message == Win32kHelper.WM_TIMER && Message.LParam != 0 ? Message.LParam : Window?.WndProc ?? 0;
            ulong LParam = Procedure == Message.LParam && Procedure != 0 ? (uint)Instance.EmulatedTickCount64 : Message.LParam;
            return (Window != null || Message.Hwnd == 0) && Procedure != 0
                && Win32kHelper.InvokeWindowProc(Instance, Message.Hwnd, Procedure, Message.Message, Message.WParam, LParam,
                    Caller: Win32kHelper.WindowProcCaller.Dispatch);
        }
    }
}
