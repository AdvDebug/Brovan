using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserWindowFromPoint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            Win32kHelper.ReadPointArg(Instance, 0, out int X, out int Y);
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.GetThreadContext(Instance), Win32kDpi.ContextPerMonitor);

            Instance.SetLastWinError(0);
            List<ulong> Asked = new List<ulong>();
            ulong Last = Win32kHelper.CollectFromPoint(Instance, X, Y, Asked);
            if (Asked.Count != 0)
                return Win32kRoutine.Start(Instance, Routine => Ask(Instance, Routine, Asked, Last, X, Y));

            Instance.SetRawSyscallReturn(Last);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static IEnumerator<RoutineStep> Ask(BinaryEmulator Instance, Win32kRoutine R, List<ulong> Asked, ulong Last, int X, int Y)
        {
            foreach (ulong Hwnd in Asked)
            {
                if (Instance.WinHelper.GetWindow(Hwnd) is not { } Window)
                    continue;

                (int InWindowX, int InWindowY) = Win32kHelper.PointIn(Window, X, Y);
                yield return RoutineStep.Send(Hwnd, Win32kHelper.WM_NCHITTEST, 0, HostEventQueue.MakeLParam(InWindowX, InWindowY));

                // NT finds nothing when the window ends while it is asked.
                if (Instance.WinHelper.GetWindow(Hwnd) == null)
                    yield break;

                if ((uint)R.StepResult == Win32kHelper.HtTransparent)
                    continue;

                R.ReturnValue = Win32kHelper.GetGripOwner(Instance, Hwnd, (uint)R.StepResult);
                yield break;
            }

            R.ReturnValue = Last;
        }
    }
}
