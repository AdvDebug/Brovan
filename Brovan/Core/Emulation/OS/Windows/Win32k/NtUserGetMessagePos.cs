using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetMessagePos : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            int X = State?.LastMessageX ?? 0;
            int Y = State?.LastMessageY ?? 0;
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.ContextPerMonitor, Win32kDpi.GetThreadContext(Instance, State));

            Instance.SetRawSyscallReturn(HostEventQueue.MakeLParam(X, Y));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
