namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The shell hook that NT calls here belongs to the taskbar.
    internal sealed class NtUserRedrawFrameAndHook : NtUserRedrawFrame
    {
    }
}
