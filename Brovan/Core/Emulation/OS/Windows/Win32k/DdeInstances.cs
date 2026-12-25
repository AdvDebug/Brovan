using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: tagSVR_INSTANCE_INFO, one for each start of the DDE library in user32. The conversations are user32's own work.
    internal sealed class DdeInstances
    {
        internal const string EventClass = "DDEMLEvent";
        internal const uint DmlErrInvalidParameter = 0x4006;
        internal const uint DmlErrSysError = 0x400F;

        private const uint EventWindowStyle = 0xC0000000 | Win32kHelper.WindowStyleClipSiblings;

        private readonly record struct Instance(uint ThreadId, ulong Window);

        private readonly BinaryEmulator Emulator;
        private readonly Dictionary<ulong, Instance> ByHandle = new();

        internal DdeInstances(BinaryEmulator Emulator)
        {
            this.Emulator = Emulator;
        }

        internal bool TryCreate(out ulong Handle, out ulong Window)
        {
            Window = 0;
            Handle = Emulator.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeDdeAccess);
            if (Handle == 0)
                return false;

            Window = Emulator.WinHelper.CreateSystemWindow(EventClass, EventWindowStyle)?.Hwnd ?? 0;
            if (Window == 0)
            {
                Emulator.WinHelper.ReleaseUserHandle(Handle);
                return false;
            }

            ByHandle.Add(Handle, new Instance(Emulator.CurrentThread?.ThreadId ?? 0, Window));
            return true;
        }

        internal bool Contains(ulong Handle) => ByHandle.ContainsKey(Handle);

        // NT: xxxDestroyThreadDDEObject leaves an instance of another thread alone.
        internal bool TryRemove(ulong Handle, out ulong Window)
        {
            Window = 0;
            if (!ByHandle.TryGetValue(Handle, out Instance Found) || Found.ThreadId != Emulator.CurrentThread?.ThreadId)
                return false;

            Window = Found.Window;
            Remove(Handle);
            return true;
        }

        // The windows of the thread go with its other windows.
        internal void ThreadEnded(uint ThreadId)
        {
            foreach ((ulong Handle, Instance Found) in ByHandle)
            {
                if (Found.ThreadId == ThreadId)
                    Remove(Handle);
            }
        }

        private void Remove(ulong Handle)
        {
            ByHandle.Remove(Handle);
            Emulator.WinHelper.ReleaseUserHandle(Handle);
        }
    }
}
