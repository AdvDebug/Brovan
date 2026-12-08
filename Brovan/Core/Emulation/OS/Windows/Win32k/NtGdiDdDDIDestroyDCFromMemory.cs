using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // D3DKMT_DESTROYDCFROMMEMORY: hDc, hBitmap.
    internal class NtGdiDdDDIDestroyDCFromMemory : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            Span<byte> Arguments = stackalloc byte[16];
            Arguments = Arguments.Slice(0, 2 * PointerSize);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Hdc = WinSysHelper.ReadPointerField(Arguments, 0, (uint)PointerSize);
            ulong Bitmap = WinSysHelper.ReadPointerField(Arguments, 1, (uint)PointerSize);
            if (Hdc == 0 || Bitmap == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Win32kHelper.TryGetBitmap(Instance, Bitmap, out Win32kBitmap Surface) || !Surface.CallerOwnsBits)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Win32kHelper.ReleaseDeviceContext(Instance, Hdc) || !Win32kHelper.DeleteGdiObject(Instance, Bitmap))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
