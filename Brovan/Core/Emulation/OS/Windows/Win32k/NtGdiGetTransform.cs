using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetTransform : IWinSyscall
    {
        private const uint WorldToPage = 0x203;
        private const uint WorldToDevice = 0x204;
        private const uint PageToDevice = 0x304;
        private const uint DeviceToWorld = 0x402;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Kind = Instance.WinHelper.GetArg32(1);
            ulong XformPtr = Instance.WinHelper.GetArg(2);

            if (!TryGetTransform(Instance, Hdc, Kind, out WorldTransform Transform))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.SetRawSyscallReturn(Instance.WriteMemory(XformPtr, MemoryMarshal.AsBytes(new ReadOnlySpan<WorldTransform>(in Transform))) ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool TryGetTransform(BinaryEmulator Instance, ulong Hdc, uint Kind, out WorldTransform Transform)
        {
            Transform = default;
            if (!Win32kHelper.TryGetDcMapping(Instance, Hdc, out DcMapping Mapping))
                return false;

            switch (Kind)
            {
                case WorldToPage:
                    Transform = Mapping.World;
                    return true;

                case PageToDevice:
                    Transform = DcTransform.GetPageToDevice(Mapping);
                    return true;

                case WorldToDevice:
                    Transform = new DcTransform(Mapping).WorldToDevice;
                    return true;

                case DeviceToWorld:
                    Transform = new DcTransform(Mapping).DeviceToWorld;
                    return true;

                default:
                    return false;
            }
        }
    }
}
