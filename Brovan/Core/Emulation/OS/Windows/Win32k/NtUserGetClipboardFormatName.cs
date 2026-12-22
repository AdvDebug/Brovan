using System;
using System.Runtime.InteropServices;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetClipboardFormatName : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ushort Format = (ushort)Instance.WinHelper.GetArg(0);
            ulong Buffer = Instance.WinHelper.GetArg(1);
            uint Capacity = Instance.WinHelper.GetArg32(2);

            if (!WinSysHelper.IsRegisteredAtom(Format))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Instance.WinHelper.TryGetAtomName(Format, out string Name))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            if (Capacity <= 1)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INSUFFICIENT_BUFFER);

            int Length = (int)Math.Min((uint)Name.Length, Capacity - 1);
            if (!Instance.WriteMemory(Buffer, MemoryMarshal.AsBytes((Name.Substring(0, Length) + '\0').AsSpan())))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetRawSyscallReturn((uint)Length);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
