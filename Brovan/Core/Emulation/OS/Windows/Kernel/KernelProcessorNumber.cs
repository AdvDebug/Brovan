using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Only a 32-bit ntdll makes the call. The other one reads the number with RDTSCP.
    internal static class KernelProcessorNumber
    {
        internal static void Register(BinaryEmulator Instance, Guests.WindowsGuest Guest)
        {
            if (Instance.IsX86Guest && Instance.GuestKernel is IGuestKernel Kernel
                && Guest.TryGetSyscallNumber(nameof(NtWow64GetCurrentProcessorNumberEx), out uint Number))
                Instance.RegisterGuestKernelSyscall(Kernel, Number, nameof(NtWow64GetCurrentProcessorNumberEx), EmitQuery, static _ => { });
        }

        // NtWow64GetCurrentProcessorNumberEx(ProcessorNumber). A fault on the write sends the call to the host.
        private static void EmitQuery(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            B.CheckUserRange(r10, sizeof(uint), rax);
            B.LoadAddress(rax, B.SpillAddress + GuestSyscallStub.ProcessorNumberSlot * sizeof(ulong));
            a.mov(eax, __dword_ptr[rax]);
            a.shl(eax, 16);
            B.BeginUserAccess();
            a.mov(__dword_ptr[r10], eax);
            B.EndUserAccess();
            B.CommitReadOnly();
            a.nop();
        }
    }
}
