using Iced.Intel;
using static Brovan.Core.Helpers.BinaryHelpers;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class KernelDelays
    {
        private const GuestWaitClient Client = GuestWaitClient.Delay;

        // A running processor can keep a new deadline from the host until the next sweep.
        private const int Shortest = BinaryEmulator.SweepIntervalMs * (int)TimeSpan.TicksPerMillisecond;

        internal static bool CanPark(long? Timeout) => Timeout is <= -Shortest and >= -int.MaxValue;

        internal static void Register(BinaryEmulator Instance, Guests.WindowsGuest Guest)
        {
            if (Instance.GuestKernel is IGuestKernel Kernel && Instance.GuestThreads is GuestThreadTable Table
                && Guest.TryGetSyscallNumber(nameof(NtDelayExecution), out uint Number)
                && Instance.RegisterGuestKernelSyscall(Kernel, Number, nameof(NtDelayExecution), B => EmitDelay(B, Table.Switch), static _ => { }))
                Table.Switch.Enable(Client, hostWaits: true);
        }

        // R11 holds the interval. A null pointer means no deadline and a poll has its own branch.
        internal static void EmitInterval(GuestKernelCallBuilder B, AssemblerRegister64 Pointer, bool AllowInfinite, Label Poll)
        {
            Assembler a = B.Asm;
            Label Done = a.CreateLabel();
            a.mov(r11, Pointer);
            a.test(r11, r11);
            a.jz(AllowInfinite ? Done : B.Decline);
            a.test(r11d, 3);
            a.jnz(B.Decline);
            B.CheckUserRange(r11, sizeof(long), rax);
            B.BeginUserAccess();
            a.mov(r11, __qword_ptr[r11]);
            B.EndUserAccess();
            a.neg(r11);
            a.jz(Poll);
            a.cmp(r11, Shortest);
            a.jl(B.Decline);
            a.cmp(r11, int.MaxValue);
            a.jg(B.Decline);
            a.Label(ref Done);
            a.nop();
        }

        private static void EmitDelay(GuestKernelCallBuilder B, GuestThreadSwitch Threads)
        {
            EmitInterval(B, rdx, false, B.Decline);
            Threads.EmitPark(B, Client, 0, (uint)NTSTATUS.STATUS_SUCCESS, r10);
        }

        internal static void TakeParked(GuestThreadTable Table, EmulatedThread Thread, ulong Argument, long Deadline, bool Expired)
        {
            if (Expired)
            {
                Table.EndTakenPark(Thread);
                return;
            }

            Table.RestoreCall(Thread);
            CpuContext Context = Thread.Context;
            WinSysHelper.BeginWait(Thread, WinEmulatedThread.GetState(Thread), Deadline, (byte)Argument != 0,
                WindowsWaitKind.Timeout, false, Context.RIP - WinSysHelper.SyscallLength);
            Context.RAX = (uint)NTSTATUS.STATUS_PENDING;
        }
    }
}
