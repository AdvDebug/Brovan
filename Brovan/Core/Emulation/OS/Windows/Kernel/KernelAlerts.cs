using System;
using System.Threading;
using Iced.Intel;
using static Brovan.Core.Helpers.BinaryHelpers;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class KernelAlerts
    {
        // An alert for a thread with a higher ID goes to the host.
        private const int ThreadIds = 0x10000;

        private readonly BinaryEmulator Emulator;
        private readonly GuestThreadSwitch Threads;
        private readonly ulong PlacesAddress;
        private readonly ushort* Places;

        private KernelAlerts(BinaryEmulator Emulator, GuestThreadSwitch Threads, ulong PlacesAddress, IntPtr Places)
        {
            this.Emulator = Emulator;
            this.Threads = Threads;
            this.PlacesAddress = PlacesAddress;
            this.Places = (ushort*)Places;
        }

        // The three calls belong together, because a wait in the guest needs every alert to look there.
        internal static KernelAlerts TryCreate(BinaryEmulator Instance, Guests.WindowsGuest Guest)
        {
            if (Instance.GuestKernel is not IGuestKernel Kernel || Instance.GuestThreads is not GuestThreadTable Table
                || !Guest.TryGetSyscallNumber(nameof(NtWaitForAlertByThreadId), out uint Wait)
                || !Guest.TryGetSyscallNumber(nameof(NtAlertThreadByThreadId), out uint Alert)
                || !Guest.TryGetSyscallNumber(nameof(NtAlertThreadByThreadIdEx), out uint AlertEx)
                || !Kernel.TryAllocateMemory(ThreadIds * sizeof(ushort), out ulong Address, out IntPtr Host))
                return null;

            KernelAlerts Alerts = new KernelAlerts(Instance, Table.Switch, Address, Host);
            if (!Instance.RegisterGuestKernelSyscall(Kernel, Wait, nameof(NtWaitForAlertByThreadId), Alerts.EmitWait, static _ => { })
                || !Instance.RegisterGuestKernelSyscall(Kernel, Alert, nameof(NtAlertThreadByThreadId), Alerts.EmitAlert, static _ => { })
                || !Instance.RegisterGuestKernelSyscall(Kernel, AlertEx, nameof(NtAlertThreadByThreadIdEx), Alerts.EmitAlert, static _ => { }))
                return null;

            Table.Switch.Enable(GuestWaitClient.Alerts);
            return Alerts;
        }

        // Under SchedulerLock.
        internal void NotePlace(EmulatedThread Thread, int Place)
        {
            if (Thread.ThreadId < ThreadIds)
                Volatile.Write(ref Places[Thread.ThreadId], (ushort)Place);
        }

        // NtWaitForAlertByThreadId(Address, Timeout). Only the host keeps time.
        private void EmitWait(GuestKernelCallBuilder B)
        {
            B.Asm.test(rdx, rdx);
            B.Asm.jnz(B.Decline);
            Threads.EmitPark(B, GuestWaitClient.Alerts, GuestThreadWord.Alert, (uint)NTSTATUS.STATUS_ALERTED, r10);
        }

        // NtAlertThreadByThreadId(ThreadId), and the Ex form with a lock address that only a debugger reads.
        private void EmitAlert(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            Label Look = a.CreateLabel(), Other = a.CreateLabel(), Done = a.CreateLabel();
            Threads.EmitOpening(B, GuestWaitClient.Alerts);
            a.cmp(r10, ThreadIds);
            a.jae(B.Decline);
            B.LoadAddress(rsi, PlacesAddress);
            a.movzx(r14d, __word_ptr[rsi + r10 * 2]);
            a.test(r14d, r14d);
            a.jz(B.Decline);
            a.mov(r11d, r14d);
            Threads.LoadArea(B, r11, rcx);

            B.BeginSwitch();
            a.Label(ref Look);
            a.mov(rax, GuestThreadSwitch.WordOf(r11));

            // The place can have got another thread before the word was read.
            a.movzx(ecx, __word_ptr[rsi + r10 * 2]);
            a.cmp(ecx, r14d);
            a.jne(B.Decline);
            Threads.EmitWake(B, GuestWaitClient.Alerts, Look, Other);
            a.jmp(Done);

            a.Label(ref Other);
            a.mov(rcx, rax);
            a.or(rcx, (int)GuestThreadWord.Alert);
            a.@lock.cmpxchg(GuestThreadSwitch.WordOf(r11), rcx);
            a.jnz(Look);
            a.Label(ref Done);
            a.nop();
            B.EndSwitch();
        }

        // Under SchedulerLock. The wait that NtWaitForAlertByThreadId starts through ParkUntil.
        internal void TakeParked(EmulatedThread Thread, ulong Address)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            CpuContext Context = Thread.Context;
            State.AlertByThreadIdAddress = Address;
            WinSysHelper.BeginWait(Thread, State, -1, false, WindowsWaitKind.Alert, false, Context.RIP - WinSysHelper.SyscallLength);
            Context.RAX = (uint)NTSTATUS.STATUS_PENDING;
            if (Emulator.IsX64Guest)
                Context.RCX = Context.R10 = Address;
        }
    }
}
