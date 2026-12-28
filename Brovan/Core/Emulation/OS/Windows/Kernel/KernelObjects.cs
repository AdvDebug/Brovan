using System;
using Iced.Intel;
using static Brovan.Core.Helpers.BinaryHelpers;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class KernelObjects
    {
        private const GuestWaitClient Client = GuestWaitClient.Objects;

        // R11D in a wait. No time limit is 0.
        private const int OnlyLooks = 1;
        private const int HasLimit = 2;

        private const int CreateArguments = 5;
        private const int MaximumCountArg = 4;
        private const int SavedHandlePointer = 0;
        private const int SavedHandle = 1;

        private static readonly bool Off = Environment.GetEnvironmentVariable("BROVAN_NO_GUEST_OBJECTS") == "1";

        private readonly BinaryEmulator Emulator;
        private readonly GuestThreadTable Table;
        private readonly GuestThreadSwitch Threads;

        internal KernelWaitCells Cells { get; }

        private KernelObjectStock? Stock;
        private readonly KernelHandleSlots Slots;

        private KernelObjects(BinaryEmulator Emulator, GuestThreadTable Table, KernelWaitCells Cells, KernelHandleSlots Slots)
        {
            this.Slots = Slots;
            this.Emulator = Emulator;
            this.Table = Table;
            Threads = Table.Switch;
            this.Cells = Cells;
        }

        // The calls belong together, because a wait in the guest needs every change of its object to look there.
        internal static KernelObjects? TryCreate(BinaryEmulator Instance, Guests.WindowsGuest Guest, KernelHandleSlots? Slots)
        {
            if (Off || Instance.GuestKernel is not IGuestKernel Kernel || Instance.GuestThreads is not GuestThreadTable Table
                || KernelWaitCells.TryCreate(Instance, Slots, Client) is not KernelWaitCells Cells)
                return null;

            KernelObjects Objects = new KernelObjects(Instance, Table, Cells, Slots!);
            bool Register(string Name, Action<GuestKernelCallBuilder> Emit) => Guest.TryGetSyscallNumber(Name, out uint Number)
                && Instance.RegisterGuestKernelSyscall(Kernel, Number, Name, Emit, static _ => { });
            if (!Register(nameof(NtWaitForSingleObject), Objects.EmitWait)
                || !Register(nameof(NtSetEvent), Objects.EmitSetEvent)
                || !Register(nameof(NtResetEvent), Objects.EmitResetEvent)
                || !Register(nameof(NtClearEvent), Objects.EmitClearEvent)
                || !Register(nameof(NtReleaseSemaphore), Objects.EmitRelease))
                return null;

            Objects.Stock = KernelObjectStock.TryCreate(Instance, Kernel, Cells);
            if (Objects.Stock != null && Register(nameof(NtClose), Objects.EmitClose)
                && Guest.TryGetSyscallNumber(nameof(NtCreateSemaphore), out uint CreateNumber)
                && Instance.RegisterGuestKernelSyscall(Kernel, CreateNumber, nameof(NtCreateSemaphore), Objects.EmitCreateSemaphore, Objects.FinishCreate))
                Objects.Stock.Open();

            Table.Switch.Enable(Client, hostWaits: true);
            return Objects;
        }

        internal string Describe() => $"{Cells.Describe()} {Stock?.Describe()}";

        internal bool Offer(ulong Handle, WaitableHandleObject Object)
        {
            if (Object is not (WinEvent or WinSemaphore))
                return false;

            AccessMask Granted = Emulator.WinHelper.HandleManager.GetPermissionsByHandle(Handle);
            KernelHandleRights Rights = HandleManager.Grants(Granted, AccessMask.Synchronize) ? KernelHandleRights.Wait : KernelHandleRights.None;
            if (Object is WinEvent && HandleManager.Grants(Granted, AccessMask.EventModifyState))
                Rights |= KernelHandleRights.ChangeEvent;
            if (Object is WinSemaphore && HandleManager.Grants(Granted, AccessMask.SemaphoreModifyState))
                Rights |= KernelHandleRights.ReleaseSemaphore;
            return Rights != KernelHandleRights.None && Cells.Offer(Object, Handle, Rights);
        }

        // True when the wait has to start again, because ring 0 can serve it now.
        internal bool OfferWait(EmulatedThread Thread, ulong Handle, WaitableHandleObject? Object, long? Timeout)
        {
            if (Object is not (WinEvent or WinSemaphore) || (Object is WinEvent Event && !Event.TryMarkUsedLocally()))
                return false;

            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            bool Serves = Timeout == 0 || (Timeout == null && Table.CanPark(Thread) && !Object.IsSignaledFor(Emulator, Thread));
            return (Serves || Object.IsLent) && Offer(Handle, Object) && Serves;
        }

        // NtWaitForSingleObject(Handle, Alertable, Timeout). Only the host keeps time, but a time limit of zero needs none.
        private void EmitWait(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            Label Look = a.CreateLabel(), Park = a.CreateLabel(), None = a.CreateLabel(), Taken = a.CreateLabel(), Forever = a.CreateLabel(), Served = a.CreateLabel(), Waits = a.CreateLabel();
            Threads.EmitOpening(B, Client);

            // NT looks for an APC before it looks at the object. A thread with one is for the host.
            GuestThreadSwitch.EmitCaller(B);
            a.mov(r11, r8);
            a.test(r11, r11);
            a.jz(Forever);
            B.CheckUserRange(r11, sizeof(long), rax);
            B.BeginUserAccess();
            a.cmp(__qword_ptr[r11], 1);
            B.EndUserAccess();
            a.mov(r11d, HasLimit);
            a.sbb(r11d, 0);
            a.Label(ref Forever);
            Cells.EmitFind(B, KernelHandleRights.Wait, r8, r9, r10);

            a.Label(ref Look);
            a.cmp(__dword_ptr[r8 + KernelWaitCellData.CountField], 0);
            a.je(Park);
            B.BeginSwitch();
            KernelWaitCells.EmitLock(B, r8, r9, r10);
            a.Label(ref Taken);
            KernelWaitCells.EmitTake(B, r8, None);
            KernelWaitCells.EmitUnlock(B, r8);
            a.jmp(Served);
            a.Label(ref None);
            KernelWaitCells.EmitUnlock(B, r8);
            a.jmp(Look);
            B.EndSwitchWithoutReturn();

            a.Label(ref Park);
            a.cmp(r11d, OnlyLooks);
            a.jb(Waits);
            a.ja(B.Decline);

            // A wait is a full barrier in NT, and what the thread wrote before it has to be visible before the state is read. No
            // lock, so in this order: the cell has the state, the state, the handle still names the cell.
            a.mfence();
            a.cmp(__dword_ptr[r8 + KernelWaitCellData.HostOwnedField], 0);
            a.jne(B.Abort);
            a.cmp(__dword_ptr[r8 + KernelWaitCellData.CountField], 0);
            a.jne(Look);
            a.cmp(__qword_ptr[r9], r10);
            a.jne(B.Abort);
            B.SetResult((uint)NTSTATUS.STATUS_TIMEOUT);
            a.jmp(Served);

            a.Label(ref Waits);
            KernelWaitCells.EmitParkArgument(B, rsi, r10, dl);
            Threads.EmitPark(B, Client, 0, (uint)NTSTATUS.STATUS_SUCCESS, rsi, new GuestParkSteps(
                Decide: () =>
                {
                    KernelWaitCells.EmitLock(B, r8, r9, r10);
                    a.cmp(__dword_ptr[r8 + KernelWaitCellData.CountField], 0);
                    a.jne(Taken);
                },
                Parked: () => Cells.EmitEnlist(B, r8),
                Undone: () => KernelWaitCells.EmitUnlock(B, r8)));
            a.Label(ref Served);
            B.ReturnFromSwitch();
        }

        private void EmitSetEvent(GuestKernelCallBuilder B)
        {
            B.Asm.test(rdx, rdx);
            B.Asm.jnz(B.Decline);
            EmitChange(B, KernelHandleRights.ChangeEvent, _ => B.Asm.mov(r15d, 1));
        }

        private void EmitResetEvent(GuestKernelCallBuilder B)
        {
            B.Asm.test(rdx, rdx);
            B.Asm.jnz(B.Decline);
            EmitClearEvent(B);
        }

        private void EmitClearEvent(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            Threads.EmitOpening(B, Client);
            Cells.EmitFind(B, KernelHandleRights.ChangeEvent, rsi, r9, r10);
            B.BeginSwitch();
            KernelWaitCells.EmitLock(B, rsi, r9, r10);
            B.CommitReadOnly();
            a.mov(__dword_ptr[rsi + KernelWaitCellData.CountField], 0);
            KernelWaitCells.EmitUnlock(B, rsi);
            B.EndSwitch();
        }

        // NtReleaseSemaphore(Handle, ReleaseCount, PreviousCount).
        private void EmitRelease(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            a.test(r8, r8);
            a.jnz(B.Decline);
            a.test(edx, edx);
            a.jle(B.Decline);
            EmitChange(B, KernelHandleRights.ReleaseSemaphore, Refused =>
            {
                a.mov(r15d, __dword_ptr[rsi + KernelWaitCellData.CountField]);
                a.add(r15d, edx);
                a.jo(Refused);
                a.cmp(r15d, __dword_ptr[rsi + KernelWaitCellData.LimitField]);
                a.jg(Refused);
            });
        }

        // The same test as in EmitCreateSemaphore says whether ring 0 could have made it.
        internal void NoteCreateSemaphore(ulong ObjectAttributes, uint DesiredAccess)
        {
            if (ObjectAttributes == 0 && ((AccessMask)DesiredAccess & ~AccessMask.SemaphoreAllAccess) == 0)
                Stock?.NoteCreate();
        }

        // NtCreateSemaphore(SemaphoreHandle, DesiredAccess, ObjectAttributes, InitialCount, MaximumCount).
        private void EmitCreateSemaphore(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            a.test(r8, r8);
            a.jnz(B.Decline);
            a.test(edx, unchecked((int)~AccessMask.SemaphoreAllAccess));
            a.jnz(B.Decline);
            Threads.EmitOpening(B, Client);
            B.CheckUserRange(r10, B.PointerSize, rax);
            B.CheckStackArguments(CreateArguments, rax);
            B.BeginUserAccess();
            B.ProbeForWrite(r10, B.PointerSize);
            B.LoadStackArgument(r8d, MaximumCountArg);
            B.EndUserAccess();
            a.test(r8d, r8d);
            a.jle(B.Decline);
            a.cmp(r9d, r8d);
            a.ja(B.Decline);
            B.Save(SavedHandlePointer, r10);

            B.BeginSwitch();
            Stock!.EmitTake(B, B.Decline);
            B.Save(SavedHandle, r11);
            B.CommitReadOnly();

            // The lock is not touched. A late call on the old handle can have it, and gives it back when it reads the slot.
            a.mov(__dword_ptr[rsi + KernelWaitCellData.CountField], r9d);
            a.mov(__dword_ptr[rsi + KernelWaitCellData.LimitField], r8d);
            a.mov(__dword_ptr[rsi + KernelWaitCellData.StockAccessField], edx);
            a.mov(r8d, (int)KernelHandleRights.Stocked);
            EmitRight(a, AccessMask.Synchronize, KernelHandleRights.Wait);
            EmitRight(a, AccessMask.SemaphoreModifyState, KernelHandleRights.ReleaseSemaphore);
            Slots.EmitGiveOut(B, r8);
            B.EndSwitch();

            B.BeginUserAccess();
            B.WritePointer(r10, r11);
            B.EndUserAccess();
        }

        private static void EmitRight(Assembler a, AccessMask Access, KernelHandleRights Right)
        {
            Label Without = a.CreateLabel();
            a.test(edx, (int)Access);
            a.jz(Without);
            a.or(r8d, (int)Right);
            a.Label(ref Without);
            a.nop();
        }

        // NT: the write of the handle comes last, and a fault there does not fail the call.
        private void FinishCreate(ReadOnlySpan<ulong> Saved) => Emulator.WinHelper.WritePointer(Saved[SavedHandlePointer], Saved[SavedHandle]);

        // For a handle that only ring 0 knows and no thread waits for.
        private void EmitClose(GuestKernelCallBuilder B)
        {
            Assembler a = B.Asm;
            Label Refused = a.CreateLabel(), Done = a.CreateLabel();
            Cells.EmitFind(B, KernelHandleRights.Stocked, rsi, r9, r10);
            Threads.EmitOpening(B, Client);
            B.BeginSwitch();
            KernelWaitCells.EmitLock(B, rsi, r9, r10);
            a.cmp(__dword_ptr[rsi + KernelWaitCellData.WaitersField], 0);
            a.jne(Refused);
            KernelHandleSlots.EmitEnd(B, r9, r10, Refused);
            B.CommitReadOnly();
            KernelWaitCells.EmitUnlock(B, rsi);
            Stock!.EmitReturn(B);
            a.jmp(Done);
            a.Label(ref Refused);
            KernelWaitCells.EmitUnlock(B, rsi);
            a.jmp(B.Decline);
            a.Label(ref Done);
            a.nop();
            B.EndSwitch();
        }

        // NewCount leaves the new count in R15D.
        private void EmitChange(GuestKernelCallBuilder B, KernelHandleRights Rights, Action<Label> NewCount)
        {
            Assembler a = B.Asm;
            Label Refused = a.CreateLabel(), Done = a.CreateLabel();
            Threads.EmitOpening(B, Client);
            Cells.EmitFind(B, Rights, rsi, r9, r10);
            B.BeginSwitch();
            KernelWaitCells.EmitLock(B, rsi, r9, r10);
            NewCount(Refused);
            Cells.EmitSetCount(B, Refused);
            B.CommitReadOnly();
            KernelWaitCells.EmitUnlock(B, rsi);
            a.jmp(Done);
            a.Label(ref Refused);
            KernelWaitCells.EmitUnlock(B, rsi);
            a.jmp(B.Decline);
            a.Label(ref Done);
            a.nop();
            B.EndSwitch();
        }

        // Under SchedulerLock.
        internal void TakeParked(EmulatedThread Thread, ulong Argument)
        {
            if (!Cells.TryLeave(Thread, Argument, out WaitableHandleObject Object, out bool Alertable))
            {
                Table.EndTakenPark(Thread);
                return;
            }

            Table.RestoreCall(Thread);
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            CpuContext Context = Thread.Context;
            State.ClearWaitObjects();
            State.AddWaitObject(Object, Object);
            WinSysHelper.BeginWait(Thread, State, -1, Alertable, WindowsWaitKind.Objects, true, Context.RIP - WinSysHelper.SyscallLength);
            State.WaitCallNumber = (uint)Context.RAX;
            Context.RAX = (uint)NTSTATUS.STATUS_PENDING;
        }
    }
}
