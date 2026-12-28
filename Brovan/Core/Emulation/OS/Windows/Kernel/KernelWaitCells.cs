using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Settings;
using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    // KeepsCount: a wait that ends takes nothing, as on a notification event.
    internal readonly record struct KernelWaitState(int Count, int Limit, bool KeepsCount);

    [StructLayout(LayoutKind.Explicit, Size = KernelWaitCells.CellSize)]
    internal struct KernelWaitCellData
    {
        internal const int LockField = 0;
        internal const int HostOwnedField = 4;
        internal const int FirstField = 8;
        internal const int LastField = 12;
        internal const int WaitersField = 16;
        internal const int CountField = 20;
        internal const int LimitField = 24;
        internal const int KeepsCountField = 28;
        internal const int StockNextField = 32;
        internal const int StockHandleField = 36;
        internal const int StockAccessField = 40;

        [FieldOffset(LockField)] internal int Lock;
        [FieldOffset(HostOwnedField)] internal int HostOwned;
        [FieldOffset(FirstField)] internal int First;
        [FieldOffset(LastField)] internal int Last;
        [FieldOffset(WaitersField)] internal int Waiters;
        [FieldOffset(CountField)] internal int Count;
        [FieldOffset(LimitField)] internal int Limit;
        [FieldOffset(KeepsCountField)] internal int KeepsCount;
        [FieldOffset(StockNextField)] internal uint StockNext;
        [FieldOffset(StockHandleField)] internal uint StockHandle;
        [FieldOffset(StockAccessField)] internal uint StockAccess;
    }

    internal sealed class KernelWaitCell
    {
        internal required KernelWaitCells Owner { get; init; }
        internal required int Index { get; init; }

        // Under the scheduler lock.
        internal bool Lent;
    }

    // devdocs/architecture.md, objects that guest ring 0 can wait on. The scheduler lock comes before the lock of a cell, and
    // nothing is taken under it.
    internal sealed unsafe class KernelWaitCells
    {
        private const int CellSizeShift = 6;
        internal const int CellSize = 1 << CellSizeShift;

        private const int CallsBeforeLending = 3;
        private const long HostKeepsMs = 16;

        // Each try waits for tens of cycles. A processor that has the lock can be out of the guest.
        private const int LockTries = 100;

        // The argument of a park is the index of the cell and this bit.
        private const int AlertableShift = 32;

        private readonly BinaryEmulator Emulator;
        private readonly GuestThreadTable Threads;
        private readonly GuestThreadSwitch Switch;
        private readonly KernelHandleSlots Slots;
        private readonly GuestWaitClient Client;
        private readonly ulong Address;
        private readonly KernelWaitCellData* Cells;
        private readonly WaitableHandleObject?[] Objects;
        private readonly Stack<int> Free;
        private readonly List<EmulatedThread> Waiters = new();
        private long Lendings, TakeBacks, NoCell;

        private KernelWaitCells(BinaryEmulator Emulator, GuestThreadTable Threads, KernelHandleSlots Slots, GuestWaitClient Client, ulong Address, IntPtr Host, int Count)
        {
            this.Emulator = Emulator;
            this.Threads = Threads;
            this.Slots = Slots;
            this.Client = Client;
            this.Address = Address;
            Switch = Threads.Switch;
            Cells = (KernelWaitCellData*)Host;
            Objects = new WaitableHandleObject?[Count];
            Free = new Stack<int>(Count);
            for (int Index = Count - 1; Index >= 0; Index--)
                Free.Push(Index);
        }

        internal static KernelWaitCells? TryCreate(BinaryEmulator Instance, KernelHandleSlots? Slots, GuestWaitClient Client)
        {
            int Count = Math.Clamp(MemoryBudget.KernelWaitCells, 1, KernelHandleSlots.MaxCells);
            return Slots != null && Instance.GuestKernel is IGuestKernel Kernel && Instance.GuestThreads is GuestThreadTable Threads
                && Kernel.TryAllocateMemory((ulong)(Count * CellSize), out ulong Address, out IntPtr Host)
                ? new KernelWaitCells(Instance, Threads, Slots, Client, Address, Host, Count)
                : null;
        }

        internal bool IsOn => Switch.IsOn(Client);

        internal int Capacity => Objects.Length;

        internal void SetStockHandle(KernelWaitCell Cell, ulong Handle) => Cells[Cell.Index].StockHandle = (uint)Handle;

        internal void SetStockNext(KernelWaitCell Cell, uint Next) => Cells[Cell.Index].StockNext = Next;

        internal AccessMask StockAccessOf(KernelWaitCell Cell) => (AccessMask)Cells[Cell.Index].StockAccess;

        // The handle of a cell of the stock can have an ordinary entry by now.
        private void AdoptStocked(int Index)
        {
            if (Cells[Index].StockHandle is uint Handle and not 0)
                Emulator.WinHelper.HandleManager.TryAdopt(Handle);
        }

        internal string Describe() => $"lent={Lendings} takenBack={TakeBacks} noCell={NoCell}";

        // True when ring 0 can serve a call on the handle now and could not before.
        internal bool Offer(WaitableHandleObject Object, ulong Handle, KernelHandleRights Rights)
        {
            Emulator.SchedulerLock.AssertHeld(nameof(Offer));
            if (!Switch.IsOn(Client))
                return false;

            HandleManager Handles = Emulator.WinHelper.HandleManager;
            if (Object.KernelCell is { Lent: true } Lent)
                return Handles.TryPublish(Handle, Object, Lent.Index, Rights, out bool Added) && Added;

            if (Object.CallsInHost < CallsBeforeLending)
            {
                Object.CallsInHost++;
                return false;
            }

            // A signalled object with waiters has a wake on its way that only the host knows.
            if (Emulator.EmulatedTickCount64 < Object.HostKeepsUntil || !Object.TryGetLendableState(out KernelWaitState State) || !TryListWaiters(Object)
                || (State.Count > 0 && Waiters.Count > 0))
                return false;

            // A close reads KernelCell after it removed the handle, so it finds the cell or makes TryPublish fail.
            bool Created = Object.KernelCell == null;
            if ((Object.KernelCell ?? TryTakeCell(Object)) is not KernelWaitCell Cell)
                return false;

            if (!Handles.TryPublish(Handle, Object, Cell.Index, Rights, out _))
            {
                Object.CallsInHost = 0;
                if (Created)
                    Forget(Object);
                return false;
            }

            for (int i = 0; i < Waiters.Count; i++)
            {
                WindowsThreadState Wait = WinEmulatedThread.GetState(Waiters[i]);
                Threads.Park(Waiters[i], Client, (uint)Cell.Index | (Wait.WaitAlertable ? 1UL << AlertableShift : 0), Wait.WaitCallNumber, Emulator.CompleteThreadWait);
                Switch.Link(Waiters[i].Place) = i + 1 < Waiters.Count ? Waiters[i + 1].Place : 0;
            }

            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            Data.First = Waiters.Count == 0 ? 0 : Waiters[0].Place;
            Data.Last = Waiters.Count == 0 ? 0 : Waiters[^1].Place;
            Data.Waiters = Waiters.Count;
            Data.Count = State.Count;
            Data.Limit = State.Limit;
            Data.KeepsCount = State.KeepsCount ? 1 : 0;
            Data.HostOwned = 0;
            Release(Cell.Index);
            Cell.Lent = true;
            Waiters.Clear();
            Lendings++;
            return true;
        }

        private KernelWaitCell? TryTakeCell(WaitableHandleObject Object)
        {
            if (!Free.TryPop(out int Index))
            {
                NoCell++;
                return null;
            }

            KernelWaitCell Cell = new KernelWaitCell { Owner = this, Index = Index };
            Acquire(Index).HostOwned = 1;
            Release(Index);
            Cells[Index].StockHandle = 0;
            Object.KernelCell = Cell;
            Objects[Index] = Object;
            return Cell;
        }

        // Leaves a quarter of the cells to the objects that earn one.
        internal KernelWaitCell? TryLendNew(WaitableHandleObject Object)
        {
            Emulator.SchedulerLock.AssertHeld(nameof(TryLendNew));
            if (Free.Count <= Capacity / 4 || TryTakeCell(Object) is not KernelWaitCell Cell)
                return null;

            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            Data.First = Data.Last = Data.Waiters = Data.Count = Data.Limit = Data.KeepsCount = 0;
            Data.HostOwned = 0;
            Release(Cell.Index);
            Cell.Lent = true;
            return Cell;
        }

        private bool TryListWaiters(WaitableHandleObject Object)
        {
            Waiters.Clear();
            if (Object.HostHolds == 0)
                return true;

            Emulator.ListWaiters(Object, Waiters);
            if (Waiters.Count == Object.HostHolds && Waiters.TrueForAll(Waiter => Threads.CanPark(Waiter) && Emulator.IsPlainObjectWait(Waiter)))
                return true;

            Waiters.Clear();
            return false;
        }

        internal void TakeBack(WaitableHandleObject Object)
        {
            Emulator.SchedulerLock.AssertHeld(nameof(TakeBack));
            KernelWaitCell Cell = Object.KernelCell!;
            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            Data.HostOwned = 1;
            int Next = Data.First;
            KernelWaitState State = new KernelWaitState(Data.Count, Data.Limit, Data.KeepsCount != 0);
            Data.First = Data.Last = Data.Waiters = 0;
            Release(Cell.Index);

            // An event query reads the state with no lock, so the object has it before the cell stops to count.
            Object.TakeStateBack(State);
            Volatile.Write(ref Cell.Lent, false);
            TakeBacks++;
            Object.HostKeepsUntil = Emulator.EmulatedTickCount64 + HostKeepsMs;
            while (Next != 0)
            {
                EmulatedThread Waiter = Threads.ThreadAt(Next)!;
                Next = Switch.Link(Next);
                Threads.TakeBack(Waiter);
            }
        }

        internal void Forget(WaitableHandleObject Object)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if (Object.KernelCell is not KernelWaitCell Cell)
                return;

            AdoptStocked(Cell.Index);
            Object.BringToHost();

            // A duplicate that was made during the close can have a slot by now.
            Emulator.WinHelper.HandleManager.Unpublish(Object);
            Object.KernelCell = null;
            Objects[Cell.Index] = null;
            Free.Push(Cell.Index);
        }

        // Before the backend frees the memory of the cells.
        internal void Close()
        {
            foreach (WaitableHandleObject? Object in Objects)
            {
                if (Object != null)
                    Forget(Object);
            }
        }

        // False when the object was given to the thread already.
        internal bool TryLeave(EmulatedThread Thread, ulong Argument, out WaitableHandleObject Object, out bool Alertable)
        {
            int Index = (ushort)Argument;
            Alertable = Argument >> AlertableShift != 0;
            Object = Objects[Index]!;
            if (!Object.KernelCell!.Lent)
                return true;

            // The host has the object from here on. Before the lock of the cell, because nothing is taken under it.
            AdoptStocked(Index);

            ref KernelWaitCellData Data = ref Acquire(Index);
            int Before = 0;
            bool Listed = false;
            for (int Place = Data.First; Place != 0; Before = Place, Place = Switch.Link(Place))
            {
                if (Place != Thread.Place)
                    continue;

                Listed = true;
                int After = Switch.Link(Place);
                if (Before == 0)
                    Data.First = After;
                else
                    Switch.Link(Before) = After;
                if (After == 0)
                    Data.Last = Before;
                Data.Waiters--;
                break;
            }

            Release(Index);
            return Listed;
        }

        internal int CountOf(KernelWaitCell Cell) => Volatile.Read(ref Cells[Cell.Index].Count);

        internal int LimitOf(KernelWaitCell Cell) => Volatile.Read(ref Cells[Cell.Index].Limit);

        internal bool TryTake(KernelWaitCell Cell)
        {
            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            bool Available = Data.Count > 0;
            if (Available && Data.KeepsCount == 0)
                Data.Count--;
            Release(Cell.Index);
            return Available;
        }

        internal int Exchange(KernelWaitCell Cell, int Count)
        {
            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            int Previous = Data.Count;
            SetCountAndRelease(ref Data, Cell, Count);
            return Previous;
        }

        // False when AllOrNothing and the count would pass the limit.
        internal bool TryAdd(KernelWaitCell Cell, int ReleaseCount, bool AllOrNothing, out int Previous)
        {
            ref KernelWaitCellData Data = ref Acquire(Cell.Index);
            Previous = Data.Count;
            if (AllOrNothing && Previous > Data.Limit - ReleaseCount)
            {
                Release(Cell.Index);
                return false;
            }

            SetCountAndRelease(ref Data, Cell, (int)Math.Min((long)Previous + ReleaseCount, Data.Limit));
            return true;
        }

        private void SetCountAndRelease(ref KernelWaitCellData Data, KernelWaitCell Cell, int Count)
        {
            Emulator.SchedulerLock.AssertHeld(nameof(SetCountAndRelease));
            int Woken = Count == 0 ? 0 : Data.KeepsCount != 0 ? Data.Waiters : Math.Min(Count, Data.Waiters);
            Data.Count = Data.KeepsCount != 0 ? Count : Count - Woken;
            Data.Waiters -= Woken;
            int Next = Data.First, After = Next;
            for (int i = 0; i < Woken; i++)
                After = Switch.Link(After);
            Data.First = After;
            if (After == 0)
                Data.Last = 0;
            Release(Cell.Index);

            for (int i = 0; i < Woken; i++)
            {
                EmulatedThread Waiter = Threads.ThreadAt(Next)!;
                Next = Switch.Link(Next);
                Threads.TryEndPark(Waiter, Client, 0);
                Emulator.EnqueueWoken(Waiter);
            }
        }

        // A processor that is stopped with the lock enters again and gives it back, but not while the caller holds the mapping lock.
        private ref KernelWaitCellData Acquire(int Index)
        {
            RankedLock.AssertMayTake(RankedLock.BackendMappingRank, "The lock of a wait cell");
            ref KernelWaitCellData Data = ref Cells[Index];
            SpinWait Spin = default;
            while (Interlocked.Exchange(ref Data.Lock, 1) != 0 && !Threads.Failed)
                Spin.SpinOnce(-1);
            return ref Data;
        }

        private void Release(int Index) => Volatile.Write(ref Cells[Index].Lock, 0);

        private static AssemblerMemoryOperand Field(AssemblerRegister64 Cell, int Offset) => __dword_ptr[Cell + Offset];

        // Takes the handle in R10. Changes RAX, RBX and RCX.
        internal void EmitFind(GuestKernelCallBuilder Builder, KernelHandleRights Rights, AssemblerRegister64 Cell, AssemblerRegister64 SlotAddress, AssemblerRegister64 Slot)
        {
            Slots.EmitLoad(Builder, Rights);
            Builder.Asm.mov(SlotAddress, rbx);
            Builder.Asm.mov(Slot, rax);
            KernelHandleSlots.EmitCell(Builder, Address, CellSize);
            Builder.Asm.mov(Cell, rbx);
        }

        internal void EmitAddress(GuestKernelCallBuilder Builder, AssemblerRegister64 Cell, AssemblerRegister64 Index)
        {
            Assembler a = Builder.Asm;
            Builder.LoadAddress(Cell, Address);
            a.shl(Index, CellSizeShift);
            a.add(Cell, Index);
            a.shr(Index, CellSizeShift);
        }

        internal void EmitIndex(GuestKernelCallBuilder Builder, AssemblerRegister64 Index, AssemblerRegister64 Cell)
        {
            Assembler a = Builder.Asm;
            Builder.LoadAddress(Index, Address);
            a.neg(Index);
            a.add(Index, Cell);
            a.shr(Index, CellSizeShift);
        }

        // Inside a switch, so a stopped processor goes on until it gives the lock back. The slot is read again, because the handle
        // can have ended and the cell can belong to another object now. Changes RAX and RCX.
        internal static void EmitLock(GuestKernelCallBuilder Builder, AssemblerRegister64 Cell, AssemblerRegister64 SlotAddress, AssemblerRegister64 Slot)
        {
            Assembler a = Builder.Asm;
            Label Try = a.CreateLabel(), Wait = a.CreateLabel(), Locked = a.CreateLabel(), Stale = a.CreateLabel(), Done = a.CreateLabel();
            a.mov(ecx, LockTries);
            a.Label(ref Try);
            a.mov(eax, 1);
            a.xchg(Field(Cell, KernelWaitCellData.LockField), eax);
            a.test(eax, eax);
            a.jz(Locked);
            a.Label(ref Wait);
            a.pause();
            a.dec(ecx);
            a.jz(Builder.Abort);
            a.cmp(Field(Cell, KernelWaitCellData.LockField), 0);
            a.jne(Wait);
            a.jmp(Try);

            a.Label(ref Locked);
            a.cmp(__qword_ptr[SlotAddress], Slot);
            a.jne(Stale);
            a.cmp(Field(Cell, KernelWaitCellData.HostOwnedField), 0);
            a.je(Done);
            a.Label(ref Stale);
            EmitUnlock(Builder, Cell);
            a.jmp(Builder.Abort);
            a.Label(ref Done);
            a.nop();
        }

        internal static void EmitUnlock(GuestKernelCallBuilder Builder, AssemblerRegister64 Cell)
            => Builder.Asm.mov(Field(Cell, KernelWaitCellData.LockField), 0);

        // Goes to none when the locked object is not signalled.
        internal static void EmitTake(GuestKernelCallBuilder Builder, AssemblerRegister64 Cell, Label None)
        {
            Assembler a = Builder.Asm;
            Label Taken = a.CreateLabel();
            a.cmp(Field(Cell, KernelWaitCellData.CountField), 0);
            a.je(None);
            a.cmp(Field(Cell, KernelWaitCellData.KeepsCountField), 0);
            a.jne(Taken);
            a.dec(Field(Cell, KernelWaitCellData.CountField));
            a.Label(ref Taken);
            a.nop();
        }

        // Takes the slot and the byte that says whether the wait is alertable. Changes RCX.
        internal static void EmitParkArgument(GuestKernelCallBuilder Builder, AssemblerRegister64 Argument, AssemblerRegister64 Slot, AssemblerRegister8 Alertable)
        {
            Assembler a = Builder.Asm;
            a.movzx(ecx, Alertable);
            a.mov(Argument, Slot);
            a.shl(Argument, 64 - KernelHandleSlots.RightsShift);
            a.shr(Argument, 64 - KernelHandleSlots.RightsShift + KernelHandleSlots.CellShift);
            a.shl(rcx, AlertableShift);
            a.or(Argument, rcx);
        }

        // The last step of a park. RBX is the area of the thread. Changes RAX, RCX and RDX, and unlocks the cell.
        internal void EmitEnlist(GuestKernelCallBuilder Builder, AssemblerRegister64 Cell)
        {
            Assembler a = Builder.Asm;
            Label Empty = a.CreateLabel(), Linked = a.CreateLabel();
            Switch.LoadPlace(Builder, rax);
            a.mov(GuestThreadSwitch.LinkOf(rbx), 0);
            a.mov(ecx, Field(Cell, KernelWaitCellData.LastField));
            a.test(ecx, ecx);
            a.jz(Empty);
            Switch.LoadArea(Builder, rcx, rdx);
            a.mov(GuestThreadSwitch.LinkOf(rcx), eax);
            a.jmp(Linked);
            a.Label(ref Empty);
            a.mov(Field(Cell, KernelWaitCellData.FirstField), eax);
            a.Label(ref Linked);
            a.mov(Field(Cell, KernelWaitCellData.LastField), eax);
            a.inc(Field(Cell, KernelWaitCellData.WaitersField));
            EmitUnlock(Builder, Cell);
        }

        // RSI is the locked cell and R15D its new count. The waits that the count satisfies end. Goes to refused with nothing
        // changed when a wake has to leave the guest. Changes every register but RSI, RDI and RBP.
        internal void EmitSetCount(GuestKernelCallBuilder Builder, Label Refused)
        {
            Assembler a = Builder.Asm;
            Label Next = a.CreateLabel(), Look = a.CreateLabel(), Known = a.CreateLabel(),
                NotLast = a.CreateLabel(), Kept = a.CreateLabel(), Given = a.CreateLabel(), Store = a.CreateLabel(), Done = a.CreateLabel();
            a.mov(r14d, Field(rsi, KernelWaitCellData.WaitersField));
            a.test(r14d, r14d);
            a.jz(Store);
            a.cmp(Field(rsi, KernelWaitCellData.KeepsCountField), 0);
            a.jne(Known);
            a.cmp(r14d, r15d);
            a.cmovg(r14d, r15d);
            a.Label(ref Known);
            a.cmp(r14d, GuestThreadSwitch.MostWakes);
            a.ja(Refused);
            Switch.EmitWakeRoom(Builder, Refused);
            a.mov(Field(rsi, KernelWaitCellData.CountField), r15d);
            a.Label(ref Next);
            a.mov(r11d, Field(rsi, KernelWaitCellData.FirstField));
            Switch.LoadArea(Builder, r11, rcx);

            // Read before the wake, because the thread can wait for another object right after it.
            a.mov(r10d, GuestThreadSwitch.LinkOf(r11));
            a.mov(Field(rsi, KernelWaitCellData.FirstField), r10d);
            a.test(r10d, r10d);
            a.jnz(NotLast);
            a.mov(Field(rsi, KernelWaitCellData.LastField), r10d);
            a.Label(ref NotLast);
            a.dec(Field(rsi, KernelWaitCellData.WaitersField));
            a.cmp(Field(rsi, KernelWaitCellData.KeepsCountField), 0);
            a.jne(Kept);
            a.dec(Field(rsi, KernelWaitCellData.CountField));

            // A thread off the list has the object. When the host takes it back at this moment, TryLeave tells it so.
            a.Label(ref Kept);
            a.nop();
            a.Label(ref Look);
            a.mov(rax, GuestThreadSwitch.WordOf(r11));
            GuestThreadSwitch.EmitCheckParked(Builder, Client, Given);
            Switch.EmitMakeReady(Builder, Look);
            a.Label(ref Given);
            a.dec(r14d);
            a.jnz(Next);
            GuestThreadSwitch.EmitNoteWake(Builder);
            a.jmp(Done);

            a.Label(ref Store);
            a.mov(Field(rsi, KernelWaitCellData.CountField), r15d);
            a.Label(ref Done);
            a.nop();
        }
    }
}
