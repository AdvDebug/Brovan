using System;
using System.Collections.Generic;
using System.Threading;
using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    // devdocs/architecture.md, objects that guest ring 0 makes and ends.
    internal sealed unsafe class KernelObjectStock
    {
        private const int CreatesBeforeFill = 3;
        private const int BatchShare = 32;

        private readonly BinaryEmulator Emulator;
        private readonly KernelWaitCells Cells;
        private readonly int Batch;

        // The cells that ring 0 can give out, linked through their words. The low half is the index of the first cell and 1, or 0.
        // The high half changes with every take and return, so a head that was read before another change never fits again.
        private readonly ulong HeadAddress;
        private readonly ulong* Head;
        private readonly List<WaitableHandleObject> PushedOut = new();
        private bool IsOpen;
        private int Creates;
        private long Fills, Pushed;

        private KernelObjectStock(BinaryEmulator Emulator, KernelWaitCells Cells, ulong HeadAddress, IntPtr Host)
        {
            this.Emulator = Emulator;
            this.Cells = Cells;
            this.HeadAddress = HeadAddress;
            Head = (ulong*)Host;
            Batch = Math.Max(1, Cells.Capacity / BatchShare);
        }

        internal static KernelObjectStock? TryCreate(BinaryEmulator Instance, IGuestKernel Kernel, KernelWaitCells Cells)
            => Kernel.TryAllocateMemory(sizeof(ulong), out ulong Address, out IntPtr Host) ? new KernelObjectStock(Instance, Cells, Address, Host) : null;

        internal string Describe()
        {
            HandleManager Handles = Emulator.WinHelper.HandleManager;
            return $"fills={Fills} pushedOut={Pushed} adopted={Handles.Adoptions} refusedPublishes={Handles.RefusedPublishes}";
        }

        internal void Open() => IsOpen = true;

        internal void NoteCreate()
        {
            if (!IsOpen || Interlocked.Increment(ref Creates) < CreatesBeforeFill)
                return;

            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if ((uint)Volatile.Read(ref *Head) == 0 && Cells.IsOn)
                Fill();
        }

        private void Fill()
        {
            HandleManager Handles = Emulator.WinHelper.HandleManager;

            // The program keeps what it did not close by now, and most of that is idle.
            Handles.AdoptAll(PushedOut);
            foreach (WaitableHandleObject Object in PushedOut)
                Cells.Forget(Object);
            Pushed += PushedOut.Count;
            PushedOut.Clear();

            Fills++;
            for (int i = 0; i < Batch; i++)
            {
                WinSemaphore Semaphore = new WinSemaphore { Name = Emulator.WinHelper.GenerateAnonymousObjectName("Semaphore_") };
                if (Cells.TryLendNew(Semaphore) is not KernelWaitCell Cell)
                    return;

                Cells.SetStockHandle(Cell, Handles.AddToStock(Semaphore));
                Return(Cell);
            }
        }

        private void Return(KernelWaitCell Cell)
        {
            ulong Seen = Volatile.Read(ref *Head);
            while (true)
            {
                Cells.SetStockNext(Cell, (uint)Seen);
                ulong Prior = Interlocked.CompareExchange(ref *Head, ((Seen >> 32) + 1) << 32 | (uint)(Cell.Index + 1), Seen);
                if (Prior == Seen)
                    return;
                Seen = Prior;
            }
        }

        // Leaves the cell in RSI, its index in R12 and its handle in R11, and goes to empty when there is none. Changes RAX, RBX,
        // RCX and R13.
        internal void EmitTake(GuestKernelCallBuilder Builder, Label Empty)
        {
            Assembler a = Builder.Asm;
            Label Retry = a.CreateLabel();
            Builder.LoadAddress(rbx, HeadAddress);
            a.Label(ref Retry);
            a.mov(rax, __qword_ptr[rbx]);
            a.mov(r12d, eax);
            a.sub(r12d, 1);
            a.jc(Empty);
            Cells.EmitAddress(Builder, rsi, r12);
            a.mov(r13d, __dword_ptr[rsi + KernelWaitCellData.StockNextField]);
            EmitExchange(a, r13, Retry);
            a.mov(r11d, __dword_ptr[rsi + KernelWaitCellData.StockHandleField]);
        }

        // Takes the cell in RSI. Changes RAX, RBX, RCX and R13.
        internal void EmitReturn(GuestKernelCallBuilder Builder)
        {
            Assembler a = Builder.Asm;
            Label Retry = a.CreateLabel();
            Builder.LoadAddress(rbx, HeadAddress);
            Cells.EmitIndex(Builder, r13, rsi);
            a.inc(r13d);
            a.Label(ref Retry);
            a.mov(rax, __qword_ptr[rbx]);
            a.mov(__dword_ptr[rsi + KernelWaitCellData.StockNextField], eax);
            EmitExchange(a, r13, Retry);
        }

        // RBX is the address of the head, RAX what it was and First its new low half.
        private static void EmitExchange(Assembler a, AssemblerRegister64 First, Label Retry)
        {
            a.mov(rcx, rax);
            a.shr(rcx, 32);
            a.inc(ecx);
            a.shl(rcx, 32);
            a.or(rcx, First);
            a.@lock.cmpxchg(__qword_ptr[rbx], rcx);
            a.jnz(Retry);
        }
    }
}
