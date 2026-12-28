using System;
using System.Threading;
using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The rights of a handle that ring 0 needs. Each belongs to one kind of object, so a handle of another kind has none of them.
    [Flags]
    internal enum KernelHandleRights : ushort
    {
        None = 0,
        File = 1 << 0,
        FileRead = 1 << 1,
        Wait = 1 << 2,
        ChangeEvent = 1 << 3,
        ReleaseSemaphore = 1 << 4,

        // Ring 0 gave the handle out, and the host has not looked at it, so ring 0 can end it.
        Stocked = 1 << 5,
    }

    // Changed only under the table lock of HandleManager. Ring 0 changes the slots of the stock with no lock, so once it can have
    // the handle, the host changes them with a compare and exchange.
    internal sealed unsafe class KernelHandleSlots
    {
        // A slot packs the handle in bits 0-31, the index of its cell in bits 32-47 and the rights in bits 48-63, so one load
        // reads all three.
        private const int SlotCount = 4096;
        private const int SlotSize = 8;
        internal const int CellShift = 32;
        internal const int RightsShift = 48;

        internal const int MaxCells = 1 << (RightsShift - CellShift);

        private readonly ulong Address;
        private readonly ulong* Slots;

        private readonly ulong[] StockSlots = new ulong[SlotCount / 64];

        private KernelHandleSlots(ulong Address, IntPtr Host)
        {
            this.Address = Address;
            Slots = (ulong*)Host;
        }

        internal static KernelHandleSlots? TryCreate(BinaryEmulator Instance)
            => Instance.GuestKernel is IGuestKernel Kernel && Kernel.TryAllocateMemory(SlotCount * SlotSize, out ulong Address, out IntPtr Host)
                ? new KernelHandleSlots(Address, Host)
                : null;

        private ref ulong SlotOf(ulong Handle) => ref Slots[(Handle >> 2) & (SlotCount - 1)];

        // False when the slot said this already.
        internal bool Set(ulong Handle, int Cell, KernelHandleRights Rights)
        {
            ref ulong Slot = ref SlotOf(Handle);
            ulong Named = Handle | (ulong)(uint)Cell << CellShift;
            ulong Kept = (Slot & ((1UL << RightsShift) - 1)) == Named ? Slot : Named;
            ulong Packed = Kept | (ulong)Rights << RightsShift;
            if (Slot == Packed)
                return false;

            Volatile.Write(ref Slot, Packed);
            return true;
        }

        internal void Clear(ulong Handle)
        {
            ref ulong Slot = ref SlotOf(Handle);
            if ((uint)Slot == Handle && Slot != 0)
                Volatile.Write(ref Slot, 0);
        }

        internal bool BelongsToStock(ulong Handle)
        {
            int Index = (int)(Handle >> 2) & (SlotCount - 1);
            return (StockSlots[Index / 64] >> Index % 64 & 1) != 0;
        }

        internal bool IsEmpty(ulong Handle) => SlotOf(Handle) == 0;

        internal void Reserve(ulong Handle)
        {
            ChangeReservation(Handle);
            Volatile.Write(ref SlotOf(Handle), 0);
        }

        // True when the guest has the handle. Ring 0 still serves calls on it, but does not end it any more.
        internal bool TryKeep(ulong Handle)
        {
            const ulong Stocked = (ulong)KernelHandleRights.Stocked << RightsShift;
            ref ulong Slot = ref SlotOf(Handle);
            ulong Seen = Volatile.Read(ref Slot);
            while ((uint)Seen == Handle && (Seen & Stocked) != 0)
            {
                ulong Prior = Interlocked.CompareExchange(ref Slot, Seen & ~Stocked, Seen);
                if (Prior == Seen)
                {
                    ChangeReservation(Handle);
                    return true;
                }

                Seen = Prior;
            }

            return false;
        }

        private void ChangeReservation(ulong Handle)
        {
            int Index = (int)(Handle >> 2) & (SlotCount - 1);
            StockSlots[Index / 64] ^= 1UL << Index % 64;
        }

        // Takes the handle in R11, the index of its cell in R12 and its rights. Changes RAX, RBX and the rights.
        internal void EmitGiveOut(GuestKernelCallBuilder Builder, AssemblerRegister64 Rights)
        {
            Assembler a = Builder.Asm;
            a.mov(eax, r11d);
            a.and(eax, (SlotCount - 1) << 2);
            Builder.LoadAddress(rbx, Address);
            a.lea(rbx, __[rbx + rax * (SlotSize / 4)]);
            a.mov(rax, r12);
            a.shl(rax, CellShift);
            a.or(rax, r11);
            a.shl(Rights, RightsShift);
            a.or(rax, Rights);
            a.mov(__qword_ptr[rbx], rax);
        }

        // Goes to kept when the host looked at the handle since Slot was read. Changes RAX and RCX.
        internal static void EmitEnd(GuestKernelCallBuilder Builder, AssemblerRegister64 SlotAddress, AssemblerRegister64 Slot, Label Kept)
        {
            Assembler a = Builder.Asm;
            a.mov(rax, Slot);
            a.xor(ecx, ecx);
            a.@lock.cmpxchg(__qword_ptr[SlotAddress], rcx);
            a.jnz(Kept);
        }

        // Takes the handle in R10, leaves the address of its slot in RBX and the slot in RAX, and changes RCX.
        internal void EmitLoad(GuestKernelCallBuilder Builder, KernelHandleRights Rights)
        {
            Assembler a = Builder.Asm;

            // NT ignores the two low tag bits. They also make the masked handle four times its slot index.
            a.mov(eax, r10d);
            a.and(eax, (SlotCount - 1) << 2);
            Builder.LoadAddress(rbx, Address);
            a.lea(rbx, __[rbx + rax * (SlotSize / 4)]);
            a.mov(rax, __qword_ptr[rbx]);
            a.mov(rcx, r10);
            a.and(rcx, ~3);
            a.jz(Builder.Abort);
            a.cmp(ecx, eax);
            a.jne(Builder.Abort);
            a.shr(rcx, 32);
            a.jnz(Builder.Abort);

            a.mov(rcx, rax);
            a.shr(rcx, RightsShift);
            a.and(ecx, (int)Rights);
            a.cmp(ecx, (int)Rights);
            a.jne(Builder.Abort);
        }

        // Takes the slot in RAX, leaves the address of its cell in RBX, and changes RAX.
        internal static void EmitCell(GuestKernelCallBuilder Builder, ulong CellsAddress, int CellSize)
        {
            Assembler a = Builder.Asm;
            a.shr(rax, CellShift);
            a.movzx(eax, ax);
            a.imul(eax, eax, CellSize);
            Builder.LoadAddress(rbx, CellsAddress);
            a.add(rbx, rax);
        }
    }
}
