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
    }

    // Changed only under the table lock of HandleManager.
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
