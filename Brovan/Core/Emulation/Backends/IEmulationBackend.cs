using System.IO;
using Microsoft.Win32.SafeHandles;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics.X86;
using System.Text;
using Brovan.Core.Helpers;
using Iced.Intel;
using static Iced.Intel.AssemblerRegisters;

namespace Brovan.Core.Emulation
{
    public enum EmulationBackendKind
    {
        Unicorn = 0,
        Kvm = 1,
        Whp = 2,
        Fex = 3,
    }

    public enum BackendError
    {
        None = 0,
        InvalidArgument,
        InvalidArchitecture,
        InvalidMode,
        OutOfMemory,
        MemoryReadUnmapped,
        MemoryWriteUnmapped,
        MemoryFetchUnmapped,
        MemoryReadProtected,
        MemoryWriteProtected,
        MemoryFetchProtected,
        InvalidInstruction,
        HookError,
        ResourceError,
        Exception,
        InternalError,
    }

    [Flags]
    public enum BackendHookType : uint
    {
        MemoryReadUnmapped = 1 << 4,
        MemoryWriteUnmapped = 1 << 5,
        MemoryFetchUnmapped = 1 << 6,
        MemoryReadProtected = 1 << 7,
        MemoryWriteProtected = 1 << 8,
        MemoryFetchProtected = 1 << 9,
        MemoryRead = 1 << 10,
        MemoryWrite = 1 << 11,
        MemoryFetch = 1 << 12,
        MemoryReadAfter = 1 << 13,
        MemoryUnmapped = MemoryReadUnmapped | MemoryWriteUnmapped | MemoryFetchUnmapped,
        MemoryProtected = MemoryReadProtected | MemoryWriteProtected | MemoryFetchProtected,
    }

    public enum BackendMemoryAccessType
    {
        Read = 0,
        Write,
        Fetch,
        ReadUnmapped,
        WriteUnmapped,
        FetchUnmapped,
        WriteProtected,
        ReadProtected,
        FetchProtected,
        ReadAfter,
    }

    public enum CpuIdSource
    {
        CoreHook,
        Processor,
        // Core gives the backend its table before the first run (ConfigureCpuIdTable).
        Table,
    }

    public readonly record struct OrderedRange(uint Begin, uint Size);

    // A leaf that is not in the table answers zeros.
    public readonly record struct CpuIdLeaf(uint Leaf, uint SubLeaf, bool UsesSubLeaf, uint Eax, uint Ebx, uint Ecx, uint Edx);

    public static class GuestTimestampCounter
    {
        // A preemption between the two clock reads can move the time of every waiter.
        internal const long MaxSample100ns = 500;

        public const ulong CyclesPerMillisecond = 3_000_000UL;
        public const ulong CyclesPerSecond = CyclesPerMillisecond * 1000;
    }

    public enum BackendInstructionHook
    {
        CpuId,
        In,
        Out,
        Rdtsc,
        Rdtscp,
        Syscall,
        Sysenter,
        Hlt,
        Invalid,
    }

    public delegate bool MemoryHookCallback(BackendMemoryAccessType type, ulong address, uint size, ulong value);
    public delegate void MmioReadCallback(ulong offset, Span<byte> destination);
    public delegate void MmioWriteCallback(ulong offset, ReadOnlySpan<byte> data);
    public delegate void CodeHookCallback(ulong address, uint size);
    public delegate bool InterruptHookCallback(uint interruptNumber);
    public delegate void InstructionHookCallback();
    public delegate bool InstructionBoolHookCallback();

    public static class ControlRegister4
    {
        public const ulong Pge = 1UL << 7;
        public const ulong Umip = 1UL << 11;
        public const ulong Osxsave = 1UL << 18;
        public const ulong Smep = 1UL << 20;
        public const ulong Smap = 1UL << 21;
    }

    public static class SegmentDescriptor
    {
        public static ulong Make(ulong Base, uint Limit, byte Access, byte Flags)
        {
            return (Limit & 0xFFFFUL)
                | ((Base & 0xFFFFFFUL) << 16)
                | ((ulong)Access << 40)
                | ((ulong)((Limit >> 16) & 0xF) << 48)
                | ((ulong)(Flags & 0xF) << 52)
                | (((Base >> 24) & 0xFFUL) << 56);
        }

        // A 32-bit segment load takes its base from bytes 2, 3, 4 and 7 of the descriptor.
        public static void WriteBase(Span<byte> Descriptor, ulong Base)
        {
            Descriptor[2] = (byte)Base;
            Descriptor[3] = (byte)(Base >> 8);
            Descriptor[4] = (byte)(Base >> 16);
            Descriptor[7] = (byte)(Base >> 24);
        }
    }

    public static class UserModeFlags
    {
        // Ring 3 never gets IOPL, VM, VIF, VIP or reserved bits, and some of them would fail the VM entry.
        public const ulong ClampKeep = 0x254FD5;
        public const ulong ClampSet = 0x202;

        public static ulong Clamp(ulong rflags) => (rflags & ClampKeep) | ClampSet;

        // syscall clears TF, IF, DF, NT and AC on its way into ring 0 (SFMASK).
        public const ulong SyscallEntryMask = 0x44700;
    }

    public static class GuestInterruptGates
    {
        public const byte KernelGateAttributes = 0x8E;
        public const byte UserGateAttributes = 0xEE;

        private const int GateSize = 16;
        private const int GateAttributesOffset = 5;
        private const byte ExceptionIst = 1;
        private const byte DebugIst = 2;
        private const ulong DebugStackOffset = 0x1000;

        public static unsafe void WriteIdtGate(byte* idt, uint vector, ulong handler, ushort selector)
        {
            ulong low = (handler & 0xFFFF)
                      | ((ulong)selector << 16)
                      | ((ulong)IstFor(vector) << 32)
                      | ((ulong)KernelGateAttributes << 40)
                      | (((handler >> 16) & 0xFFFF) << 48);
            Unsafe.WriteUnaligned(idt + vector * GateSize, low);
            Unsafe.WriteUnaligned(idt + vector * GateSize + 8, (uint)(handler >> 32));
        }

        public static unsafe void SetGateHandler(byte* idt, uint vector, ulong handler)
        {
            byte* gate = idt + vector * GateSize;
            Unsafe.WriteUnaligned(gate, (ushort)handler);
            Unsafe.WriteUnaligned(gate + 6, (ushort)(handler >> 16));
            Unsafe.WriteUnaligned(gate + 8, (uint)(handler >> 32));
        }

        public static unsafe void SetUserGates(byte* idt, uint vectorCount, Func<uint, bool> raisableFromUserMode)
        {
            for (uint vector = 0; vector < vectorCount; vector++)
                idt[vector * GateSize + GateAttributesOffset] = raisableFromUserMode(vector) ? UserGateAttributes : KernelGateAttributes;
        }

        // #DB has its own stack, so one that hits the first instruction of another gate leaves that gate's frame intact.
        private static byte IstFor(uint vector) => vector == 1 ? DebugIst : ExceptionIst;

        private static int TssIstOffset(byte ist) => 0x1C + ist * 8;

        public static ulong DebugStackTop(ulong stackTop) => stackTop - DebugStackOffset;

        private const ulong InterruptFrameBytes = 5 * sizeof(ulong);

        public static ulong InterruptFrame(ulong stackTop) => stackTop - InterruptFrameBytes;

        public static ulong DebugFrame(ulong stackTop) => DebugStackTop(stackTop) - InterruptFrameBytes;

        public static ulong FrameForVector(ulong stackTop, uint vector)
            => IstFor(vector) == DebugIst ? DebugFrame(stackTop) : InterruptFrame(stackTop);

        // After the stub's hlt, add rsp, 8 drops the error code and iretq returns through the CPU's frame.
        public static unsafe void WriteReturnTail(byte* stubs, uint vector, ulong stride, bool hasErrorCode)
        {
            byte* tail = stubs + vector * stride + 1;
            if (hasErrorCode)
            {
                *tail++ = 0x48;
                *tail++ = 0x83;
                *tail++ = 0xC4;
                *tail++ = 0x08;
            }
            *tail++ = 0x48;
            *tail = 0xCF;
        }

        public static bool IsReturnTail(ulong rip, ulong stubPage, uint vectorCount, ulong stride)
        {
            ulong offset = rip - stubPage;
            return rip > stubPage && offset < vectorCount * stride && offset % stride != 0;
        }

        public static unsafe void WriteTss(byte* tss, ulong stackTop)
        {
            Unsafe.WriteUnaligned(tss + 0x04, stackTop);
            Unsafe.WriteUnaligned(tss + TssIstOffset(ExceptionIst), stackTop);
            Unsafe.WriteUnaligned(tss + TssIstOffset(DebugIst), DebugStackTop(stackTop));
            Unsafe.WriteUnaligned(tss + 0x66, (ushort)0x68);
        }

        public static bool IsStubEntry(ulong stubPage, uint vectorCount, ulong stride, ulong rip, out uint vector)
        {
            vector = 0;
            ulong offset = rip - stubPage;
            if (rip < stubPage || offset >= vectorCount * stride || offset % stride != 0)
                return false;

            vector = (uint)(offset / stride);
            return true;
        }

        // NT drops a #DB that a mov ss delays onto the first instruction of a user gate (KiDebugTrapOrFault).
        public static unsafe bool IsUserGateEntry(byte* idt, ulong stubPage, uint vectorCount, ulong stride, ulong rip)
            => IsStubEntry(stubPage, vectorCount, stride, rip, out uint vector)
               && idt[vector * GateSize + GateAttributesOffset] == UserGateAttributes;
    }

    // The guest sees the host's own hypervisor leaves, because CPUID always exits under VT-x and its latency gives
    // away a guest that claims bare metal.
    public static class HostHypervisorLeaves
    {
        public const uint FeatureLeaf = 1;
        public const uint PresentBit = 1u << 31;
        public const uint First = 0x40000000;
        public const uint ReservedLast = 0x4FFFFFFF;

        public static readonly bool HostHasHypervisor = X86Base.IsSupported && ((uint)X86Base.CpuId((int)FeatureLeaf, 0).Ecx & PresentBit) != 0;

        public static readonly (uint Eax, uint Ebx, uint Ecx, uint Edx)[] Leaves = ReadLeaves();

        private static (uint Eax, uint Ebx, uint Ecx, uint Edx)[] ReadLeaves()
        {
            if (!HostHasHypervisor)
                return Array.Empty<(uint, uint, uint, uint)>();

            (int a, int b, int c, int d) = X86Base.CpuId(unchecked((int)First), 0);
            uint last = (uint)a;
            if (last < First)
                return Array.Empty<(uint, uint, uint, uint)>();

            var leaves = new (uint Eax, uint Ebx, uint Ecx, uint Edx)[Math.Min(last - First + 1, 0x100u)];
            for (int i = 0; i < leaves.Length; i++)
            {
                if (i != 0)
                    (a, b, c, d) = X86Base.CpuId(unchecked((int)First) + i, 0);
                leaves[i] = ((uint)a, (uint)b, (uint)c, (uint)d);
            }
            return leaves;
        }
    }

    public static class DebugStatus
    {
        public const ulong BreakpointHits = 0xF;
        public const ulong SingleStep = 1UL << 14;
        public const ulong ReservedOnes = 0xFFFF0FF0;
    }

    // Keep DR6 last. Backends cache only the first CachedDebugRegisters.Count registers.
    public static class DebugRegisters
    {
        public const int Count = 6;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static int Index(Registers register) => register switch
        {
            Registers.UC_X86_REG_DR0 => 0,
            Registers.UC_X86_REG_DR1 => 1,
            Registers.UC_X86_REG_DR2 => 2,
            Registers.UC_X86_REG_DR3 => 3,
            Registers.UC_X86_REG_DR7 => 4,
            Registers.UC_X86_REG_DR6 => 5,
            _ => -1,
        };

        public static bool IsDebugRegister(Registers register) => Index(register) >= 0;

        // NT shows the registers in a CONTEXT when DR7 has an enable bit, LE or GE.
        public static bool AreVisible(ulong dr7) => (dr7 & 0x3FF) != 0;

        public static bool IsDebugBatch(int[] registers, int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (Index((Registers)registers[i]) < 0)
                    return false;
            }
            return true;
        }
    }

    public sealed class CachedDebugRegisters
    {
        public const int Count = 5;

        private readonly ulong[] _values = new ulong[Count];

        public bool IsUnchanged(int index, ulong value) => (uint)index < Count && _values[index] == value;

        public bool IsUnchanged(ReadOnlySpan<int> registers, ReadOnlySpan<ulong> values)
        {
            for (int i = 0; i < registers.Length; i++)
            {
                if (!IsUnchanged(DebugRegisters.Index((Registers)registers[i]), values[i]))
                    return false;
            }
            return true;
        }

        public void Note(ReadOnlySpan<int> registers, ReadOnlySpan<ulong> values)
        {
            for (int i = 0; i < registers.Length; i++)
            {
                int index = DebugRegisters.Index((Registers)registers[i]);
                if ((uint)index < Count)
                    _values[index] = values[i];
            }
        }
    }

    public static class RegisterBatch
    {
        public static bool IsValid(int[] registers, ulong[] values, int count)
            => registers != null && values != null && count > 0 && count <= registers.Length && count <= values.Length;
    }

    public enum GpRegisterName
    {
        Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp, Rip,
        R8, R9, R10, R11, R12, R13, R14, R15, Rflags
    }

    public struct GpRegisterAccess
    {
        public GpRegisterName Name;
        public byte Offset;
        public byte Width;
        public bool ZeroExtend32;

        public readonly bool IsValid => Width != 0;

        public static GpRegisterAccess Classify(Registers register)
        {
            switch (register)
            {
                case Registers.UC_X86_REG_AL: return new GpRegisterAccess { Name = GpRegisterName.Rax, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_AH: return new GpRegisterAccess { Name = GpRegisterName.Rax, Offset = 1, Width = sizeof(byte) };
                case Registers.UC_X86_REG_AX: return new GpRegisterAccess { Name = GpRegisterName.Rax, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EAX: return new GpRegisterAccess { Name = GpRegisterName.Rax, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RAX: return new GpRegisterAccess { Name = GpRegisterName.Rax, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_BL: return new GpRegisterAccess { Name = GpRegisterName.Rbx, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_BH: return new GpRegisterAccess { Name = GpRegisterName.Rbx, Offset = 1, Width = sizeof(byte) };
                case Registers.UC_X86_REG_BX: return new GpRegisterAccess { Name = GpRegisterName.Rbx, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EBX: return new GpRegisterAccess { Name = GpRegisterName.Rbx, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RBX: return new GpRegisterAccess { Name = GpRegisterName.Rbx, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_CL: return new GpRegisterAccess { Name = GpRegisterName.Rcx, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_CH: return new GpRegisterAccess { Name = GpRegisterName.Rcx, Offset = 1, Width = sizeof(byte) };
                case Registers.UC_X86_REG_CX: return new GpRegisterAccess { Name = GpRegisterName.Rcx, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_ECX: return new GpRegisterAccess { Name = GpRegisterName.Rcx, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RCX: return new GpRegisterAccess { Name = GpRegisterName.Rcx, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_DL: return new GpRegisterAccess { Name = GpRegisterName.Rdx, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_DH: return new GpRegisterAccess { Name = GpRegisterName.Rdx, Offset = 1, Width = sizeof(byte) };
                case Registers.UC_X86_REG_DX: return new GpRegisterAccess { Name = GpRegisterName.Rdx, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EDX: return new GpRegisterAccess { Name = GpRegisterName.Rdx, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RDX: return new GpRegisterAccess { Name = GpRegisterName.Rdx, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_SIL: return new GpRegisterAccess { Name = GpRegisterName.Rsi, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_SI: return new GpRegisterAccess { Name = GpRegisterName.Rsi, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_ESI: return new GpRegisterAccess { Name = GpRegisterName.Rsi, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RSI: return new GpRegisterAccess { Name = GpRegisterName.Rsi, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_DIL: return new GpRegisterAccess { Name = GpRegisterName.Rdi, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_DI: return new GpRegisterAccess { Name = GpRegisterName.Rdi, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EDI: return new GpRegisterAccess { Name = GpRegisterName.Rdi, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RDI: return new GpRegisterAccess { Name = GpRegisterName.Rdi, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_BPL: return new GpRegisterAccess { Name = GpRegisterName.Rbp, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_BP: return new GpRegisterAccess { Name = GpRegisterName.Rbp, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EBP: return new GpRegisterAccess { Name = GpRegisterName.Rbp, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RBP: return new GpRegisterAccess { Name = GpRegisterName.Rbp, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_SPL: return new GpRegisterAccess { Name = GpRegisterName.Rsp, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_SP: return new GpRegisterAccess { Name = GpRegisterName.Rsp, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_ESP: return new GpRegisterAccess { Name = GpRegisterName.Rsp, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RSP: return new GpRegisterAccess { Name = GpRegisterName.Rsp, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_IP: return new GpRegisterAccess { Name = GpRegisterName.Rip, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EIP: return new GpRegisterAccess { Name = GpRegisterName.Rip, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_RIP: return new GpRegisterAccess { Name = GpRegisterName.Rip, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R8B: return new GpRegisterAccess { Name = GpRegisterName.R8, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R8W: return new GpRegisterAccess { Name = GpRegisterName.R8, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R8D: return new GpRegisterAccess { Name = GpRegisterName.R8, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R8: return new GpRegisterAccess { Name = GpRegisterName.R8, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R9B: return new GpRegisterAccess { Name = GpRegisterName.R9, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R9W: return new GpRegisterAccess { Name = GpRegisterName.R9, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R9D: return new GpRegisterAccess { Name = GpRegisterName.R9, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R9: return new GpRegisterAccess { Name = GpRegisterName.R9, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R10B: return new GpRegisterAccess { Name = GpRegisterName.R10, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R10W: return new GpRegisterAccess { Name = GpRegisterName.R10, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R10D: return new GpRegisterAccess { Name = GpRegisterName.R10, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R10: return new GpRegisterAccess { Name = GpRegisterName.R10, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R11B: return new GpRegisterAccess { Name = GpRegisterName.R11, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R11W: return new GpRegisterAccess { Name = GpRegisterName.R11, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R11D: return new GpRegisterAccess { Name = GpRegisterName.R11, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R11: return new GpRegisterAccess { Name = GpRegisterName.R11, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R12B: return new GpRegisterAccess { Name = GpRegisterName.R12, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R12W: return new GpRegisterAccess { Name = GpRegisterName.R12, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R12D: return new GpRegisterAccess { Name = GpRegisterName.R12, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R12: return new GpRegisterAccess { Name = GpRegisterName.R12, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R13B: return new GpRegisterAccess { Name = GpRegisterName.R13, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R13W: return new GpRegisterAccess { Name = GpRegisterName.R13, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R13D: return new GpRegisterAccess { Name = GpRegisterName.R13, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R13: return new GpRegisterAccess { Name = GpRegisterName.R13, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R14B: return new GpRegisterAccess { Name = GpRegisterName.R14, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R14W: return new GpRegisterAccess { Name = GpRegisterName.R14, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R14D: return new GpRegisterAccess { Name = GpRegisterName.R14, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R14: return new GpRegisterAccess { Name = GpRegisterName.R14, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_R15B: return new GpRegisterAccess { Name = GpRegisterName.R15, Offset = 0, Width = sizeof(byte) };
                case Registers.UC_X86_REG_R15W: return new GpRegisterAccess { Name = GpRegisterName.R15, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_R15D: return new GpRegisterAccess { Name = GpRegisterName.R15, Offset = 0, Width = sizeof(uint), ZeroExtend32 = true };
                case Registers.UC_X86_REG_R15: return new GpRegisterAccess { Name = GpRegisterName.R15, Offset = 0, Width = sizeof(ulong) };
                case Registers.UC_X86_REG_FLAGS: return new GpRegisterAccess { Name = GpRegisterName.Rflags, Offset = 0, Width = sizeof(ushort) };
                case Registers.UC_X86_REG_EFLAGS:
                case Registers.UC_X86_REG_RFLAGS: return new GpRegisterAccess { Name = GpRegisterName.Rflags, Offset = 0, Width = sizeof(ulong) };
                default: return default;
            }
        }

        public readonly ulong Read(ulong current)
        {
            int shiftBits = Offset * 8;
            int widthBits = Width * 8;
            if (widthBits >= sizeof(ulong) * 8) return current >> shiftBits;
            return (current >> shiftBits) & ((1UL << widthBits) - 1);
        }

        public readonly ulong Write(ulong current, ulong value)
        {
            if (ZeroExtend32) return (uint)value;
            if (Width >= sizeof(ulong)) return value;
            int shift = Offset * 8;
            ulong mask = ((1UL << (Width * 8)) - 1) << shift;
            return (current & ~mask) | ((value << shift) & mask);
        }

        public readonly ulong WriteByte(ulong current, byte value)
        {
            int shift = Offset * 8;
            return (current & ~(0xFFUL << shift)) | ((ulong)value << shift);
        }

        public static bool IsBatch(int[] registers, int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (!Classify((Registers)registers[i]).IsValid)
                    return false;
            }
            return true;
        }
    }

    public static class LongModeAddress
    {
        public static ulong Canonicalize(ulong address) => (ulong)((long)(address << 16) >> 16);

        public static bool IsCanonical(ulong address) => Canonicalize(address) == address;
    }

    // When host memory that left the guest may go.
    public interface IFreeQuiescence
    {
        // True while a reader can hold a pointer to pages after their unmap, so host memory outlives the unmap.
        bool DefersHostFrees { get; }

        // Taken after the pages were made unreachable. It names every reader that may still hold a pointer to them,
        // and orders their earlier stores before it reads them.
        QuiescenceSnapshot TakeQuiescence();

        bool HasPassed(QuiescenceSnapshot snapshot);

        // The freeing thread waits later, where it holds no ranked lock.
        void RequestQuiescentWait();
    }

    public interface IBackendHost : IFreeQuiescence
    {
        // Held around a slice only on WholePass, and a hypervisor backend lets go of it while a processor is in the guest.
        RankedLock RunLock { get; }

        // Taken by every mapping change, and by every page record reader except a worker the deferred frees wait for.
        RankedLock MappingLock { get; }

        // True on a worker outside the guest and outside every quiescent wait.
        bool MayReadPagesWithoutLock { get; }

        void EnteringGuest();

        void LeftGuest();

        // A backend whose deferred frees wait for its runs calls this when one ends while frees wait.
        void DeferredFreesMayHavePassed();

        // Several scheduler workers run guest code at once, so a backend whose run contains its callbacks takes its
        // concurrent paths.
        bool RunsSeveralWorkers { get; }
    }

    internal static class InternalPages
    {
        // Table entries, CR3 and exits name an internal page by its physical address, everything else by its guest address.
        public const ulong PhysicalBase = 0x70_0000_0000UL;

        // NT: the kernel half of the address space, which no guest pointer names.
        public const ulong AddressBase = 0xFFFF_8000_0000_0000UL;

        // Internal pages grow up from the base, and guest kernel views start this far above it.
        public const ulong ViewWindowOffset = 0x4_0000_0000UL;

        public static bool IsGuestRange(ulong address, ulong size, ulong guestEnd)
            => address < guestEnd && size <= guestEnd - address;

        public static ulong ToPhysical(ulong address) => address - AddressBase + PhysicalBase;

        public static ulong ToAddress(ulong physical) => physical - PhysicalBase + AddressBase;

        public static GuestPageMap CreateMap(ulong guestEnd) => new GuestPageMap(guestEnd, AddressBase, ViewWindowOffset);
    }

    public static class SyscallTrapPage
    {
        public const ulong CompatSyscallOffset = 32;
    }

    public delegate void GuestKernelFinish(ReadOnlySpan<ulong> saved);

    public interface IGuestKernel
    {
        /// <summary>Registration closes when the guest first runs.</summary>
        bool RegisterSyscall(uint number, string name, Action<GuestKernelCallBuilder> emit, GuestKernelFinish finish);

        bool TryAllocateMemory(ulong size, out ulong address, out IntPtr host, bool readOnly = false);

        /// <summary>The caller keeps the host memory alive until UnmapViews reports the view unmapped.</summary>
        bool TryMapView(IntPtr host, ulong size, out ulong address);

        /// <summary>
        /// Returns only after every kernel call that started before it has left the guest. A false entry in
        /// <paramref name="unmapped"/> is a view the guest can still read, so its host memory must stay alive.
        /// </summary>
        void UnmapViews(ReadOnlySpan<ulong> addresses, Span<bool> unmapped);

        /// <summary>
        /// Returns only after every kernel call that started before it has left the guest. A call may start at once
        /// after, so the caller makes what it retires unreachable first.
        /// </summary>
        void EvictProcessors();

        bool Enabled { get; set; }

        IReadOnlyList<GuestKernelCallStats> Stats { get; }

        /// <summary>Before the first run and before the calls that park or wake. Null when ring 0 cannot switch threads here.</summary>
        internal GuestThreadSwitch? TryCreateThreadSwitch(IGuestThreadHost host, int places, ulong cyclesPerSecond);

        internal GuestThreadSwitch? ThreadSwitch { get; }
    }

    public readonly record struct GuestKernelCallStats(string Name, ulong Served, ulong Aborted, ulong Declined);

    internal sealed class GuestKernelCall
    {
        public uint Number;
        public string Name;
        public Action<GuestKernelCallBuilder> Emit;
        public GuestKernelFinish Finish;
    }

    // A declined call goes to the host on purpose and is counted apart from an aborted one.
    internal enum GuestKernelCallState
    {
        None,
        Aborted,
        Committed,
        Finishing,
        Declined,
    }

    internal enum GuestSyscallEntry
    {
        Syscall,
        InterruptGate,
    }

    // A kernel call starts with every register saved and only RCX and R11 changed. It must not change RSP.
    // Arguments 0 to 3 are in R10, RDX, R8 and R9 for both entries.
    public sealed class GuestKernelCallBuilder
    {
        // NT passes the arguments after the fourth on the user stack, above the return address and shadow space.
        private const int StackArgumentsOffset = 0x28;
        // The x86 ntdll stub's return address and its caller's come before the arguments.
        internal const int GateArgumentsOffset = 8;
        private const int GuestPageMask = 0xFFF;

        private readonly ulong _spillAddress;
        private readonly bool _smap;
        private readonly bool _gate;
        private bool _userAccess;

        internal GuestKernelCallBuilder(Assembler asm, int call, Label abort, Label decline, Label pick, ulong spillAddress, ulong userEnd, bool smap,
            GuestSyscallEntry entry)
        {
            _call = call;
            Asm = asm;
            Abort = abort;
            Decline = decline;
            Pick = pick;
            _spillAddress = spillAddress;
            UserEnd = userEnd;
            _smap = smap;
            _gate = entry == GuestSyscallEntry.InterruptGate;
        }

        public Assembler Asm { get; }

        public Label Abort { get; }

        public Label Decline { get; }

        // A park jumps here, and the processor goes on with the next ready thread.
        internal Label Pick { get; }

        internal ulong SpillAddress => _spillAddress;

        public ulong UserEnd { get; }

        public int PointerSize => _gate ? sizeof(uint) : sizeof(ulong);

        public int IoStatusBlockSize => 2 * PointerSize;

        public void CheckStackArguments(int count, AssemblerRegister64 scratch)
        {
            if (_gate)
            {
                Asm.mov(scratch, (long)(UserEnd - (ulong)(GateArgumentsOffset + count * sizeof(uint))));
                Asm.AddInstruction(Instruction.Create(Code.Cmp_rm64_r64, GuestSyscallStub.FrameRspOperand(_spillAddress), scratch.Value));
            }
            else
            {
                Asm.mov(scratch, (long)(UserEnd - (ulong)(StackArgumentsOffset + (count - 4) * 8)));
                Asm.cmp(rsp, scratch);
            }
            Asm.ja(Abort);
        }

        // Arguments count from 0, and CheckStackArguments must cover the index first. An x86 argument is zero-extended.
        public void LoadStackArgument(AssemblerRegister64 target, int index)
        {
            RequireUserAccess();
            if (_gate)
                LoadGateArgument(target, index);
            else
                Asm.mov(target, __qword_ptr[rsp + StackArgumentsOffset + (index - 4) * 8]);
        }

        public void LoadStackArgument(AssemblerRegister32 target, int index)
        {
            RequireUserAccess();
            if (_gate)
                LoadGateArgument(new AssemblerRegister64(target.Value.GetFullRegister()), index);
            else
                Asm.mov(target, __dword_ptr[rsp + StackArgumentsOffset + (index - 4) * 8]);
        }

        private void LoadGateArgument(AssemblerRegister64 target, int index)
        {
            LoadGateUserStack(target);
            Asm.mov(new AssemblerRegister32(target.Value.GetFullRegister32()), __dword_ptr[target + GateArgumentsOffset + index * sizeof(uint)]);
        }

        // Read from the spill page copy, because a fault inside the call reuses the IST stack.
        private void LoadGateUserStack(AssemblerRegister64 target)
        {
            Asm.AddInstruction(Instruction.Create(Code.Mov_r64_rm64, target.Value, GuestSyscallStub.FrameRspOperand(_spillAddress)));
        }

        public void LoadMemoryArgumentRange(AssemblerRegister64 start, AssemblerRegister64 end, int count)
        {
            if (_gate)
            {
                LoadGateUserStack(start);
                Asm.lea(end, __[start + GateArgumentsOffset + count * sizeof(uint)]);
                Asm.add(start, GateArgumentsOffset);
            }
            else
            {
                Asm.lea(start, __[rsp + StackArgumentsOffset]);
                Asm.lea(end, __[rsp + StackArgumentsOffset + (count - 4) * 8]);
            }
        }

        public void WriteIoStatus(AssemblerRegister64 block, AssemblerRegister64? information)
        {
            RequireUserAccess();
            if (_gate)
            {
                Asm.mov(__dword_ptr[block], 0);
                if (information is AssemblerRegister64 info)
                    Asm.mov(__dword_ptr[block + sizeof(uint)], new AssemblerRegister32(info.Value.GetFullRegister32()));
                else
                    Asm.mov(__dword_ptr[block + sizeof(uint)], 0);
                return;
            }

            Asm.mov(__qword_ptr[block], 0);
            if (information is AssemblerRegister64 value)
                Asm.mov(__qword_ptr[block + sizeof(ulong)], value);
            else
                Asm.mov(__qword_ptr[block + sizeof(ulong)], 0);
        }

        public void WritePointer(AssemblerRegister64 target, AssemblerRegister64 value)
        {
            RequireUserAccess();
            if (_gate)
                Asm.mov(__dword_ptr[target], new AssemblerRegister32(value.Value.GetFullRegister32()));
            else
                Asm.mov(__qword_ptr[target], value);
        }

        // Leaves start + length in end.
        public void CheckUserRange(AssemblerRegister64 start, AssemblerRegister64 length, AssemblerRegister64 end, AssemblerRegister64 scratch)
        {
            Asm.mov(end, start);
            Asm.add(end, length);
            Asm.jc(Abort);
            Asm.mov(scratch, (long)UserEnd);
            Asm.cmp(end, scratch);
            Asm.ja(Abort);
        }

        public void CheckUserRange(AssemblerRegister64 start, int length, AssemblerRegister64 scratch)
        {
            Asm.mov(scratch, (long)(UserEnd - (ulong)length));
            Asm.cmp(start, scratch);
            Asm.ja(Abort);
        }

        // A locked or of zero write-probes one byte of each page, as the host path does.
        public void ProbeForWrite(AssemblerRegister64 start, int length)
        {
            RequireUserAccess();
            Asm.@lock.or(__byte_ptr[start], 0);
            Asm.@lock.or(__byte_ptr[start + (length - 1)], 0);
        }

        // The range must not be empty.
        public void ProbeForWrite(AssemblerRegister64 start, AssemblerRegister64 end, AssemblerRegister64 cursor, AssemblerRegister64 last)
        {
            RequireUserAccess();
            Label probe = Asm.CreateLabel();
            Asm.lea(last, __[end - 1]);
            Asm.mov(cursor, start);
            Asm.Label(ref probe);
            Asm.@lock.or(__byte_ptr[cursor], 0);
            Asm.or(cursor, GuestPageMask);
            Asm.add(cursor, 1);
            Asm.cmp(cursor, last);
            Asm.jbe(probe);
        }

        internal List<GuestSwitchPart> Switches { get; } = new();

        internal List<Label> ServedStops { get; } = new();

        private readonly int _call;
        private Label _switchStart;

        // From here to the end of the switch a stopped processor enters again and goes on, so no exchange before it may count.
        // RBP is the processor record and RDI the shared page of GuestThreadSwitch.
        internal void BeginSwitch()
        {
            _switchStart = Asm.CreateLabel();
            Asm.nop();
            Asm.Label(ref _switchStart);
            Asm.nop();
        }

        // The test for a stop comes after the switch, because a processor that goes on between the test and its jump would not stop.
        internal void EndSwitch()
        {
            EndSwitchWithoutReturn();
            ReturnFromSwitch();
        }

        internal void EndSwitchWithoutReturn() => Switches.Add(new GuestSwitchPart(_switchStart, MarkSwitchEnd()));

        // Where a call that has several switches goes from each of them once it is served. The commit comes before it.
        internal void ReturnFromSwitch()
        {
            Label resume = Asm.CreateLabel();
            GuestThreadSwitch.EmitStop(Asm, ref resume);
            ServedStops.Add(resume);
        }

        // For a call that does not end at its own return.
        internal void CountServed() => GuestSyscallStub.Increment(Asm, _spillAddress, GuestSyscallStub.ServedSlot(_call));

        private Label MarkSwitchEnd()
        {
            Label end = Asm.CreateLabel();
            Asm.Label(ref end);
            Asm.nop();
            return end;
        }

        internal Label? CommitLabel { get; private set; }

        internal bool CommitChecksZero { get; private set; }

        public void LoadAddress(AssemblerRegister64 target, ulong address) => GuestSyscallStub.Lea(Asm, target, address);

        public void Save(int index, AssemblerRegister64 value)
        {
            if ((uint)index >= GuestSyscallStub.SavedSlots)
                throw new InvalidOperationException("A kernel call saves at most " + GuestSyscallStub.SavedSlots + " values.");

            GuestSyscallStub.Store(Asm, _spillAddress, GuestSyscallStub.SavedSlot + index, value);
        }

        // One pair covers several emitters, because stac and clac are slow.
        public void BeginUserAccess()
        {
            if (_userAccess)
                throw new InvalidOperationException("User access is already open.");

            _userAccess = true;
            if (_smap)
                Asm.stac();
        }

        public void EndUserAccess()
        {
            RequireUserAccess();
            _userAccess = false;
            if (_smap)
                Asm.clac();
        }

        internal bool UserAccessOpen => _userAccess;

        private void RequireUserAccess()
        {
            if (!_userAccess)
                throw new InvalidOperationException("User memory is touched only between BeginUserAccess and EndUserAccess.");
        }

        // Before the commit, because a call that is stopped after it returns this. A call that sets nothing returns success.
        internal void SetResult(uint status) => GuestSyscallStub.StoreResult(Asm, _spillAddress, status);

        // Code before the swap must be safe to run again, because an abort hands the whole call to the host. If the code
        // after it is stopped, the host runs the call's finish.
        public void Commit(AssemblerMemoryOperand target, AssemblerRegister64 newValue, Label lost)
        {
            if (CommitLabel != null)
                throw new InvalidOperationException("A kernel call commits once.");

            Asm.@lock.cmpxchg(target, newValue);
            Label commit = Asm.CreateLabel();
            Asm.Label(ref commit);
            Asm.jnz(lost);
            CommitLabel = commit;
            CommitChecksZero = true;
        }

        public void CommitReadOnly()
        {
            if (CommitLabel != null)
                throw new InvalidOperationException("A kernel call commits once.");

            Label commit = Asm.CreateLabel();
            Asm.Label(ref commit);
            CommitLabel = commit;
        }
    }

    internal readonly record struct GuestSwitchPart(Label Start, Label End);

    internal sealed class GuestSyscallStub
    {
        public const int RegisterSlots = 16;
        public const int FrameSlot = RegisterSlots;
        public const int MaxCalls = 64;
        public const int CodeBytes = 0x4000;
        public const uint MaxNumber = 0x2000;

        private const int RaxSlot = 0;
        private const int RcxSlot = 2;
        private const int RdxSlot = 3;
        private const int RspSlot = 6;
        private const int R8Slot = 8;
        private const int R9Slot = 9;
        private const int R10Slot = 10;
        private const int R11Slot = 11;
        private const int FrameRflagsSlot = FrameSlot + 2;
        private const int FrameRspSlot = FrameSlot + 3;
        private const int FrameSlots = 5;
        public const int SavedSlot = FrameSlot + FrameSlots;
        public const int SavedSlots = 6;
        private const int CounterSlot = SavedSlot + SavedSlots;

        // Behind the counters and before the record of GuestThreadSwitch.
        private const int ResultSlot = 247;
        public const int ProcessorNumberSlot = 248;

        private const int FastReturnSlots = 1 << RaxSlot | 1 << RcxSlot | 1 << RdxSlot | 1 << RspSlot | 1 << R8Slot | 1 << R9Slot
            | 1 << R10Slot | 1 << R11Slot;

        private const ulong ZeroFlag = 1UL << 6;
        private const ulong TrapFlag = 1UL << 8;

        private const int FrameEntrySize = sizeof(ulong);

        // Same order as the WHV and KVM general register blocks.
        private static readonly AssemblerRegister64[] SlotRegisters =
            { rax, rbx, rcx, rdx, rsi, rdi, rsp, rbp, r8, r9, r10, r11, r12, r13, r14, r15 };

        private readonly record struct CallLayout(ulong Body, ulong Commit, bool CommitChecksZero, ulong Served, ulong Abort, ulong Decline, ulong End);

        public ulong HaltOffset { get; private set; }
        public ulong ResumeOffset { get; private set; }
        public ulong ReturnOffset { get; private set; }

        private ulong _dispatchOffset;
        private ulong _fastReturnOffset;
        private ulong _commonAbortOffset;
        private CallLayout[] _calls = Array.Empty<CallLayout>();
        private (ulong Start, ulong End)[] _switches = Array.Empty<(ulong, ulong)>();
        private ulong[] _servedStops = Array.Empty<ulong>();
        private ulong _startingOffset;
        private ulong _startingEndOffset;
        private ulong _pickEndOffset;

        public ulong PickResumeOffset { get; private set; } = ulong.MaxValue;

        public bool IsInSwitch(ulong offset)
        {
            foreach ((ulong start, ulong end) in _switches)
            {
                if (offset >= start && offset < end)
                    return true;
            }

            return false;
        }

        // The thread of the processor record has not run yet, and its area is still the whole thread.
        public bool IsStarting(ulong offset) => (offset >= _startingOffset && offset < _startingEndOffset) || (offset >= PickResumeOffset && offset < _pickEndOffset);

        // Behind the hlt that ends a stopped wake.
        public bool IsServedStop(ulong offset) => Array.IndexOf(_servedStops, offset) >= 0;

        private const int CountersPerCall = 3;

        public static unsafe uint ResultOf(IntPtr spill) => ((uint*)spill)[ResultSlot * 2];

        internal static void StoreResult(Assembler a, ulong spillAddress, uint status)
            => a.AddInstruction(Instruction.Create(Code.Mov_rm32_imm32, new MemoryOperand(Register.RIP, (long)SlotAddress(spillAddress, ResultSlot), 8), (int)status));

        public static int ServedSlot(int call) => CounterSlot + call * CountersPerCall;

        public static int AbortedSlot(int call) => CounterSlot + call * CountersPerCall + 1;

        public static int DeclinedSlot(int call) => CounterSlot + call * CountersPerCall + 2;

        public static unsafe void CountOutcome(IntPtr spill, int call, GuestKernelCallState state)
            => ((ulong*)spill)[state switch
            {
                GuestKernelCallState.Committed => ServedSlot(call),
                GuestKernelCallState.Declined => DeclinedSlot(call),
                _ => AbortedSlot(call),
            }]++;

        public ushort EntryOffset(int call) => (ushort)_calls[call].Body;

        // A WOW64 service number carries the thunk index in its high word.
        public static uint TableIndex(uint number, GuestSyscallEntry entry)
            => entry == GuestSyscallEntry.InterruptGate ? number & 0xFFFF : number;

        public static GuestSyscallStub Build(ulong codeAddress, ulong spillAddress, ulong tableAddress,
            IReadOnlyList<GuestKernelCall> calls, ulong userEnd, bool smap, bool alwaysSpill, GuestSyscallEntry entry,
            GuestThreadSwitch? threads, ulong segmentDescriptor, out ArraySegment<byte> code)
        {
            bool gate = entry == GuestSyscallEntry.InterruptGate;
            Assembler a = new Assembler(64);
            Label start = a.CreateLabel();
            Label dispatch = a.CreateLabel();
            Label reload = a.CreateLabel();
            Label halt = a.CreateLabel();
            Label resume = a.CreateLabel();
            Label iret = a.CreateLabel();
            Label fastReturn = a.CreateLabel();
            Label commonAbort = a.CreateLabel();
            Label callsEnd = a.CreateLabel();
            Label pick = a.CreateLabel();
            List<GuestSwitchPart> switches = new();
            List<Label> servedStops = new();
            GuestPickLabels pickLabels = default;

            if (alwaysSpill || calls.Count != 0)
            {
                a.Label(ref start);
                for (int slot = 0; slot < RegisterSlots; slot++)
                    Store(a, spillAddress, slot, SlotRegisters[slot]);

                // A fault inside a kernel call reuses the IST stack, so the gate frame is copied first. The copy goes
                // memory to memory, so a stop here still finds the caller's registers.
                if (gate)
                {
                    for (int item = 0; item < FrameSlots; item++)
                    {
                        a.push(__qword_ptr[rsp + item * FrameEntrySize]);
                        a.AddInstruction(Instruction.Create(Code.Pop_rm64, At(SlotAddress(spillAddress, FrameSlot + item))));
                    }
                }
            }

            if (calls.Count != 0)
            {
                // A set TF goes to the host, because NT raises the single step before the next user instruction.
                a.Label(ref dispatch);
                if (gate)
                {
                    a.AddInstruction(Instruction.Create(Code.Test_rm32_imm32, At(SlotAddress(spillAddress, FrameRflagsSlot)), (int)TrapFlag));
                    a.jnz(halt);
                    a.movzx(r11d, ax);
                }
                else
                {
                    a.test(r11d, (int)TrapFlag);
                    a.jnz(halt);
                    a.mov(r11d, eax);
                }
                a.cmp(r11d, (int)MaxNumber);
                a.jae(reload);
                Lea(a, rcx, tableAddress);
                a.movzx(r11d, __word_ptr[rcx + r11 * 2]);
                a.test(r11d, r11d);
                a.jz(reload);
                a.lea(rcx, __[start]);
                a.add(r11, rcx);
                a.jmp(r11);

                a.Label(ref reload);
                Load(a, spillAddress, RcxSlot, rcx);
                Load(a, spillAddress, R11Slot, r11);
            }

            a.Label(ref halt);
            a.hlt();

            a.Label(ref resume);
            Lea(a, rsp, SlotAddress(spillAddress, FrameSlot));
            LoadSlotsExcept(a, spillAddress, 1 << RspSlot);
            a.Label(ref iret);
            a.iretq();

            Label[] served = new Label[calls.Count];
            Label[] aborts = new Label[calls.Count];
            Label[] declines = new Label[calls.Count];
            Label[] bodies = new Label[calls.Count];
            Label[] commits = new Label[calls.Count];
            bool[] commitChecksZero = new bool[calls.Count];
            if (calls.Count != 0)
            {
                a.Label(ref fastReturn);
                if (gate)
                {
                    // A WOW64 system call changes only EAX.
                    Lea(a, rsp, SlotAddress(spillAddress, FrameSlot));
                    LoadSlotsExcept(a, spillAddress, 1 << RaxSlot | 1 << RspSlot);
                    LoadResult(a, spillAddress);
                    a.iretq();
                }
                else
                {
                    Load(a, spillAddress, RcxSlot, rcx);
                    Store(a, spillAddress, FrameSlot, rcx);
                    Load(a, spillAddress, R11Slot, r11);
                    a.mov(rax, r11);
                    a.and(rax, (int)UserModeFlags.ClampKeep);
                    a.or(rax, (int)UserModeFlags.ClampSet);
                    Store(a, spillAddress, FrameRflagsSlot, rax);
                    a.mov(r8, rsp);
                    Store(a, spillAddress, FrameRspSlot, r8);
                    Lea(a, rsp, SlotAddress(spillAddress, FrameSlot));
                    LoadSlotsExcept(a, spillAddress, FastReturnSlots);
                    a.xor(edx, edx);
                    a.xor(r9d, r9d);
                    a.xor(r10d, r10d);
                    LoadResult(a, spillAddress);
                    a.iretq();
                }

                a.Label(ref commonAbort);
                if (smap)
                    a.clac();
                LoadSlotsExcept(a, spillAddress, 1 << RspSlot);
                a.jmp(halt);

                for (int i = 0; i < calls.Count; i++)
                {
                    served[i] = a.CreateLabel();
                    aborts[i] = a.CreateLabel();
                    declines[i] = a.CreateLabel();
                    bodies[i] = a.CreateLabel();

                    a.Label(ref bodies[i]);
                    StoreResult(a, spillAddress, 0);
                    GuestKernelCallBuilder builder = new GuestKernelCallBuilder(a, i, aborts[i], declines[i], pick, spillAddress, userEnd, smap, entry);
                    if (gate)
                        EmitGateRegisterArguments(a, spillAddress, aborts[i], userEnd, smap);
                    calls[i].Emit(builder);
                    commits[i] = builder.CommitLabel ?? throw new InvalidOperationException($"Kernel call {calls[i].Name} never commits.");
                    commitChecksZero[i] = builder.CommitChecksZero;
                    switches.AddRange(builder.Switches);
                    servedStops.AddRange(builder.ServedStops);
                    if (builder.UserAccessOpen)
                        throw new InvalidOperationException($"Kernel call {calls[i].Name} leaves user access open.");

                    a.Label(ref served[i]);
                    Increment(a, spillAddress, ServedSlot(i));
                    a.jmp(fastReturn);
                    a.Label(ref aborts[i]);
                    Increment(a, spillAddress, AbortedSlot(i));
                    a.jmp(commonAbort);
                    a.Label(ref declines[i]);
                    Increment(a, spillAddress, DeclinedSlot(i));
                    a.jmp(commonAbort);
                }

                a.Label(ref callsEnd);
                a.int3();
                if (threads != null)
                    pickLabels = threads.EmitPick(a, spillAddress, segmentDescriptor, ref pick);
            }

            MemoryStream stream = new MemoryStream();
            AssemblerResult result = a.Assemble(new StreamCodeWriter(stream), codeAddress, BlockEncoderOptions.ReturnNewInstructionOffsets);
            code = new ArraySegment<byte>(stream.GetBuffer(), 0, (int)stream.Length);

            GuestSyscallStub stub = new GuestSyscallStub
            {
                HaltOffset = result.GetLabelRIP(halt) - codeAddress,
                ResumeOffset = result.GetLabelRIP(resume) - codeAddress,
                ReturnOffset = result.GetLabelRIP(iret) - codeAddress,
            };

            if (calls.Count == 0)
                return stub;

            stub._dispatchOffset = result.GetLabelRIP(dispatch) - codeAddress;
            stub._fastReturnOffset = result.GetLabelRIP(fastReturn) - codeAddress;
            stub._commonAbortOffset = result.GetLabelRIP(commonAbort) - codeAddress;
            if (threads != null)
                stub.NoteSwitches(result, codeAddress, switches, servedStops, pick, pickLabels);
            stub._calls = new CallLayout[calls.Count];
            for (int i = 0; i < calls.Count; i++)
            {
                stub._calls[i] = new CallLayout(
                    Body: result.GetLabelRIP(bodies[i]) - codeAddress,
                    Commit: result.GetLabelRIP(commits[i]) - codeAddress,
                    CommitChecksZero: commitChecksZero[i],
                    Served: result.GetLabelRIP(served[i]) - codeAddress,
                    Abort: result.GetLabelRIP(aborts[i]) - codeAddress,
                    Decline: result.GetLabelRIP(declines[i]) - codeAddress,
                    End: (i + 1 < calls.Count ? result.GetLabelRIP(bodies[i + 1]) : result.GetLabelRIP(callsEnd)) - codeAddress);
            }

            return stub;
        }

        private void NoteSwitches(AssemblerResult result, ulong codeAddress, List<GuestSwitchPart> switches, List<Label> servedStops, Label pick, GuestPickLabels labels)
        {
            ulong Offset(Label label) => result.GetLabelRIP(label) - codeAddress;

            _startingOffset = Offset(labels.Starting);
            _startingEndOffset = Offset(labels.StartingEnd);
            _pickEndOffset = Offset(labels.End);
            PickResumeOffset = Offset(labels.Resume);
            List<(ulong, ulong)> parts = new() { (Offset(pick), _pickEndOffset) };
            foreach (GuestSwitchPart part in switches)
                parts.Add((Offset(part.Start), Offset(part.End)));

            _switches = parts.ToArray();
            _servedStops = servedStops.ConvertAll(Offset).ToArray();
        }

        // The call index comes back only while the stub has not counted the outcome itself.
        public GuestKernelCallState Classify(ulong offset, ulong rflags, out int call)
        {
            call = -1;
            if (_calls.Length == 0)
                return GuestKernelCallState.None;

            if (offset >= _dispatchOffset && offset < HaltOffset)
                return GuestKernelCallState.Aborted;

            if (offset >= _fastReturnOffset && offset < _commonAbortOffset)
                return GuestKernelCallState.Committed;

            if (offset >= _commonAbortOffset && offset < _calls[0].Body)
                return GuestKernelCallState.Aborted;

            for (int i = 0; i < _calls.Length; i++)
            {
                ref readonly CallLayout layout = ref _calls[i];
                if (offset < layout.Body || offset >= layout.End)
                    continue;

                if (offset >= layout.Decline)
                {
                    call = offset == layout.Decline ? i : -1;
                    return GuestKernelCallState.Declined;
                }
                if (offset >= layout.Abort)
                {
                    call = offset == layout.Abort ? i : -1;
                    return GuestKernelCallState.Aborted;
                }
                if (offset >= layout.Served)
                {
                    call = offset == layout.Served ? i : -1;
                    return GuestKernelCallState.Committed;
                }

                call = i;

                // A stop between the cmpxchg and its jnz has the result of the swap only in ZF.
                if (offset == layout.Commit)
                    return !layout.CommitChecksZero || (rflags & ZeroFlag) != 0
                        ? GuestKernelCallState.Finishing : GuestKernelCallState.Aborted;

                return offset > layout.Commit ? GuestKernelCallState.Finishing : GuestKernelCallState.Aborted;
            }

            return GuestKernelCallState.None;
        }

        private static void EmitGateRegisterArguments(Assembler a, ulong spillAddress, Label abort, ulong userEnd, bool smap)
        {
            const int RegisterArguments = 4;
            a.AddInstruction(Instruction.Create(Code.Mov_r64_rm64, Register.R11, FrameRspOperand(spillAddress)));
            a.mov(rcx, (long)(userEnd - (ulong)(GuestKernelCallBuilder.GateArgumentsOffset + RegisterArguments * sizeof(uint))));
            a.cmp(r11, rcx);
            a.ja(abort);
            if (smap)
                a.stac();
            a.mov(r10d, __dword_ptr[r11 + GuestKernelCallBuilder.GateArgumentsOffset]);
            a.mov(edx, __dword_ptr[r11 + GuestKernelCallBuilder.GateArgumentsOffset + 4]);
            a.mov(r8d, __dword_ptr[r11 + GuestKernelCallBuilder.GateArgumentsOffset + 8]);
            a.mov(r9d, __dword_ptr[r11 + GuestKernelCallBuilder.GateArgumentsOffset + 12]);
            if (smap)
                a.clac();
        }

        internal static MemoryOperand FrameRspOperand(ulong spillAddress) => At(SlotAddress(spillAddress, FrameRspSlot));

        private static MemoryOperand At(ulong address) => new MemoryOperand(Register.RIP, (long)address, 8);

        private static ulong SlotAddress(ulong spillAddress, int slot) => spillAddress + (ulong)slot * 8;

        internal static void Lea(Assembler a, AssemblerRegister64 register, ulong address)
            => a.AddInstruction(Instruction.Create(Code.Lea_r64_m, register.Value, At(address)));

        private static void Load(Assembler a, ulong spillAddress, int slot, AssemblerRegister64 register)
            => a.AddInstruction(Instruction.Create(Code.Mov_r64_rm64, register.Value, At(SlotAddress(spillAddress, slot))));

        private static void LoadResult(Assembler a, ulong spillAddress)
            => a.AddInstruction(Instruction.Create(Code.Mov_r32_rm32, Register.EAX, At(SlotAddress(spillAddress, ResultSlot))));

        internal static void Store(Assembler a, ulong spillAddress, int slot, AssemblerRegister64 register)
            => a.AddInstruction(Instruction.Create(Code.Mov_rm64_r64, At(SlotAddress(spillAddress, slot)), register.Value));

        internal static void Increment(Assembler a, ulong spillAddress, int slot)
            => a.AddInstruction(Instruction.Create(Code.Inc_rm64, At(SlotAddress(spillAddress, slot))));

        internal static void LoadSlots(Assembler a, AssemblerRegister64 block, int skippedSlots)
        {
            for (int slot = 0; slot < RegisterSlots; slot++)
            {
                if ((skippedSlots & (1 << slot)) == 0)
                    a.mov(SlotRegisters[slot], __qword_ptr[block + slot * 8]);
            }
        }

        private static void LoadSlotsExcept(Assembler a, ulong spillAddress, int skippedSlots)
        {
            for (int slot = 0; slot < RegisterSlots; slot++)
            {
                if ((skippedSlots & (1 << slot)) == 0)
                    Load(a, spillAddress, slot, SlotRegisters[slot]);
            }
        }
    }

    internal interface IGuestKernelBackend : IGuestPagingBackend
    {
        bool DisposedCheck();

        bool TryAllocateKernelRange(ulong size, bool writable, out ulong address, out IntPtr host);

        bool MapKernelView(IntPtr host, ulong address, ulong size);

        bool UnmapKernelView(ulong address, ulong size);

        // A 2 MB page of a kernel view, read-only and not executable.
        bool MapKernelLargePage(ulong address);
    }

    internal sealed class GuestKernelHost : IGuestKernel
    {
        private const ulong PageSize = 0x1000;
        private const ulong PageMask = PageSize - 1;
        private const ulong ViewWindowOffset = InternalPages.ViewWindowOffset;
        private const ulong ViewChunk = 2UL << 20;

        // 32 GB covers the largest MemoryBudget view budget and ends below the 512 GB of a 39-bit physical address.
        private const int ViewChunks = 16384;

        // SegmentDescriptor is the FS descriptor of the processor's own table, for a guest whose FS base comes from there.
        private readonly record struct StubPages(ulong Code, IntPtr CodeHost, ulong Spill, IntPtr SpillHost, ulong SegmentDescriptor);

        private readonly IGuestKernelBackend _backend;
        private readonly GuestEntryGate _gate;
        private readonly ulong _guestEnd;
        private readonly ushort _userCodeSelector;
        private readonly ushort _userDataSelector;
        private readonly bool _smap;
        private readonly bool _alwaysSpill;
        private readonly GuestSyscallEntry _entry;
        private readonly List<GuestKernelCall> _calls = new();
        private bool[] _viewChunksUsed;
        private readonly Dictionary<ulong, ulong> _views = new();
        private StubPages[] _stubs = Array.Empty<StubPages>();
        private ulong _tableAddress;
        private IntPtr _tableHost;
        private GuestSyscallStub _layout;
        private bool _sealed;
        private bool _enabled = true;
        private GuestThreadSwitch? _threads;

        public GuestKernelHost(IGuestKernelBackend backend, GuestEntryGate gate, ulong guestEnd, ushort userCodeSelector, ushort userDataSelector,
            bool smap, bool alwaysSpill, GuestSyscallEntry entry = GuestSyscallEntry.Syscall)
        {
            _backend = backend;
            _gate = gate;
            _guestEnd = guestEnd;
            _userCodeSelector = userCodeSelector;
            _userDataSelector = userDataSelector;
            _smap = smap;
            _alwaysSpill = alwaysSpill;
            _entry = entry;
        }

        public GuestSyscallStub Layout => Volatile.Read(ref _layout);

        public void AddProcessor(ulong code, IntPtr codeHost, ulong spill, IntPtr spillHost, ulong segmentDescriptor = 0)
        {
            StubPages stub = new StubPages(code, codeHost, spill, spillHost, segmentDescriptor);
            WriteStub(stub);
            Volatile.Write(ref _stubs, [.. _stubs, stub]);
        }

        // Every guest run calls this, so the flag is written only once to keep its cache line shared.
        public void Seal()
        {
            if (!Volatile.Read(ref _sealed))
                Volatile.Write(ref _sealed, true);
        }

        public bool RegisterSyscall(uint number, string name, Action<GuestKernelCallBuilder> emit, GuestKernelFinish finish)
        {
            number = GuestSyscallStub.TableIndex(number, _entry);
            if (_backend.DisposedCheck() || Volatile.Read(ref _sealed) || emit == null || number >= GuestSyscallStub.MaxNumber
                || _calls.Count >= GuestSyscallStub.MaxCalls || IsCallNumber(number))
                return false;

            if (_tableAddress == 0
                && !_backend.TryAllocateKernelRange(GuestSyscallStub.MaxNumber * sizeof(ushort), false, out _tableAddress, out _tableHost))
                return false;

            _calls.Add(new GuestKernelCall { Number = number, Name = name, Emit = emit, Finish = finish });
            try
            {
                foreach (StubPages stub in _stubs)
                    WriteStub(stub);
            }
            catch (InvalidOperationException ex)
            {
                _calls.RemoveAt(_calls.Count - 1);
                Utils.LogError($"[GuestKernel] Kernel call {name} does not fit the syscall stub: {ex.Message}");
                return false;
            }

            WriteTable();
            return true;
        }

        private bool IsCallNumber(uint number)
        {
            for (int i = 0; i < _calls.Count; i++)
            {
                if (_calls[i].Number == number)
                    return true;
            }

            return false;
        }

        GuestThreadSwitch? IGuestKernel.ThreadSwitch => _threads;

        GuestThreadSwitch? IGuestKernel.TryCreateThreadSwitch(IGuestThreadHost host, int places, ulong cyclesPerSecond)
        {
            if (_threads == null && _backend is IGuestSwitchBackend backend && backend.CanSwitchThreads && !Volatile.Read(ref _sealed))
                _threads = GuestThreadSwitch.TryCreate(this, backend, host, _entry, _userCodeSelector, _userDataSelector, backend.UserSegmentSelector, places, cyclesPerSecond);
            return _threads;
        }

        public GuestRunEnd SettleRun(GuestProcessor processor, ulong rip, bool ring0, bool halted, bool stopped, bool stopDue)
            => _threads == null ? GuestRunEnd.Ordinary : _threads.Settle(processor, rip - processor.SyscallStubGpa, ring0, halted, stopped, stopDue);

        public GuestRunEnd LeavePick(GuestProcessor processor) => _threads!.LeavePick(processor);

        public void LimitUntakenWakes(ProcessorPool pool, SliceDeadlines deadlines)
        {
            if (_threads is not { On: true } threads)
                return;

            foreach (GuestProcessor processor in pool.Snapshot)
            {
                if (threads.TakeUntakenWake(processor))
                    deadlines.TryLimit(processor, 0);
            }
        }

        public IEnumerable<IntPtr> SpillPages()
        {
            foreach (StubPages stub in Volatile.Read(ref _stubs))
                yield return stub.SpillHost;
        }

        // Aborted means the host runs the syscall from the spilled registers, Committed that it only returns to user mode.
        public unsafe GuestKernelCallState Settle(IntPtr spill, ulong offset, ulong rflags)
        {
            GuestKernelCallState state = Layout.Classify(offset, rflags, out int call);
            if (state == GuestKernelCallState.Finishing)
            {
                _calls[call].Finish?.Invoke(new ReadOnlySpan<ulong>((ulong*)spill + GuestSyscallStub.SavedSlot, GuestSyscallStub.SavedSlots));
                state = GuestKernelCallState.Committed;
            }

            if (call >= 0)
                GuestSyscallStub.CountOutcome(spill, call, state);
            return state;
        }

        // Every processor's stub has the same layout, so the last build serves all of them.
        private unsafe void WriteStub(StubPages stub)
        {
            GuestSyscallStub layout = GuestSyscallStub.Build(stub.Code, stub.Spill, _tableAddress, _calls, _guestEnd, _smap,
                _alwaysSpill, _entry, _threads, stub.SegmentDescriptor, out ArraySegment<byte> code);
            if (code.Count > GuestSyscallStub.CodeBytes)
                throw new InvalidOperationException($"{code.Count} bytes are more than the {GuestSyscallStub.CodeBytes} of a syscall stub.");

            code.AsSpan().CopyTo(new Span<byte>((void*)stub.CodeHost, code.Count));
            Volatile.Write(ref _layout, layout);

            // Only a stub that spills returns through this frame, so other spill pages stay demand-zero.
            if (_alwaysSpill || _calls.Count != 0)
            {
                ulong* frame = (ulong*)stub.SpillHost + GuestSyscallStub.FrameSlot;
                frame[1] = _userCodeSelector;
                frame[4] = _userDataSelector;
            }
        }

        public bool Enabled
        {
            get => _enabled;
            set
            {
                if (_enabled == value)
                    return;

                _enabled = value;
                WriteTable();
            }
        }

        private unsafe void WriteTable()
        {
            ushort* table = (ushort*)_tableHost;
            for (int i = 0; i < _calls.Count; i++)
                table[_calls[i].Number] = _enabled ? Layout.EntryOffset(i) : (ushort)0;
        }

        public bool TryAllocateMemory(ulong size, out ulong address, out IntPtr host, bool readOnly = false)
        {
            address = 0;
            host = IntPtr.Zero;
            if (_backend.DisposedCheck() || size == 0)
                return false;

            return _backend.TryAllocateKernelRange(size, !readOnly, out address, out host);
        }

        public bool TryMapView(IntPtr host, ulong size, out ulong address)
        {
            address = 0;
            if (_backend.DisposedCheck() || host == IntPtr.Zero || size == 0 || ((ulong)host.ToInt64() & PageMask) != 0)
                return false;

            ulong mapSize = (size + PageMask) & ~PageMask;
            int chunks = ChunkCount(mapSize);
            if (chunks > ViewChunks || !TryReserveChunks(chunks, out int first))
                return false;

            // The host memory is mapped last, so no failure here leaves it mapped.
            ulong view = InternalPages.AddressBase + ViewWindowOffset + (ulong)first * ViewChunk;
            int mapped = 0;
            while (mapped < chunks && TryMapChunk(view + (ulong)mapped * ViewChunk))
                mapped++;

            if (mapped == chunks && _backend.MapKernelView(host, view, mapSize))
            {
                _views[view] = mapSize;
                address = view;
                return true;
            }

            Array.Clear(_viewChunksUsed, first, chunks);
            return false;
        }

        public void UnmapViews(ReadOnlySpan<ulong> addresses, Span<bool> unmapped)
        {
            unmapped.Fill(true);
            if (_backend.DisposedCheck() || addresses.IsEmpty)
                return;

            _gate.EvictProcessors();
            for (int i = 0; i < addresses.Length; i++)
            {
                if (!_views.TryGetValue(addresses[i], out ulong mapSize))
                    continue;

                if (!_backend.UnmapKernelView(addresses[i], mapSize))
                {
                    unmapped[i] = false;
                    continue;
                }

                _views.Remove(addresses[i]);
                Array.Clear(_viewChunksUsed, ChunkIndex(addresses[i]), ChunkCount(mapSize));
            }
        }

        public void EvictProcessors()
        {
            if (!_backend.DisposedCheck())
                _gate.EvictProcessors();
        }

        public unsafe IReadOnlyList<GuestKernelCallStats> Stats
        {
            get
            {
                StubPages[] stubs = Volatile.Read(ref _stubs);
                GuestKernelCallStats[] stats = new GuestKernelCallStats[_calls.Count];
                for (int call = 0; call < stats.Length; call++)
                {
                    ulong served = 0, aborted = 0, declined = 0;
                    for (int i = 0; i < stubs.Length; i++)
                    {
                        ulong* spill = (ulong*)stubs[i].SpillHost;
                        served += Volatile.Read(ref spill[GuestSyscallStub.ServedSlot(call)]);
                        aborted += Volatile.Read(ref spill[GuestSyscallStub.AbortedSlot(call)]);
                        declined += Volatile.Read(ref spill[GuestSyscallStub.DeclinedSlot(call)]);
                    }

                    stats[call] = new GuestKernelCallStats(_calls[call].Name, served, aborted, declined);
                }

                return stats;
            }
        }

        private static int ChunkCount(ulong mapSize) => (int)((mapSize + ViewChunk - 1) / ViewChunk);

        private int ChunkIndex(ulong view) => (int)((view - InternalPages.AddressBase - ViewWindowOffset) / ViewChunk);

        private bool TryReserveChunks(int count, out int first)
        {
            bool[] used = _viewChunksUsed ??= new bool[ViewChunks];
            int run = 0;
            for (int i = 0; i < ViewChunks; i++)
            {
                if (used[i])
                {
                    run = 0;
                    continue;
                }

                if (++run < count)
                    continue;

                first = i - count + 1;
                Array.Fill(used, true, first, count);
                return true;
            }

            first = 0;
            return false;
        }

        // The view can end inside the 2 MB page, and kernel calls never read past its length.
        private bool TryMapChunk(ulong address) => _backend.MapKernelLargePage(address);
    }

    public interface IEmulationBackend : IDisposable
    {
        Arch Arch { get; }
        Mode Mode { get; }
        bool Disposed { get; }
        bool NoHooks { get; set; }

        BackendError GetLastError();

        /// <summary>
        /// Highest guest address the backend can map. Hypervisor backends are bound by the partition's
        /// guest physical address space, which is narrower than the guest's own address space.
        /// </summary>
        ulong MaxMappableAddress { get; }

        /// <summary>
        /// True when RDTSC reads the emulator's clock, through the instruction hook or a counter the backend
        /// computes from that clock. A backend that runs the instruction on the real CPU returns the host TSC.
        /// </summary>
        bool TimestampCounterIsEmulated { get; }

        CpuIdSource CpuIdSource { get; }

        bool ConfigureCpuIdTable(ReadOnlySpan<CpuIdLeaf> leaves) => false;

        /// <summary>
        /// Rate of the counter RDTSC reads when the backend runs it on the real CPU, or zero when the
        /// counter is emulated or the rate is unknown.
        /// </summary>
        ulong TimestampCounterFrequency => 0;

        bool TryReadTimestampCounter(out ulong value)
        {
            value = 0;
            return false;
        }

        bool MapMemory(ulong address, ulong size, MemoryProtection protection);

        /// <summary>
        /// Maps memory that is already backed by <paramref name="hostPointer"/>, so the same host pages are
        /// visible at more than one guest address.
        /// </summary>
        bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, IntPtr hostPointer);

        /// <summary>
        /// The storage lives until <see cref="ReleaseSharedStorage"/> is called and the last mapping is gone.
        /// </summary>
        IntPtr AllocateSharedStorage(ulong size);

        /// <summary>
        /// Uses host memory the caller mapped as shared storage. The backend disposes <paramref name="owner"/>
        /// where it would free the memory. On failure the caller keeps the memory.
        /// </summary>
        IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner);

        // The file lets a window-based backend map the adopted storage directly.
        IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file, ulong fileOffset)
            => AdoptSharedStorage(hostPointer, size, owner);

        /// <summary>
        /// True when memory adopted through <see cref="AdoptSharedStorage"/> does not reach the backend's fast path, so
        /// its own memory is faster for guest pages that could be either.
        /// </summary>
        bool AdoptedStorageMissesFastPath => false;

        /// <summary>
        /// True when storage adopted with its file can back guest pages that translated code reaches directly, so a
        /// host allocation made as a mappable file can replace a copy or a mirror.
        /// </summary>
        bool ViewsAdoptedFiles => false;

        /// <summary>
        /// Adopts storage with its file only when the fast path can show the file. Zero leaves <paramref name="owner"/>
        /// with the caller.
        /// </summary>
        IntPtr AdoptViewableStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file) => IntPtr.Zero;

        // The storage can have one guest address only.
        IntPtr AdoptCopyOnWriteStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file, ulong fileOffset)
            => AdoptSharedStorage(hostPointer, size, owner);

        void ReleaseSharedStorage(IntPtr storage);

        bool UnmapMemory(ulong address, ulong size);
        bool SetMemoryProtection(ulong address, ulong size, MemoryProtection protection);

        /// <summary>
        /// Records guest and host writes to the mapped pages of the range. The first access of a new page counts
        /// as a write when its protection allows writes. Watching a page again keeps its record, unmapping ends it.
        /// </summary>
        bool WatchWrites(ulong address, ulong size, MemoryProtection protection) => false;

        /// <summary>
        /// Sets bit i of <paramref name="written"/> when page i is watched and written since its watch or reset,
        /// and clears the other bits.
        /// </summary>
        bool QueryWrites(ulong address, ulong pageCount, Span<ulong> written) => false;

        /// <summary>
        /// Marks the pages whose bit is set in <paramref name="pages"/> as not written. Later writes on any
        /// processor are recorded.
        /// </summary>
        bool ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages) => false;

        /// <summary>
        /// Discards any cached translation of the range. Only a translating backend has work to do here.
        /// </summary>
        bool InvalidateCodeRange(ulong address, ulong size) => true;

        bool WantsOrderedPlaces => false;

        // Offsets from the image base, with the places sorted. The backend forgets a page once the guest can write to it.
        bool SetOrderedPlaces(ulong imageBase, ReadOnlySpan<OrderedRange> ranges, ReadOnlySpan<uint> places) => false;

        bool MapMmio(ulong address, ulong size, MmioReadCallback read, MmioWriteCallback write) => false;

        /// <summary>
        /// The pointer stays valid while the caller holds the mapping lock, or, on a worker, until it next enters the guest
        /// or a quiescent wait. A worker that runs deferred frees counts itself among the workers they wait for.
        /// </summary>
        IntPtr GetHostPointer(ulong address, ulong size) => IntPtr.Zero;

        // False leaves the range unchanged. The token identifies this mirror for later calls.
        bool MirrorHostMemory(ulong address, ulong size, IntPtr hostPointer, MemoryProtection protection, out ulong token)
        {
            token = 0;
            return false;
        }

        // False lets the caller fall back to copying.
        bool FlushMirror(ulong address, ulong token, bool keepWritable = false) => false;

        // The guest refreshes each page on its next access.
        bool InvalidateMirror(ulong address, ulong token) => false;

        // The caller may release the host pointer after this returns.
        bool UnmirrorHostMemory(ulong address, ulong token) => false;

        IntPtr PinBacking(IntPtr hostPointer, ulong size) => IntPtr.Zero;

        void UnpinBacking(IntPtr pin) { }
        bool WriteMemory(ulong address, byte[] value, uint length = 0);
        bool WriteMemory(ulong address, byte[] value, int offset, int length);
        bool WriteMemory(ulong address, ReadOnlySpan<byte> value, uint length = 0);
        bool WriteMemory(ulong address, ulong value, uint length = 0);
        bool WriteMemory(ulong address, uint value, uint length = 0);
        bool WriteMemory(ulong address, int value, uint length = 0);
        bool WriteMemory(ulong address, ushort value, uint length = 0);
        bool WriteMemory(ulong address, string value, Encoding encoding);
        bool WriteMemoryByte(ulong address, byte value, uint length = 0);

        byte[] ReadMemory(ulong address, ulong length);
        byte[] ReadMemory(ulong address, uint length);
        bool ReadMemory(ulong address, Span<byte> value, uint length = 0);
        ulong ReadMemoryULong(ulong address);
        uint ReadMemoryUInt(ulong address);
        ushort ReadMemoryUShort(ulong address);
        string ReadMemoryString(ulong address, int length, Encoding encoding);

        bool WriteRegister(Registers register, ulong value);
        bool WriteRegister(int register, ulong value);
        bool WriteRegister32(Registers register, uint value);
        bool WriteRegister32(int register, uint value);

        // NT gives each processor its own GDT.
        bool WriteGdtr(int Processor, ulong Base, uint Limit);
        bool WriteRegisterByte(Registers register, byte value);
        bool WriteRegisterByte(int register, byte value);
        bool WriteRegisterByte(Registers register, byte[] value);

        ulong ReadRegister(Registers register);
        ulong ReadRegister(int register);
        uint ReadRegister32(Registers register);
        uint ReadRegister32(int register);
        byte ReadRegisterByte(Registers register);
        byte ReadRegisterByte(int register);

        bool ReadRegisterBatch(int[] registers, ulong[] values, int count)
        {
            if (!RegisterBatch.IsValid(registers, values, count))
                return false;

            for (int i = 0; i < count; i++)
                values[i] = ReadRegister(registers[i]);
            return true;
        }

        bool ReadXmmRegisters(ulong[] values) => false;

        bool WriteXmmRegisters(ulong[] values) => false;

        bool SupportsAvx => false;

        bool ReadVectorState(ulong[] xmm, ulong[] ymmHigh)
        {
            if (ymmHigh != null) System.Array.Clear(ymmHigh);
            return ReadXmmRegisters(xmm);
        }

        bool WriteVectorState(ulong[] xmm, ulong[] ymmHigh) => WriteXmmRegisters(xmm);

        bool ReadX87State(ulong[] registers, ref ulong statusWord, ref ulong tagWord) => false;

        bool WriteX87State(ulong[] registers, ulong statusWord, ulong tagWord) => false;

        /// <summary>
        /// True when the backend can keep a guest thread's register file resident in its own processor,
        /// so switching to that thread transfers no state.
        /// </summary>
        bool SupportsThreadResidency => false;

        int ProcessorLimit => 1;

        bool TryBindThread(uint threadId) => false;

        void UnbindThread(uint threadId)
        {
        }

        bool IsThreadResident(uint threadId) => false;

        void SelectThread(uint threadId)
        {
        }

        // The index of the calling thread's processor, when the backend can say what RDTSCP gives the guest there.
        int? ProcessorIndex => null;

        void SetProcessorNumber(int own, int number)
        {
        }

        /// <summary>
        /// Shortens the running slice so it ends within <paramref name="microseconds"/>. False when the
        /// backend has no bounded slice to shorten, in which case the caller has to stop the slice itself.
        /// </summary>
        bool TryLimitSlice(int microseconds) => false;

        void UseHost(IBackendHost host)
        {
        }

        /// <summary>Ends the slice of the thread's processor, not the thread.</summary>
        void StopThread(uint threadId)
        {
        }

        // Without residency each scheduler worker runs one processor, and this makes it the calling thread's own.
        void SelectWorker(int worker)
        {
        }

        // Without residency: ends the run in progress on the worker's processor.
        void StopWorkerProcessor(int worker)
        {
        }

        void StopAllProcessors()
        {
        }

        /// <summary>Returns once every processor that was in the guest has left it. Any may enter again at once.</summary>
        void EvictProcessors()
        {
        }

        ProcessorHold HoldProcessorsOutOfGuest() => default;

        bool HasDeferredFrees => false;

        /// <summary>
        /// The caller holds no pointer into guest memory. True while the caller must wait again: what stays deferred
        /// is over its budget, or blocks new runs. Never waits.
        /// </summary>
        bool CompleteDeferredFrees(bool all) => false;

        // True on a thread whose processor is inside its run, as in a hook of a backend whose run contains its hooks.
        bool IsInsideRun => false;

        IGuestKernel GuestKernel => null;

        /// <summary>
        /// Answers RDTSC inside the backend from the emulator's clock. False when the backend has no such path.
        /// </summary>
        bool ConfigureEmulatedTimestampCounter(long hostStart, long hostFrequency, long qpcFrequency, ulong tscPerQpc, long skewCounts) => false;

        bool WriteRegisterBatch(int[] registers, ulong[] values, int count)
        {
            if (!RegisterBatch.IsValid(registers, values, count))
                return false;

            for (int i = 0; i < count; i++)
                WriteRegister(registers[i], values[i]);
            return true;
        }

        // Returns the RFLAGS that R11 takes, so the exit path reads it once.
        ulong SetSyscallReturnRegisters(ulong ReturnRip)
        {
            ulong Flags = ReadRegister(Registers.UC_X86_REG_RFLAGS);
            WriteRegister(Registers.UC_X86_REG_RCX, ReturnRip);
            WriteRegister(Registers.UC_X86_REG_R11, Flags);
            WriteRegister(Registers.UC_X86_REG_R8, ReadRegister(Registers.UC_X86_REG_RSP));
            WriteRegister(Registers.UC_X86_REG_RDX, 0UL);
            WriteRegister(Registers.UC_X86_REG_R9, 0UL);
            WriteRegister(Registers.UC_X86_REG_R10, 0UL);
            return Flags;
        }

        CPUFlags GetCPUFlags();
        bool SetCPUFlags(CPUFlags flags);

        bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0);
        bool StopEmulation();

        IntPtr AddMemoryHook(ulong begin, ulong end, BackendHookType hookType, MemoryHookCallback callback);
        IntPtr AddCodeHook(ulong begin, ulong end, CodeHookCallback callback);
        IntPtr AddInterruptHook(InterruptHookCallback callback);

        uint InterruptErrorCode => 0;

        bool UmipEnabled => false;

        /// <summary>All gates start closed, and int n through a closed gate raises #GP.</summary>
        void SetUserInterruptGates(Func<uint, bool> raisableFromUserMode)
        {
        }

        IntPtr AddInstructionHook(BackendInstructionHook instruction, InstructionHookCallback callback);
        IntPtr AddInstructionBoolHook(BackendInstructionHook instruction, InstructionBoolHookCallback callback);
        bool RemoveHook(IntPtr hook);
        bool RemoveHooks();

        bool IsRangeMapped(ulong address, ulong size);

        // Every page present with the access, read from the page records with no lock. A trapped page counts, since a
        // host copy into it is the same write either way. False when unsure.
        bool IsRangeAccessible(ulong address, ulong size, bool write);

        /// <summary>
        /// Reuse translated guest code from a previous run. Called once execution is about
        /// to begin, because a backend that verifies restored code against guest memory
        /// needs the image mapped first. Backends that do not translate do nothing.
        /// </summary>
        void RestoreCodeCache();

        /// <summary>
        /// Cheap periodic upkeep of translated code, such as the restored blocks still pending
        /// after <see cref="RestoreCodeCache"/>. Called from the scheduler on worker 0 between
        /// its runs while the guest runs.
        /// </summary>
        void MaintainCodeCache();

        /// <summary>
        /// Persist translated guest code. Called with the guest stopped.
        /// </summary>
        void PersistCodeCache();

        /// <summary>
        /// Log the backend's counters that their own switches turned on. Called once with the guest stopped.
        /// </summary>
        void ReportStats() { }
    }
}
