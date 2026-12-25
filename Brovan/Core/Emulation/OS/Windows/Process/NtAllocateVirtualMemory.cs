using System;
using System.Buffers.Binary;
using System.Numerics;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAllocateVirtualMemory : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) =>
            Instance.WinHelper.ResolveAddressSpaceCall(Instance.WinHelper.GetArg(0), AccessMask.ProcessVMOperation);

        private const ulong PageSize = 0x1000;
        internal const uint MemCommit = 0x00001000;
        internal const uint MemReserve = 0x00002000;
        private const uint MemReplacePlaceholder = 0x00004000;
        private const uint MemReservePlaceholder = 0x00040000;
        private const uint MemReset = 0x00080000;
        private const uint MemTopDown = 0x00100000;
        private const uint MemWriteWatch = 0x00200000;
        private const uint MemResetUndo = 0x01000000;
        private const uint PageNoAccess = 0x01;
        private const uint PageWriteCopy = 0x08;
        private const uint PageExecuteWriteCopy = WinSysHelper.PAGE_EXECUTE_WRITECOPY;
        private const int MaxClearedAddressBits = 53;

        // MEM_COMMIT, MEM_RESERVE, MEM_REPLACE_PLACEHOLDER, MEM_RESERVE_PLACEHOLDER, MEM_RESET, MEM_TOP_DOWN,
        // MEM_WRITE_WATCH, MEM_PHYSICAL, MEM_ROTATE, MEM_RESET_UNDO and MEM_LARGE_PAGES.
        private const uint KnownAllocationTypes = 0x21FC4000 | MemCommit | MemReserve;

        // MEM_PHYSICAL, MEM_ROTATE.
        private const uint UnsupportedAllocationTypes = 0x00400000 | 0x00800000;
        private const uint MemLargePages = 0x20000000;

        internal const ulong LowSearchStart = 0x00100000UL;

        internal struct AddressRequirements
        {
            public ulong Lowest;
            public ulong Highest;
            public ulong Alignment;

            public static AddressRequirements None => new AddressRequirements { Highest = ulong.MaxValue };

            public bool Limited => Lowest != 0 || Highest != ulong.MaxValue || Alignment > WinSysHelper.AllocationGranularity;
        }

        private static NTSTATUS ApplyResetState(BinaryEmulator Instance, ulong BaseAddress, ulong RegionSize, bool Reset)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            ulong End = BaseAddress + RegionSize;
            if (((BaseAddress | RegionSize) & (PageSize - 1)) != 0 || End < BaseAddress)
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            NTSTATUS Status = Instance.CheckSecuredRange(BaseAddress, RegionSize, NTSTATUS.STATUS_SECTION_PROTECTION);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.TryFindMemoryRegion(BaseAddress, out MemoryRegion Region))
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            ulong AllocationBase = Region.AllocationBase;
            bool WriteWatch = Region.IsWriteWatch;
            bool AllCommitted = true;
            for (ulong Current = BaseAddress; Current < End; Current = Region.BaseAddress + Region.Size)
            {
                if (!Instance.TryFindMemoryRegion(Current, out Region) || Region.IsPlaceholder || Region.AllocationBase != AllocationBase)
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                AllCommitted &= Region.IsCommitted;
            }

            if ((Region.Flags & AllocationType.Image) != 0 ||
                (Instance.WinHelper.TryFindSectionView(BaseAddress, out WinSection Section, out _) && !string.IsNullOrEmpty(Section.Path)))
                return NTSTATUS.STATUS_USER_MAPPED_FILE;

            // NT: a reset passes over pages that are only reserved.
            if (!Reset)
                return AllCommitted ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_PTE_CHANGED;

            // NT: MEM_RESET also resets write watch.
            return !WriteWatch || Instance.ResetWrittenPages(BaseAddress, End) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_UNSUCCESSFUL;
        }

        // NT: ZeroBits below 32 counts top bits cleared from a 32-bit address, from 32 on it is an address mask.
        internal static bool TryGetZeroBitsLimit(ulong ZeroBits, out ulong Highest)
        {
            Highest = ulong.MaxValue;
            if (ZeroBits == 0)
                return true;

            int Cleared = ZeroBits < 32 ? (int)ZeroBits + 32 : BitOperations.LeadingZeroCount(ZeroBits);
            if (Cleared > MaxClearedAddressBits)
                return false;

            Highest = ulong.MaxValue >> Cleared;
            return true;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            ulong BaseAddressPtr = Instance.WinHelper.GetArg(1);
            ulong ZeroBits = Instance.WinHelper.GetArg(2);
            ulong RegionSizePtr = Instance.WinHelper.GetArg(3);
            uint AllocationType = (uint)Instance.WinHelper.GetArg(4);
            uint Protect = (uint)Instance.WinHelper.GetArg(5);

            return AllocateCommon(Instance, ProcessHandle, BaseAddressPtr, RegionSizePtr, AllocationType, Protect, ZeroBits, AddressRequirements.None, (uint)Instance.WinHelper.PointerSize, false);
        }

        // NT: placeholders need MEM_RESERVE. A new one is bare PAGE_NOACCESS.
        private static bool IsValidPlaceholderRequest(uint AllocationType, uint Protect)
        {
            if ((AllocationType & (MemReservePlaceholder | MemReplacePlaceholder)) == 0)
                return true;

            if ((AllocationType & MemReserve) == 0)
                return false;

            if ((AllocationType & MemReservePlaceholder) != 0)
                return (AllocationType & ~(MemReserve | MemReservePlaceholder | MemTopDown)) == 0 && Protect == PageNoAccess;

            return true;
        }

        // NT: the order of the checks decides the returned status.
        internal static NTSTATUS AllocateCommon(BinaryEmulator Instance, ulong ProcessHandle, ulong BaseAddressPtr, ulong RegionSizePtr, uint AllocationType, uint Protect, ulong ZeroBits, AddressRequirements Requirements, uint OutputWidth, bool Extended)
        {
            if (!Instance.IsAccessible(BaseAddressPtr, OutputWidth, true) || !Instance.IsAccessible(RegionSizePtr, OutputWidth, true))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Extended && (AllocationType & (MemReservePlaceholder | MemReplacePlaceholder)) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong BaseAddress = Instance.WinHelper.ReadPointer(BaseAddressPtr, OutputWidth);
            ulong RegionSize = Instance.WinHelper.ReadPointer(RegionSizePtr, OutputWidth);

            NTSTATUS Status = Instance.WinHelper.TakeOrResolveProcess(ProcessHandle, AccessMask.ProcessVMOperation, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // NT: the WOW64 thunk adds MEM_RESERVE to a commit at address zero.
            if (OutputWidth < 8 && BaseAddress == 0 && (AllocationType & MemCommit) != 0)
                AllocationType |= MemReserve;

            if (!IsValidRequest(Instance, AllocationType, Protect, BaseAddress, RegionSize, ZeroBits, ref Requirements))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Protect == 0)
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            // Needs SeLockMemoryPrivilege.
            if ((AllocationType & MemLargePages) != 0)
                return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

            if ((AllocationType & UnsupportedAllocationTypes) != 0)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            if (!Instance.WinHelper.IsOwnProcess(Process))
            {
                // NT: a 32-bit caller gets memory it can address, whatever the target's width.
                if (OutputWidth < 8)
                    Requirements.Highest = Math.Min(Requirements.Highest, Instance.MaxAddress);

                return AllocateRemote(Instance, Process, BaseAddressPtr, RegionSizePtr, BaseAddress, RegionSize, AllocationType, Protect, Requirements, OutputWidth);
            }

            bool Reset = (AllocationType & MemReset) != 0;
            bool ResetUndo = (AllocationType & MemResetUndo) != 0;
            if (Reset || ResetUndo)
            {
                Status = ApplyResetState(Instance, BaseAddress, RegionSize, Reset);
                return Status != NTSTATUS.STATUS_SUCCESS ? Status : WriteOutputs(Instance, BaseAddressPtr, RegionSizePtr, BaseAddress, RegionSize, OutputWidth);
            }

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtAllocateVirtualMemory (BaseAddress: 0x{BaseAddress:X}, RegionSize: {RegionSize}, Type: 0x{AllocationType:X})", LogFlags.Syscall);

            Status = Allocate(Instance, ref BaseAddress, ref RegionSize, AllocationType, Protect, Requirements);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return WriteOutputs(Instance, BaseAddressPtr, RegionSizePtr, BaseAddress, RegionSize, OutputWidth);
        }

        // NT: MiAllocateVirtualMemoryPrepare.
        private static bool IsValidRequest(BinaryEmulator Instance, uint AllocationType, uint Protect, ulong BaseAddress, ulong RegionSize, ulong ZeroBits, ref AddressRequirements Requirements)
        {
            if (AllocationType == 0 || (AllocationType & ~KnownAllocationTypes) != 0)
                return false;

            bool Reset = (AllocationType & MemReset) != 0;
            bool ResetUndo = (AllocationType & MemResetUndo) != 0;
            if (!Reset && !ResetUndo && (AllocationType & (MemCommit | MemReserve)) == 0)
                return false;

            if ((Reset && ResetUndo) || (Reset && AllocationType != MemReset) || (ResetUndo && AllocationType != MemResetUndo))
                return false;

            if (!IsValidPlaceholderRequest(AllocationType, Protect))
                return false;

            if ((AllocationType & MemWriteWatch) != 0 && (AllocationType & MemReserve) == 0)
                return false;

            bool NewAllocation = (AllocationType & MemReserve) != 0 || ((AllocationType & MemCommit) != 0 && BaseAddress == 0);
            bool HasRequirements = Requirements.Lowest != 0 || Requirements.Highest != ulong.MaxValue || Requirements.Alignment != 0;
            if (HasRequirements && (!NewAllocation || BaseAddress != 0))
                return false;

            if (!TryGetZeroBitsLimit(ZeroBits, out ulong ZeroBitsHighest))
                return false;

            Requirements.Highest = Math.Min(Requirements.Highest, ZeroBitsHighest);

            if (RegionSize == 0)
                return false;

            if (!NewAllocation || BaseAddress != 0 || (AllocationType & MemReplacePlaceholder) != 0)
                return true;

            ulong Size = BinaryEmulator.AlignUp(RegionSize, PageSize);
            ulong Top = Math.Min(Requirements.Highest, Instance.MaxAddress);
            return Size != 0 && Top >= Requirements.Lowest && Top - Requirements.Lowest >= Size - 1;
        }

        private static NTSTATUS WriteOutputs(BinaryEmulator Instance, ulong BaseAddressPtr, ulong RegionSizePtr, ulong BaseAddress, ulong RegionSize, uint OutputWidth)
        {
            Span<byte> Value = stackalloc byte[8];

            BinaryPrimitives.WriteUInt64LittleEndian(Value, BaseAddress);
            if (!Instance._emulator.WriteMemory(BaseAddressPtr, Value.Slice(0, (int)OutputWidth)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            BinaryPrimitives.WriteUInt64LittleEndian(Value, RegionSize);
            if (!Instance._emulator.WriteMemory(RegionSizePtr, Value.Slice(0, (int)OutputWidth)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS AllocateRemote(BinaryEmulator Instance, WinProcess Process, ulong BaseAddressPtr, ulong RegionSizePtr, ulong BaseAddress, ulong RegionSize, uint AllocationType, uint Protect, AddressRequirements Requirements, uint OutputWidth)
        {
            if (Process.Remote == null)
                return NTSTATUS.STATUS_INVALID_CID;

            byte[] Input = new byte[32];
            BinaryPrimitives.WriteUInt32LittleEndian(Input, AllocationType);
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(4), Protect);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(8), Requirements.Lowest);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(16), Requirements.Highest);
            BinaryPrimitives.WriteUInt64LittleEndian(Input.AsSpan(24), Requirements.Alignment);
            return RemoteCalls.Start(Instance, new RemoteAllocation(Process.Remote, BaseAddress, RegionSize, Input, BaseAddressPtr, RegionSizePtr, OutputWidth));
        }

        // NT finishes the call of a thread that is ended in it, so the memory stays when the caller is gone.
        private sealed class RemoteAllocation : RemoteCall
        {
            private readonly ulong BaseAddressPtr;
            private readonly ulong RegionSizePtr;
            private readonly uint OutputWidth;

            internal RemoteAllocation(RemoteGuestProcess Target, ulong BaseAddress, ulong RegionSize, byte[] Input, ulong BaseAddressPtr, ulong RegionSizePtr,
                uint OutputWidth)
                : base(Target, SessionOperation.AllocateMemory, BaseAddress, RegionSize, Input, 8)
            {
                this.BaseAddressPtr = BaseAddressPtr;
                this.RegionSizePtr = RegionSizePtr;
                this.OutputWidth = OutputWidth;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                if (Final != NTSTATUS.STATUS_SUCCESS || LostThread)
                    return Final;

                return Answer.Length < Output.Length
                    ? NTSTATUS.STATUS_UNSUCCESSFUL
                    : WriteOutputs(Instance, BaseAddressPtr, RegionSizePtr, Result, BinaryPrimitives.ReadUInt64LittleEndian(Answer), OutputWidth);
            }
        }

        // A commit at address zero reserves too, and a replaced placeholder is a reservation that existed before.
        internal static bool MakesReservation(uint AllocationType, ulong BaseAddress)
            => (AllocationType & MemReplacePlaceholder) == 0 &&
               ((AllocationType & MemReserve) != 0 || ((AllocationType & MemCommit) != 0 && BaseAddress == 0));

        internal static NTSTATUS Allocate(BinaryEmulator Instance, ref ulong BaseAddress, ref ulong RegionSize, uint AllocationType, uint Protect, AddressRequirements Requirements)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            bool Reserve = (AllocationType & MemReserve) != 0;
            bool Commit = (AllocationType & MemCommit) != 0;
            bool WriteWatch = (AllocationType & MemWriteWatch) != 0;

            if (RegionSize == 0 || BaseAddress > ulong.MaxValue - RegionSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Reserve && Commit && BaseAddress == 0)
                Reserve = true;

            // NT: private memory is never copy-on-write.
            if (Reserve && (Protect & (PageWriteCopy | PageExecuteWriteCopy)) != 0)
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            if ((AllocationType & MemReplacePlaceholder) != 0)
                return ReplacePlaceholder(Instance, ref BaseAddress, ref RegionSize, Commit, Protect, WriteWatch);

            if (BaseAddress == 0)
            {
                RegionSize = BinaryEmulator.AlignUp(RegionSize, PageSize);

                ulong Highest = Math.Min(Instance.MaxAddress, Requirements.Highest);
                ulong Lowest = Requirements.Lowest != 0
                    ? Requirements.Lowest
                    : Requirements.Limited || Instance.WinHelper.PointerSize != 8 ? LowSearchStart : WinSysHelper.LowestPrivate64;
                ulong Alignment = Math.Max(Requirements.Alignment, WinSysHelper.AllocationGranularity);

                Lowest = BinaryEmulator.AlignUp(Lowest, WinSysHelper.AllocationGranularity);
                // HighestEndingAddress is inclusive, the search end is not.
                bool Found = (AllocationType & MemTopDown) != 0
                    ? Instance.TryFindHighestFreeBaseAddress(RegionSize, Alignment, Lowest, Math.Min(Highest + 1, Instance.UserAddressEnd), out BaseAddress)
                    : Instance.TryFindFreeBaseAddress(RegionSize, Alignment, Lowest, Highest + 1, out BaseAddress);
                if (!Found || BaseAddress + RegionSize - 1 > Highest)
                {
                    return Requirements.Limited ? NTSTATUS.STATUS_CONFLICTING_ADDRESSES : NTSTATUS.STATUS_NO_MEMORY;
                }
            }
            else
            {
                ulong RequestedEnd = BinaryEmulator.AlignUp(BaseAddress + RegionSize, PageSize);
                BaseAddress &= ~((Reserve ? WinSysHelper.AllocationGranularity : PageSize) - 1);
                RegionSize = RequestedEnd - BaseAddress;
            }

            if (BaseAddress > Instance.MaxAddress || RegionSize - 1 > Instance.MaxAddress - BaseAddress)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            MemoryRegion Target = default;
            if (!Reserve && (!Instance.TryFindMemoryRegion(BaseAddress, out Target) || Target.IsPlaceholder))
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            // NT: only a section view can be copy-on-write.
            if (!Reserve && (Protect & (PageWriteCopy | PageExecuteWriteCopy)) != 0 && !Instance.WinHelper.IsViewAddress(BaseAddress, Target))
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            if (!Reserve)
            {
                NTSTATUS Secured = Instance.CheckSecuredRange(BaseAddress, RegionSize, NTSTATUS.STATUS_INVALID_PAGE_PROTECTION, Protect);
                if (Secured != NTSTATUS.STATUS_SUCCESS)
                    return Secured;
            }

            if (Reserve)
            {
                bool Reserved = (AllocationType & MemReservePlaceholder) != 0
                    ? Instance.ReservePlaceholder(BaseAddress, RegionSize)
                    : Instance.ReserveMemory(BaseAddress, RegionSize, Protect, WriteWatch);

                if (!Reserved)
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;
            }

            if (Commit && !Instance.CommitMemory(BaseAddress, RegionSize, Protect, out BackendError Error))
            {
                NTSTATUS Failure = Error == BackendError.OutOfMemory
                    ? NTSTATUS.STATUS_COMMITMENT_LIMIT
                    : Reserve ? NTSTATUS.STATUS_NO_MEMORY : NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                if (Reserve)
                    Instance.ReleaseMemory(BaseAddress);

                return Failure;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: the range must be exactly one placeholder, which can start on any page.
        private static NTSTATUS ReplacePlaceholder(BinaryEmulator Instance, ref ulong BaseAddress, ref ulong RegionSize, bool Commit, uint Protect, bool WriteWatch)
        {
            if (BaseAddress == 0)
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            ulong Start = BaseAddress & ~(PageSize - 1);
            ulong End = BinaryEmulator.AlignUp(BaseAddress + RegionSize, PageSize);
            if (End <= Start || End - 1 > Instance.MaxAddress)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.ReplacePlaceholder(Start, End - Start, Protect, WriteWatch))
                return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

            if (Commit && !Instance.CommitMemory(Start, End - Start, Protect, out BackendError Error))
            {
                NTSTATUS Failure = Error == BackendError.OutOfMemory ? NTSTATUS.STATUS_COMMITMENT_LIMIT : NTSTATUS.STATUS_NO_MEMORY;

                if (!Instance.ConvertToPlaceholder(Start, End))
                    Utils.LogError($"[NtAllocateVirtualMemory] Could not restore the placeholder at 0x{Start:X} after a failed commit.");

                return Failure;
            }

            BaseAddress = Start;
            RegionSize = End - Start;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
