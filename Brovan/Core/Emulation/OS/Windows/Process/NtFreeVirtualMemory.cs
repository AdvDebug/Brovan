using System;
using System.Buffers.Binary;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtFreeVirtualMemory : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) =>
            Instance.WinHelper.ResolveAddressSpaceCall(Instance.WinHelper.GetArg(0), AccessMask.ProcessVMOperation);

        private const ulong PageSize = 0x1000;
        private const uint MemCoalescePlaceholders = 0x1;
        private const uint MemPreservePlaceholder = 0x2;
        private const uint MemDecommit = 0x4000;
        internal const uint MemRelease = 0x8000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            ulong BaseAddressPtr = Instance.WinHelper.GetArg(1);
            ulong RegionSizePtr = Instance.WinHelper.GetArg(2);
            uint FreeType = (uint)Instance.WinHelper.GetArg(3);
            uint Width = (uint)Instance.WinHelper.PointerSize;

            if (BaseAddressPtr == 0 || RegionSizePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(BaseAddressPtr, Width) || !Instance.IsRegionMapped(RegionSizePtr, Width))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            bool Decommit = (FreeType & MemDecommit) != 0;
            bool Release = (FreeType & MemRelease) != 0;
            if (Decommit == Release || (FreeType & ~(MemDecommit | MemRelease | MemCoalescePlaceholders | MemPreservePlaceholder)) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER_4;

            uint PlaceholderFlags = FreeType & (MemCoalescePlaceholders | MemPreservePlaceholder);
            if (PlaceholderFlags != 0 && Decommit)
                return NTSTATUS.STATUS_INVALID_PARAMETER_4;

            if (PlaceholderFlags == (MemCoalescePlaceholders | MemPreservePlaceholder))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.TakeOrResolveProcess(ProcessHandle, AccessMask.ProcessVMOperation, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ulong BaseAddress = Instance.WinHelper.ReadPointer(BaseAddressPtr);
            ulong RegionSize = Instance.WinHelper.ReadPointer(RegionSizePtr);

            if (!Instance.WinHelper.IsOwnProcess(Process))
                return FreeRemote(Instance, Process, BaseAddress, RegionSize, FreeType, BaseAddressPtr, RegionSizePtr);

            Status = Free(Instance, ref BaseAddress, ref RegionSize, FreeType);
            return Status == NTSTATUS.STATUS_SUCCESS ? WriteOutputs(Instance, BaseAddressPtr, RegionSizePtr, BaseAddress, RegionSize) : Status;
        }

        private static NTSTATUS WriteOutputs(BinaryEmulator Instance, ulong BaseAddressPtr, ulong RegionSizePtr, ulong BaseAddress, ulong RegionSize)
        {
            return Instance.WinHelper.WritePointer(BaseAddressPtr, BaseAddress) && Instance.WinHelper.WritePointer(RegionSizePtr, RegionSize)
                ? NTSTATUS.STATUS_SUCCESS
                : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static NTSTATUS FreeRemote(BinaryEmulator Instance, WinProcess Process, ulong BaseAddress, ulong RegionSize, uint FreeType, ulong BaseAddressPtr,
            ulong RegionSizePtr)
        {
            if (Process.Remote == null)
                return NTSTATUS.STATUS_INVALID_CID;

            byte[] Input = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Input, FreeType);
            return RemoteCalls.Start(Instance, new RemoteFree(Process.Remote, BaseAddress, RegionSize, Input, BaseAddressPtr, RegionSizePtr));
        }

        private sealed class RemoteFree : RemoteCall
        {
            private readonly ulong BaseAddressPtr;
            private readonly ulong RegionSizePtr;

            internal RemoteFree(RemoteGuestProcess Target, ulong BaseAddress, ulong RegionSize, byte[] Input, ulong BaseAddressPtr, ulong RegionSizePtr)
                : base(Target, SessionOperation.FreeMemory, BaseAddress, RegionSize, Input, 8)
            {
                this.BaseAddressPtr = BaseAddressPtr;
                this.RegionSizePtr = RegionSizePtr;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                if (Final != NTSTATUS.STATUS_SUCCESS || LostThread)
                    return Final;

                return Answer.Length < Output.Length
                    ? NTSTATUS.STATUS_UNSUCCESSFUL
                    : WriteOutputs(Instance, BaseAddressPtr, RegionSizePtr, Result, BinaryPrimitives.ReadUInt64LittleEndian(Answer));
            }
        }

        internal static NTSTATUS Free(BinaryEmulator Instance, ref ulong BaseAddress, ref ulong RegionSize, uint FreeType)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            bool Release = (FreeType & MemRelease) != 0;
            bool Coalesce = (FreeType & MemCoalescePlaceholders) != 0;
            bool Preserve = (FreeType & MemPreservePlaceholder) != 0;

            if ((Coalesce || Preserve) && RegionSize == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER_3;

            if (BaseAddress == 0)
                return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

            if (BaseAddress > ulong.MaxValue - RegionSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Start = BaseAddress & ~(PageSize - 1);

            if (Coalesce)
            {
                ulong CoalesceEnd = BinaryEmulator.AlignUp(BaseAddress + RegionSize, PageSize);
                if (CoalesceEnd <= Start || !Instance.CoalescePlaceholders(Start, CoalesceEnd))
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                BaseAddress = Start;
                RegionSize = CoalesceEnd - Start;
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Instance.TryFindMemoryRegion(Start, out MemoryRegion Region))
            {
                if (Release && (Instance.Settings.Flags & LogFlags.Issues) != 0 && Instance.IsRegionFreed(BaseAddress, true))
                    Instance.TriggerEventMessage($"[!!] Double-Free detected for the allocated memory that have the base address 0x{BaseAddress:X}.", LogFlags.Issues);
                return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;
            }

            // NT: fails inside any view, SEC_RESERVE included.
            if (Instance.WinHelper.IsViewAddress(BaseAddress, Region))
                return NTSTATUS.STATUS_UNABLE_TO_DELETE_SECTION;

            if (!Release && Region.IsPlaceholder)
                return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

            ulong AllocationBase = Region.AllocationBase != 0 ? Region.AllocationBase : Region.BaseAddress;
            ulong AllocationSize = AllocationEnd(Instance, AllocationBase) - AllocationBase;

            if (RegionSize == 0 && Start != AllocationBase)
                return NTSTATUS.STATUS_FREE_VM_NOT_AT_BASE;

            ulong End = RegionSize == 0 ? AllocationBase + AllocationSize : BinaryEmulator.AlignUp(BaseAddress + RegionSize, PageSize);
            if (End <= Start)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (End > AllocationBase + AllocationSize)
                return NTSTATUS.STATUS_UNABLE_TO_FREE_VM;

            NTSTATUS Secured = Instance.CheckSecuredRange(Start, End - Start, NTSTATUS.STATUS_INVALID_PAGE_PROTECTION);
            if (Secured != NTSTATUS.STATUS_SUCCESS)
                return Secured;

            bool WholeAllocation = Start == AllocationBase && End - Start == AllocationSize;

            if (Preserve)
            {
                if (Region.IsPlaceholder)
                {
                    if (WholeAllocation)
                        return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;

                    if (!Instance.SplitPlaceholder(Start, End, false))
                        return NTSTATUS.STATUS_UNABLE_TO_FREE_VM;
                }
                else if (!Region.FromPlaceholder)
                {
                    return NTSTATUS.STATUS_CONFLICTING_ADDRESSES;
                }
                else if (!Instance.ConvertToPlaceholder(Start, End))
                {
                    Utils.LogError($"[NtFreeVirtualMemory] Could not turn 0x{Start:X}-0x{End:X} back into a placeholder.");
                    return NTSTATUS.STATUS_UNABLE_TO_FREE_VM;
                }
            }
            else if (Release && Region.IsPlaceholder)
            {
                if (!Instance.SplitPlaceholder(Start, End, true))
                    return NTSTATUS.STATUS_UNABLE_TO_FREE_VM;
            }
            else if (Release && WholeAllocation)
            {
                if (!Instance.ReleaseMemory(AllocationBase) && !Instance.UnmapMemoryRegion(AllocationBase))
                    return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;
            }
            else if (Release)
            {
                if (!Instance.ReleaseMemoryRange(Start, End))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }
            else if (!Instance.DecommitMemory(Start, End - Start))
            {
                // A region mapped whole, not reserved, is unmapped when all of it is decommitted.
                if (!Instance.TryFindMemoryRegionByBase(Start, out _, out MemoryRegion Whole) || BinaryEmulator.AlignUp(Whole.Size, PageSize) != End - Start)
                    return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

                if (!Instance.UnmapMemoryRegion(Start))
                    return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;
            }

            Instance.WinHelper.ForgetLockedPages(Start, End);

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtFreeVirtualMemory (BaseAddress: 0x{Start:X}, RegionSize: 0x{End - Start:X}, Release: {Release})", LogFlags.Syscall);

            BaseAddress = Start;
            RegionSize = End - Start;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static ulong AllocationEnd(BinaryEmulator Instance, ulong AllocationBase)
        {
            if (!Instance.TryFindMemoryRegionIndex(AllocationBase, out int Index))
                return AllocationBase;

            ulong End = AllocationBase;
            for (int Next = Index; Next < Instance._memory.Count; Next++)
            {
                MemoryRegion Region = Instance._memory[Next];
                ulong RegionAllocationBase = Region.AllocationBase != 0 ? Region.AllocationBase : Region.BaseAddress;
                if (RegionAllocationBase != AllocationBase || Region.BaseAddress != End)
                    break;

                End = Region.BaseAddress + BinaryEmulator.AlignUp(Region.Size, PageSize);
            }

            return End;
        }
    }
}
