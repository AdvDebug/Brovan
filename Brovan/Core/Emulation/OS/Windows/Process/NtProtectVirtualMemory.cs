using System;
using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtProtectVirtualMemory : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) =>
            Instance.WinHelper.ResolveAddressSpaceCall(Instance.WinHelper.GetArg(0), AccessMask.ProcessVMOperation);

        private const ulong PageSize = 0x1000;
        private const uint PageNoAccess = 0x01;
        private const uint PageGuard = 0x100;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            ulong BaseAddressPtr = Instance.WinHelper.GetArg(1);
            ulong RegionSizePtr = Instance.WinHelper.GetArg(2);
            uint NewProtection = (uint)Instance.WinHelper.GetArg(3);
            ulong OldProtectionPtr = Instance.WinHelper.GetArg(4);

            if (BaseAddressPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(BaseAddressPtr, (uint)PointerSize) || !Instance.IsRegionMapped(RegionSizePtr, (uint)PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (OldProtectionPtr != 0 && !Instance.IsRegionMapped(OldProtectionPtr, sizeof(uint)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.TakeOrResolveProcess(ProcessHandle, AccessMask.ProcessVMOperation, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ulong BaseAddress = Instance.WinHelper.ReadPointer(BaseAddressPtr);
            ulong RegionSize = Instance.WinHelper.ReadPointer(RegionSizePtr);
            Outputs To = new Outputs(BaseAddressPtr, RegionSizePtr, OldProtectionPtr);
            if (!Instance.WinHelper.IsOwnProcess(Process))
                return ProtectRemote(Instance, Process, BaseAddress, RegionSize, NewProtection, To);

            Status = Protect(Instance, ref BaseAddress, ref RegionSize, NewProtection, out uint OldProtection);
            return Status == NTSTATUS.STATUS_SUCCESS ? To.Write(Instance, BaseAddress, RegionSize, OldProtection) : Status;
        }

        private readonly record struct Outputs(ulong BaseAddressPtr, ulong RegionSizePtr, ulong OldProtectionPtr)
        {
            internal NTSTATUS Write(BinaryEmulator Instance, ulong BaseAddress, ulong RegionSize, uint OldProtection)
            {
                if (!Instance.WinHelper.WritePointer(BaseAddressPtr, BaseAddress) || !Instance.WinHelper.WritePointer(RegionSizePtr, RegionSize))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return OldProtectionPtr == 0 || Instance.WinHelper.WriteUInt32(OldProtectionPtr, OldProtection)
                    ? NTSTATUS.STATUS_SUCCESS
                    : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }
        }

        private static NTSTATUS ProtectRemote(BinaryEmulator Instance, WinProcess Process, ulong BaseAddress, ulong RegionSize, uint NewProtection, in Outputs To)
        {
            if (Process.Remote == null)
                return NTSTATUS.STATUS_INVALID_CID;

            byte[] Input = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Input, NewProtection);
            return RemoteCalls.Start(Instance, new RemoteProtect(Process.Remote, BaseAddress, RegionSize, Input, To));
        }

        private sealed class RemoteProtect : RemoteCall
        {
            private readonly Outputs To;

            // The answer holds the size and the old protection.
            internal RemoteProtect(RemoteGuestProcess Target, ulong BaseAddress, ulong RegionSize, byte[] Input, in Outputs To)
                : base(Target, SessionOperation.ProtectMemory, BaseAddress, RegionSize, Input, 12)
            {
                this.To = To;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                if (Final != NTSTATUS.STATUS_SUCCESS || LostThread)
                    return Final;

                return Answer.Length < Output.Length
                    ? NTSTATUS.STATUS_UNSUCCESSFUL
                    : To.Write(Instance, Result, BinaryPrimitives.ReadUInt64LittleEndian(Answer), BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(8)));
            }
        }

        internal static NTSTATUS Protect(BinaryEmulator Instance, ref ulong BaseAddress, ref ulong RegionSize, uint NewProtection, out uint OldProtection)
        {
            using RankedLock.Scope KernelScope = Instance.WinHelper.MovesViewPages(BaseAddress, NewProtection) ? Instance.EnterKernelLockScope() : default;
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            OldProtection = 0;

            if (BaseAddress == 0 || RegionSize == 0 || BaseAddress > ulong.MaxValue - RegionSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Instance.IsRegionFreed(BaseAddress, true))
                return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

            ulong AlignedBase = BaseAddress & ~(PageSize - 1);
            ulong AlignedEnd = BinaryEmulator.AlignUp(BaseAddress + RegionSize, PageSize);
            if (AlignedEnd <= AlignedBase)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong AlignedSize = AlignedEnd - AlignedBase;

            if (!Instance.IsMemoryRangeMapped(AlignedBase, AlignedSize))
                return Instance.TryFindMemoryRegion(AlignedBase, out _) ? NTSTATUS.STATUS_CONFLICTING_ADDRESSES : NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

            if (!Instance.IsRegionCommitted(AlignedBase, AlignedSize))
                return NTSTATUS.STATUS_NOT_COMMITTED;

            if (!Instance.TryFindMemoryRegion(BaseAddress, out MemoryRegion OldRegion))
                return NTSTATUS.STATUS_MEMORY_NOT_ALLOCATED;

            NTSTATUS Secured = Instance.CheckSecuredRange(AlignedBase, AlignedSize, NTSTATUS.STATUS_INVALID_PAGE_PROTECTION, RefuseNoChange: true);
            if (Secured != NTSTATUS.STATUS_SUCCESS)
                return Secured;

            if ((NewProtection & PageGuard) != 0 && (NewProtection & 0xFF) == PageNoAccess)
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            NTSTATUS Prepared = Instance.WinHelper.PrepareViewPages(AlignedBase, AlignedSize, NewProtection, OldRegion.AllocationProtect);
            if (Prepared != NTSTATUS.STATUS_SUCCESS)
                return Prepared;

            MemoryProtection NewProt = Instance.WinHelper.ConvertWinProtectToInternal(NewProtection);
            SpecialProtections NewSpecial = (NewProtection & PageGuard) != 0 ? SpecialProtections.Guard : SpecialProtections.None;

            if (!Instance.ProtectMemoryRange(AlignedBase, AlignedSize, NewProt, NewProtection, NewSpecial))
                return NTSTATUS.STATUS_INVALID_PAGE_PROTECTION;

            OldProtection = NtQueryVirtualMemory.RegionWinProtect(Instance, OldRegion);
            BaseAddress = AlignedBase;
            RegionSize = AlignedSize;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtProtectVirtualMemory (BaseAddress: 0x{AlignedBase:X}, RegionSize: 0x{AlignedSize:X}, New Protections: {NewProt})", LogFlags.Syscall);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
