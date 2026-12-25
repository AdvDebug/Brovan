using System;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtFlushVirtualMemory : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            ulong BaseAddressPtr = Instance.WinHelper.GetArg(1);
            ulong RegionSizePtr = Instance.WinHelper.GetArg(2);
            ulong IoStatusBlockPtr = Instance.WinHelper.GetArg(3);
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            Task<NTSTATUS> Flushed = Instance.WinHelper.TakeRetriedHostWork<Task<NTSTATUS>>();
            if (BaseAddressPtr == 0 || RegionSizePtr == 0 || IoStatusBlockPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(BaseAddressPtr, PointerSize) || !Instance.IsRegionMapped(RegionSizePtr, PointerSize) || !Instance.IsRegionMapped(IoStatusBlockPtr, PointerSize * 2))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.IsCurrentProcessHandle(ProcessHandle, AccessMask.ProcessVMOperation))
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlockPtr, NTSTATUS.STATUS_INVALID_HANDLE, 0);
                return NTSTATUS.STATUS_INVALID_HANDLE;
            }

            ulong BaseAddress = Instance.WinHelper.ReadPointer(BaseAddressPtr);
            ulong RegionSize = Instance.WinHelper.ReadPointer(RegionSizePtr);

            NTSTATUS Status = FindRange(Instance, BaseAddress, RegionSize, out ulong FlushedSize, out WinSection? Section, out ulong SectionOffset);
            if (Status == NTSTATUS.STATUS_SUCCESS && Section?.File is { Writable: true } File)
            {
                if (Flushed == null)
                {
                    // The disk can take seconds, so the thread parks and the others go on.
                    Action HostFlush = File.TakeFlush(SectionOffset, FlushedSize);
                    string Path = Section.Path;
                    Status = Instance.WinHelper.RunParked(() => Run(HostFlush, Path));
                    if (Status == NTSTATUS.STATUS_PENDING)
                        return Status;
                }
                else
                {
                    Status = Flushed.Result;
                }
            }

            if (Status == NTSTATUS.STATUS_SUCCESS)
            {
                Instance.WinHelper.WritePointer(BaseAddressPtr, BaseAddress);
                Instance.WinHelper.WritePointer(RegionSizePtr, FlushedSize);
            }

            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlockPtr, Status, FlushedSize);
            return Status;
        }

        private static NTSTATUS FindRange(BinaryEmulator Instance, ulong BaseAddress, ulong RegionSize, out ulong FlushedSize, out WinSection? Section, out ulong SectionOffset)
        {
            FlushedSize = 0;
            Section = null;
            SectionOffset = 0;

            if (BaseAddress == 0 || !Instance.IsRegionMapped(BaseAddress, 1))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Section = Instance.WinHelper.FindSectionAt(BaseAddress, out SectionOffset, out ulong ViewRemaining);
            if (Section == null)
                return NTSTATUS.STATUS_SUCCESS;

            ulong Available = Section.Size > SectionOffset ? Math.Min(Section.Size - SectionOffset, ViewRemaining) : 0;
            if (Available == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            FlushedSize = RegionSize == 0 || RegionSize > Available ? Available : RegionSize;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Run(Action HostFlush, string Path)
        {
            try
            {
                HostFlush();
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Error)
            {
                Utils.LogError($"[NtFlushVirtualMemory] {Path}: {Error.Message}");
                return WinSysHelper.StatusOfHostFile(Error, NTSTATUS.STATUS_IO_DEVICE_ERROR);
            }
        }
    }
}
