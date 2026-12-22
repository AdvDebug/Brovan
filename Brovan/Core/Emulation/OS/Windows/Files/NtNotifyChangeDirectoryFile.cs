using System;
using System.Threading.Tasks;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtNotifyChangeDirectoryFile : IWinSyscall
    {
        internal const uint DirectoryNotifyInformation = 1;
        private const uint ReservedFilters = 0xFFFFF000;
        private const uint BufferAlignment = 4;

        public NTSTATUS Handle(BinaryEmulator Instance) => Notify(Instance, DirectoryNotifyInformation);

        internal static NTSTATUS Notify(BinaryEmulator Instance, uint InformationClass)
        {
            ulong FileHandle = Instance.WinHelper.GetArg(0);
            ulong EventHandle = Instance.WinHelper.GetArg(1);
            ulong ApcRoutine = Instance.WinHelper.GetArg(2);
            ulong ApcContext = Instance.WinHelper.GetArg(3);
            ulong IoStatusBlock = Instance.WinHelper.GetArg(4);
            ulong Buffer = Instance.WinHelper.GetArg(5);
            uint Length = (uint)Instance.WinHelper.GetArg(6);
            uint Filter = (uint)Instance.WinHelper.GetArg(7);
            bool Tree = (byte)Instance.WinHelper.GetArg(8) != 0;

            if (!Instance.WinHelper.TryProbeIoStatusBlock(IoStatusBlock, out NTSTATUS ProbeStatus))
                return ProbeStatus;

            if (Length != 0 && Buffer % BufferAlignment != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            NTSTATUS Status = Length != 0 ? Instance.WinHelper.ProbeForWrite(Buffer, Length) : NTSTATUS.STATUS_SUCCESS;
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if ((Filter & ReservedFilters) != 0 || Filter == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Status = Instance.WinHelper.ReferenceObjectByHandle(FileHandle, AccessMask.GiveTemp, out WinFile File, out AccessMask Granted);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!WinFile.AllowsRead(Granted))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (File.RefusesApcRoutine(ApcRoutine))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Status = Instance.WinHelper.ReferenceIoEvent(EventHandle, null, out WinEvent? Event);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!File.Directory || File.Device || File.Pipe != null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // A file system that only knows names answers a request for more than them like this.
            if (InformationClass != DirectoryNotifyInformation)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            if (File.Watch == null)
            {
                if (File.CleanedUp || Instance.WinHelper.FilesRanDown)
                    return NTSTATUS.STATUS_FILE_CLOSED;

                Task<DirectoryWatch> Start = File.WatchStart ??= DirectoryWatch.StartAsync(Instance.WinHelper.PendingIo, Instance.WakeSignal, File.Path, Filter, Tree, Length);
                if (!Start.IsCompleted)
                    return Instance.WinHelper.TryRetrySyscallWhenDone(Start) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                File.WatchStart = null;
                File.Watch = Start.Result;
                if (File.Watch == null)
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            DirectoryWatchRequest Request = new DirectoryWatchRequest(File.Watch,
                PendingIoRequest.CreateIo(Instance, File, Event, ApcRoutine, ApcContext, IoStatusBlock), Buffer, Length);
            return Instance.WinHelper.PendingIo.Submit(Instance, Request);
        }
    }
}
