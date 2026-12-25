using System;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtFlushBuffersFile : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong FileHandle = Instance.WinHelper.GetArg(0);
            ulong IoStatusBlockPtr = Instance.WinHelper.GetArg(1);

            // NT: the request holds the file, so a handle closed during the flush changes nothing.
            Task<NTSTATUS> Flushed = Instance.WinHelper.TakeRetriedHostWork<Task<NTSTATUS>>();
            if (Flushed != null)
                return Complete(Instance, IoStatusBlockPtr, Flushed.Result);

            NTSTATUS Reference = Instance.WinHelper.ReferenceObjectByHandle(FileHandle, AccessMask.GiveTemp, out WinFile FileObj, out AccessMask Granted);
            if (Reference != NTSTATUS.STATUS_SUCCESS)
                return Reference;

            if (IoStatusBlockPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.WinHelper.TryProbeIoStatusBlock(IoStatusBlockPtr, out NTSTATUS ProbeStatus))
                return ProbeStatus;

            if (!FileObj.AllowsWrite(Granted))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (FileObj.Pipe?.Channel != null)
                return Instance.WinHelper.PendingIo.Submit(Instance, PipeIo.Create(Instance, PipeRequestKind.Flush, FileObj, null, 0, 0, IoStatusBlockPtr));

            if (FileObj.Handler?.Target is IWinDeviceWrite DeviceWrite)
                return DeviceWrite.Flush(Instance, FileObj, IoStatusBlockPtr);

            if (FileObj.ConsoleKind is ConsoleObjectKind.Input or ConsoleObjectKind.Output && Instance.WinHelper.Consoles != null
                && ConsoleDriver.TryRedirect(Instance, FileObj, ConsoleRequest.Transfer(ConsoleFunction.Flush, PendingIoRequest.CreateIo(Instance, FileObj, null, 0, 0, IoStatusBlockPtr), 0, 0),
                    out NTSTATUS Redirected))
                return Redirected;

            NTSTATUS Status = TryTakeFlush(FileObj, out Action? HostFlush);
            if (HostFlush == null)
                return Complete(Instance, IoStatusBlockPtr, Status);

            // The disk can take seconds, so the thread parks and the others go on.
            string Path = FileObj.Path;
            Status = Instance.WinHelper.RunParked(() => Run(HostFlush, Path));
            return Status == NTSTATUS.STATUS_PENDING ? Status : Complete(Instance, IoStatusBlockPtr, Status);
        }

        private static NTSTATUS Complete(BinaryEmulator Instance, ulong IoStatusBlockPtr, NTSTATUS Status)
        {
            Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlockPtr, Status, 0);
            return Status;
        }

        private static NTSTATUS TryTakeFlush(WinFile FileObj, out Action? HostFlush)
        {
            HostFlush = null;
            if (FileObj.Device)
                return NTSTATUS.STATUS_SUCCESS;

            if (FileObj.Directory)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            WindowsFileStream Stream = FileObj.GetFileStream();
            if (Stream == null || !Stream.ExistsAsFile)
                return NTSTATUS.STATUS_SUCCESS;

            try
            {
                HostFlush = Stream.TakeFlush();
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Ex)
            {
                return Refuse(FileObj.Path, Ex);
            }
        }

        private static NTSTATUS Run(Action HostFlush, string Path)
        {
            try
            {
                HostFlush();
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Ex)
            {
                return Refuse(Path, Ex);
            }
        }

        private static NTSTATUS Refuse(string Path, Exception Ex)
        {
            Utils.LogError($"[NtFlushBuffersFile] {Path}: {Ex.Message}");
            return NTSTATUS.STATUS_ACCESS_DENIED;
        }
    }
}
