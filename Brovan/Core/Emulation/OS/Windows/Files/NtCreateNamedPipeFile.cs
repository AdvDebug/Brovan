using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtCreateNamedPipeFile : IWinSyscall
    {
        private const uint FILE_CREATE = 2;
        private const ulong FILE_OPENED = 1;
        private const ulong FILE_CREATED = 2;
        private const uint FILE_OPEN_IF = 3;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong FileHandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = NtCreateFile.MapGenericAccess((uint)Instance.WinHelper.GetArg(1));
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);
            ulong IoStatusBlockPtr = Instance.WinHelper.GetArg(3);
            uint CreateDisposition = (uint)Instance.WinHelper.GetArg(5);
            uint CreateOptions = (uint)Instance.WinHelper.GetArg(6);
            uint NamedPipeType = (uint)Instance.WinHelper.GetArg(7);
            uint ReadMode = (uint)Instance.WinHelper.GetArg(8);
            uint CompletionMode = (uint)Instance.WinHelper.GetArg(9);
            uint MaximumInstances = (uint)Instance.WinHelper.GetArg(10);
            uint InboundQuota = (uint)Instance.WinHelper.GetArg(11);
            uint OutboundQuota = (uint)Instance.WinHelper.GetArg(12);
            ulong DefaultTimeoutPtr = Instance.WinHelper.GetArg(13);

            if (FileHandlePtr == 0 || ObjectAttributesPtr == 0 || IoStatusBlockPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(FileHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.IsRegionMapped(IoStatusBlockPtr, (uint)(Instance.WinHelper.PointerSize * 2)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadTimeout(DefaultTimeoutPtr, out long? DefaultTimeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (CreateDisposition != FILE_CREATE && CreateDisposition != FILE_OPEN_IF)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.WinHelper.TryReadObjectAttributesName(ObjectAttributesPtr, out ulong RootDirectory, out uint Attributes, out string Name, out string FullName, out NTSTATUS ObjectNameStatus))
                return ObjectNameStatus;

            bool Inherit = (Attributes & WinSysHelper.OBJ_INHERIT) != 0;

            string GuestPath;
            GuestNamedPipe Related = RootDirectory == 0 ? null : Instance.WinHelper.HandleManager.GetObjectByHandle<WinFile>(RootDirectory)?.Pipe;
            if (Related != null)
            {
                // NPFS takes only the device root as the related file. An empty name there is an anonymous pipe.
                if (!Related.IsRoot || (Name.Length != 0 && Name[0] == '\\'))
                    return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

                GuestPath = Name.Length == 0 ? GuestNamedPipe.NextAnonymousPath() : GuestNamedPipe.DeviceName + "\\" + Name;
            }
            else
            {
                if (string.IsNullOrEmpty(Name))
                    return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

                GuestPath = WinSysHelper.NormalizePipePath(FullName);
            }

            if (!GuestNamedPipe.IsPipePath(GuestPath) || GuestPath.Length <= GuestNamedPipe.DeviceName.Length)
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            GuestPath = Instance.WinHelper.TranslatePipeAlias(GuestPath);

            PipeOrigin Origin = new PipeOrigin(PipeProcess.Of(Instance), DefaultTimeout ?? 0);
            NTSTATUS Status = GuestNamedPipe.TryCreateServer(GuestPath, NamedPipeType, ReadMode, CompletionMode, MaximumInstances, InboundQuota, OutboundQuota, Origin, CreateDisposition == FILE_CREATE, out GuestNamedPipe Pipe);
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Instance.WinHelper.WriteIoStatusBlock(Instance, IoStatusBlockPtr, Status, 0);
                return Status;
            }

            return NtCreateFile.CreateDeviceHandle(Instance, FileHandlePtr, IoStatusBlockPtr, DesiredAccess, GuestPath, Pipe.HandleControl, Pipe, CreateOptions, Inherit,
                Pipe.Channel.IsFirstInstance ? FILE_CREATED : FILE_OPENED);
        }
    }
}
