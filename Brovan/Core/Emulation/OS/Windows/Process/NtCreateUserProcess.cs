using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateUserProcess : IWinSyscall
    {
        private const uint PsCreateSuccess = 6;
        private const uint PsCreateInitWriteOutputOnExit = 0x1;

        // NT: PspCreateUserProcess adds SYNCHRONIZE | FILE_EXECUTE to the creator's access.
        private const uint ImageFileAccess = 0x100020;
        private const uint ImageFileShareAccess = 0x5;
        private const uint ImageFileOpenOptions = 0x60;

        // NT: kernelbase CreateProcessInternalW marks the token attribute input and additive.
        private const ulong PsAttributeToken = 2 | 0x20000 | 0x40000;
        private const ulong PsAttributeClientId = 3 | 0x10000;
        private const ulong PsAttributeImageName = 5 | 0x20000;
        private const ulong PsAttributeImageInfo = 6;
        private const ulong PsAttributeStdHandleInfo = 10 | 0x20000;
        private const ulong PsAttributeHandleList = 11 | 0x20000;
        private const ulong PsAttributeErrorMode = 9 | 0x20000;

        private const uint ProcessCreateFlagsInheritHandles = 0x4;
        private const int MaxHandleListEntries = 1024;

        private const int MaxAttributes = 32;

        private static List<ulong> ReadHandleListAttribute(BinaryEmulator Instance, ulong AttributeList)
        {
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeHandleList, out ulong ValuePointer, out ulong Size))
                return null;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            ulong Count = Size / PointerSize;
            List<ulong> Handles = new List<ulong>((int)Math.Min(Count, MaxHandleListEntries));
            if (ValuePointer == 0 || Count > MaxHandleListEntries)
                return Handles;

            for (ulong i = 0; i < Count; i++)
                Handles.Add(Instance.WinHelper.ReadPointer(ValuePointer + i * PointerSize));

            return Handles;
        }

        // NT: the child takes the creator's mode unless CREATE_DEFAULT_ERROR_MODE passes one.
        private static uint ReadErrorMode(BinaryEmulator Instance, ulong AttributeList)
        {
            Span<byte> Value = stackalloc byte[4];
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeErrorMode, out ulong ValuePointer, out ulong Size) || Size < 4
                || !Instance.ReadMemory(ValuePointer, Value))
                return Instance.WinHelper.DefaultHardErrorMode;

            return BinaryPrimitives.ReadUInt32LittleEndian(Value);
        }

        // PS_STD_HANDLE_INFO. The state is the low two bits of its first ULONG, the subsystem the second ULONG.
        private static uint ReadStdHandleState(BinaryEmulator Instance, ulong AttributeList, out uint Subsystem)
        {
            Subsystem = 0;
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeStdHandleInfo, out ulong ValuePointer, out ulong Size))
                return 0;

            if (ValuePointer == 0 || Size < 8)
                return 0;

            Subsystem = Instance._emulator.ReadMemoryUInt(ValuePointer + 4);
            return Instance._emulator.ReadMemoryUInt(ValuePointer) & 3;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Task<GuestProcessLauncher.PendingLaunch> Started = Instance.WinHelper.TakeRetriedHostWork<Task<GuestProcessLauncher.PendingLaunch>>();
            if (Started != null)
                return Finish(Instance, Started.Result);

            ulong ProcessParameters = Instance.WinHelper.GetArg(8);
            ulong AttributeList = Instance.WinHelper.GetArg(10);

            if (ProcessParameters == 0 || !Instance.IsRegionMapped(ProcessParameters, 0x40))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            string ImageNameHint = ReadImageNameAttribute(Instance, AttributeList);

            // THREAD_CREATE_FLAGS_CREATE_SUSPENDED, the creator wants to act on the process before it runs.
            bool StartSuspended = (Instance.WinHelper.GetArg(7) & 1) != 0;

            uint ProcessFlags = (uint)Instance.WinHelper.GetArg(6);
            bool InheritHandles = (ProcessFlags & ProcessCreateFlagsInheritHandles) != 0;
            List<ulong> HandleList = ReadHandleListAttribute(Instance, AttributeList);
            uint StdHandleState = ReadStdHandleState(Instance, AttributeList, out uint StdHandleSubsystem);

            NTSTATUS EnvironmentStatus = ProcessInheritance.ReadEnvironment(Instance, ProcessParameters, out byte[] Environment);
            if (EnvironmentStatus != NTSTATUS.STATUS_SUCCESS)
                return EnvironmentStatus;

            ulong TokenHandle = TryFindAttribute(Instance, AttributeList, PsAttributeToken, out ulong NamedToken, out _) ? NamedToken : 0;
            NTSTATUS TokenStatus = GuestProcessLauncher.ResolveLaunchToken(Instance, TokenHandle, Instance.WinHelper.OwnProcess, out WinToken Launch);
            if (TokenStatus != NTSTATUS.STATUS_SUCCESS)
                return TokenStatus;

            uint HardErrorMode = ReadErrorMode(Instance, AttributeList);
            List<HeldHandle> Holds = new List<HeldHandle>();
            Func<uint, byte[], byte[]> InheritRecordFor = (ImageSubsystem, Identity) => ProcessInheritance.Build(
                Instance, ProcessParameters, Environment, InheritHandles, HandleList, StdHandleState, StdHandleSubsystem, ImageSubsystem, Identity, HardErrorMode,
                StartSuspended, Instance.WinHelper.PID, Instance.WinHelper.Background, Holds);

            if (!GuestProcessLauncher.TryBeginLaunch(Instance, ProcessParameters, ImageNameHint, StartSuspended, ProcessFlags, Launch.AssignPrimary(0), InheritRecordFor, Holds, out GuestProcessLauncher.PendingLaunch Pending, out NTSTATUS Status))
                return Status;

            if (Instance.WinHelper.TryRetrySyscallWhenDone(Pending.Startup))
                return NTSTATUS.STATUS_PENDING;

            Pending.ReleaseHolds();
            Pending.Drop();
            GuestProcessLauncher.Abandon(Pending.Started);
            return NTSTATUS.STATUS_UNSUCCESSFUL;
        }

        private static NTSTATUS Finish(BinaryEmulator Instance, GuestProcessLauncher.PendingLaunch Pending)
        {
            ulong ProcessHandlePtr = Instance.WinHelper.GetArg(0);
            ulong ThreadHandlePtr = Instance.WinHelper.GetArg(1);
            ulong CreateInfo = Instance.WinHelper.GetArg(9);
            ulong AttributeList = Instance.WinHelper.GetArg(10);

            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;
            int PointerSize = Instance.WinHelper.PointerSize;

            if (!GuestProcessLauncher.TryFinishLaunch(Instance, Pending, out WinProcess Process, out NTSTATUS Status))
                return Status;

            WinRemoteThread Thread = new WinRemoteThread
            {
                Process = Process.Remote,
                ThreadId = Process.MainThreadId != 0 ? Process.MainThreadId : Process.PID,
                SuspendCount = Pending.StartSuspended ? 1 : 0,
            };

            Instance.WinHelper.WinProcesses.Add(Process);
            InheritJob(Instance, Process, Pending.ProcessFlags);

            ulong ProcessHandle = Instance.WinHelper.HandleManager.AddHandle(Process, AccessMask.GenericAll).Handle;
            ulong ThreadHandle = Instance.WinHelper.HandleManager.AddHandle(Thread, AccessMask.GenericAll).Handle;

            if (ProcessHandlePtr != 0 && Instance.IsRegionMapped(ProcessHandlePtr, (ulong)PointerSize))
                Instance.WinHelper.WritePointer(ProcessHandlePtr, ProcessHandle);

            if (ThreadHandlePtr != 0 && Instance.IsRegionMapped(ThreadHandlePtr, (ulong)PointerSize))
                Instance.WinHelper.WritePointer(ThreadHandlePtr, ThreadHandle);

            ulong ImageFileHandle = OpenImageFileForCreator(Instance, CreateInfo, Is64, Process);
            WriteCreateInfoSuccess(Instance, CreateInfo, Is64, ImageFileHandle, Process.Remote.PebAddress, Process.Remote.ProcessParameters);
            WriteClientIdAttribute(Instance, AttributeList, Process.PID, Thread.ThreadId);
            WriteImageInformationAttribute(Instance, AttributeList, Is64, Pending.Started.ImageInformation);

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void InheritJob(BinaryEmulator Instance, WinProcess Child, uint ProcessFlags)
        {
            const uint ProcessCreateFlagsBreakaway = 0x1;
            const uint JobLimitBreakawayOk = 0x800;
            const uint JobLimitSilentBreakawayOk = 0x1000;

            WinJob Job = Instance.WinHelper.WinProcesses.FirstOrDefault(p => p.PID == Instance.WinHelper.PID)?.Job;
            if (Job == null)
                return;

            bool Breakaway = (Job.LimitFlags & JobLimitSilentBreakawayOk) != 0 ||
                ((ProcessFlags & ProcessCreateFlagsBreakaway) != 0 && (Job.LimitFlags & JobLimitBreakawayOk) != 0);
            if (Breakaway)
                return;

            Child.Job = Job;
            if (!Job.ProcessIds.Contains(Child.PID))
                Job.ProcessIds.Add(Child.PID);
        }

        // NT: with WriteOutputOnExit the creator gets a handle to the image file.
        private static ulong OpenImageFileForCreator(BinaryEmulator Instance, ulong CreateInfo, bool Is64, WinProcess Process)
        {
            if (CreateInfo == 0)
                return 0;

            Span<byte> InitState = stackalloc byte[8];
            if (!Instance._emulator.ReadMemory(CreateInfo + (Is64 ? 0x10u : 0x08u), InitState))
                return 0;

            uint InitFlags = BinaryPrimitives.ReadUInt32LittleEndian(InitState);
            uint AdditionalFileAccess = BinaryPrimitives.ReadUInt32LittleEndian(InitState.Slice(4));
            if ((InitFlags & PsCreateInitWriteOutputOnExit) == 0)
                return 0;

            string Path = Instance.WinHelper.ResolveWindowsFilePath(Process.Path);
            if (string.IsNullOrEmpty(Path))
                return 0;

            NTSTATUS Status = NtOpenFile.OpenPath(Instance, Path, (AccessMask)(AdditionalFileAccess | ImageFileAccess), ImageFileShareAccess, ImageFileOpenOptions, false, out ulong Handle);
            if (Status != NTSTATUS.STATUS_SUCCESS && AdditionalFileAccess != 0)
                Status = NtOpenFile.OpenPath(Instance, Path, (AccessMask)ImageFileAccess, ImageFileShareAccess, ImageFileOpenOptions, false, out Handle);

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Utils.LogError($"[NtCreateUserProcess] Image file {Path} of process {Process.PID} could not be opened for its creator: {Status}.");
                return 0;
            }

            return Handle;
        }

        private static void WriteCreateInfoSuccess(BinaryEmulator Instance, ulong CreateInfo, bool Is64, ulong FileHandle, ulong PebAddress, ulong ProcessParameters)
        {
            uint StructSize = Is64 ? 0x58u : 0x48u;
            uint StateOffset = Is64 ? 0x08u : 0x04u;
            int FileHandleOffset = (Is64 ? 0x18 : 0x0C) - (int)StateOffset;
            int ParametersOffset = (Is64 ? 0x28 : 0x18) - (int)StateOffset;
            int ParametersWow64Offset = (Is64 ? 0x30 : 0x20) - (int)StateOffset;
            int PebOffset = (Is64 ? 0x38 : 0x28) - (int)StateOffset;
            int PebWow64Offset = (Is64 ? 0x40 : 0x30) - (int)StateOffset;

            if (CreateInfo == 0 || !Instance.IsRegionMapped(CreateInfo, StructSize))
                return;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(StructSize - StateOffset);
            Buffer.Clear();

            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, PsCreateSuccess);
            if (Is64)
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(FileHandleOffset, 8), FileHandle);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(FileHandleOffset, 4), (uint)FileHandle);

            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(ParametersOffset, 8), ProcessParameters);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(PebOffset, 8), PebAddress);

            if (!Is64)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(ParametersWow64Offset, 4), (uint)ProcessParameters);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(PebWow64Offset, 4), (uint)PebAddress);
            }

            Instance.WriteMemory(CreateInfo + StateOffset, Buffer);
        }

        private static void WriteImageInformationAttribute(BinaryEmulator Instance, ulong AttributeList, bool Is64, SECTION_IMAGE_INFORMATION ImageInformation)
        {
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeImageInfo, out ulong ValuePointer, out ulong Size))
                return;

            uint StructSize = SECTION_IMAGE_INFORMATION.SizeOf(Is64);
            if (ValuePointer == 0 || Size < StructSize || !Instance.IsRegionMapped(ValuePointer, StructSize))
                return;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(StructSize);
            ImageInformation.WriteTo(Buffer, Is64);

            Instance.WriteMemory(ValuePointer, Buffer);
        }

        private static void WriteClientIdAttribute(BinaryEmulator Instance, ulong AttributeList, uint ProcessId, uint ThreadId)
        {
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeClientId, out ulong ValuePointer, out ulong Size))
                return;

            int PointerSize = Instance.WinHelper.PointerSize;
            if (ValuePointer == 0 || Size < (ulong)(PointerSize * 2) || !Instance.IsRegionMapped(ValuePointer, Size))
                return;

            Instance.WinHelper.WritePointer(ValuePointer, ProcessId);
            Instance.WinHelper.WritePointer(ValuePointer + (ulong)PointerSize, ThreadId);
        }

        private static string ReadImageNameAttribute(BinaryEmulator Instance, ulong AttributeList)
        {
            if (!TryFindAttribute(Instance, AttributeList, PsAttributeImageName, out ulong ValuePointer, out ulong Size))
                return null;

            if (ValuePointer == 0 || Size == 0 || Size > 0x8000 || !Instance.IsRegionMapped(ValuePointer, Size))
                return null;

            return Instance._emulator.ReadMemoryString(ValuePointer, (int)Size, Encoding.Unicode)?.TrimEnd('\0');
        }

        private static bool TryFindAttribute(BinaryEmulator Instance, ulong AttributeList, ulong Attribute, out ulong ValuePointer, out ulong Size)
        {
            ValuePointer = 0;
            Size = 0;

            int PointerSize = Instance.WinHelper.PointerSize;
            int EntrySize = PointerSize * 4;

            if (AttributeList == 0 || !Instance.IsRegionMapped(AttributeList, (ulong)PointerSize))
                return false;

            ulong TotalLength = Instance.WinHelper.ReadPointer(AttributeList);
            if (TotalLength <= (uint)PointerSize)
                return false;

            ulong Count = (TotalLength - (ulong)PointerSize) / (ulong)EntrySize;
            if (Count == 0 || Count > MaxAttributes || !Instance.IsRegionMapped(AttributeList, TotalLength))
                return false;

            for (ulong i = 0; i < Count; i++)
            {
                ulong Entry = AttributeList + (ulong)PointerSize + i * (ulong)EntrySize;
                ulong EntryAttribute = Instance.WinHelper.ReadPointer(Entry);
                if (EntryAttribute != Attribute)
                    continue;

                Size = Instance.WinHelper.ReadPointer(Entry + (ulong)PointerSize);
                ValuePointer = Instance.WinHelper.ReadPointer(Entry + (ulong)(PointerSize * 2));
                return true;
            }

            return false;
        }
    }
}
