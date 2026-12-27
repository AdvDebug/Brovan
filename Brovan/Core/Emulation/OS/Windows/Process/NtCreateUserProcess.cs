using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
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
        private const ulong PsAttributeJobList = 19 | 0x20000;
        private const ulong PsAttributeErrorMode = 9 | 0x20000;
        private const ulong PsAttributeParentProcess = 0 | 0x20000 | 0x40000;

        private const uint ProcessCreateFlagsInheritHandles = 0x4;

        // NT: an attribute number may appear once, checked in a 64-bit mask, so a longer list always fails.
        private const int MaxAttributes = 64;

        private readonly record struct CreateAttribute(ulong Attribute, ulong Size, ulong ValuePointer);

        internal sealed record CreatorOutputs(ObjectHandleFlags ProcessHandleFlags, ObjectHandleFlags ThreadHandleFlags, ulong ClientId, ulong ImageInformation, WinJob[] Jobs);

        // NT (PspBuildCreateProcessContext): the whole list is copied, and a pseudo handle in it fails the create.
        private static NTSTATUS ReadHandleListAttribute(BinaryEmulator Instance, CreateAttribute[] Attributes, out ArraySegment<ulong> Handles)
        {
            NTSTATUS Status = ReadHandleArray(Instance, Attributes, PsAttributeHandleList, out Handles);
            for (int i = 0; i < Handles.Count; i++)
            {
                if ((int)(uint)Handles[i] < 0)
                {
                    ArrayPool<ulong>.Shared.Return(Handles.Array);
                    Handles = default;
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
                }
            }

            return Status;
        }

        // NT: the jobs are referenced here, so a handle that is closed during the launch changes nothing.
        private static NTSTATUS ReadJobListAttribute(BinaryEmulator Instance, CreateAttribute[] Attributes, out WinJob[] Jobs)
        {
            Jobs = Array.Empty<WinJob>();
            NTSTATUS Status = ReadHandleArray(Instance, Attributes, PsAttributeJobList, out ArraySegment<ulong> Handles);
            if (Handles.Array == null)
                return Status;

            try
            {
                Jobs = new WinJob[Handles.Count];
                for (int i = 0; i < Jobs.Length && Status == NTSTATUS.STATUS_SUCCESS; i++)
                    Status = Instance.WinHelper.ReferenceObjectByHandle(Handles[i], AccessMask.JobObjectAssignProcess, out Jobs[i]);

                return Status;
            }
            finally
            {
                ArrayPool<ulong>.Shared.Return(Handles.Array);
            }
        }

        private static NTSTATUS ReadHandleArray(BinaryEmulator Instance, CreateAttribute[] Attributes, ulong Attribute, out ArraySegment<ulong> Handles)
        {
            Handles = default;
            if (!TryFindAttribute(Attributes, Attribute, out ulong ValuePointer, out ulong Size))
                return NTSTATUS.STATUS_SUCCESS;

            int PointerSize = Instance.WinHelper.PointerSize;
            ulong Count = Size / (ulong)PointerSize;
            if (Size == 0 || Size % (ulong)PointerSize != 0 || Count > uint.MaxValue)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Count > MemoryBudget.PooledIoBytes / sizeof(ulong))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            if (!Instance.IsAccessible(ValuePointer, Size, false))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong[] Rented = ArrayPool<ulong>.Shared.Rent((int)Count);
            bool Kept = false;
            try
            {
                Span<ulong> Entries = Rented.AsSpan(0, (int)Count);
                Span<byte> Raw = MemoryMarshal.AsBytes(Entries).Slice(0, (int)Size);
                if (!Instance.ReadMemory(ValuePointer, Raw))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                // Widened from the last entry, so no entry is overwritten before it is read.
                if (PointerSize == 4)
                {
                    for (int i = Entries.Length - 1; i >= 0; i--)
                        Entries[i] = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(i * 4));
                }

                Handles = new ArraySegment<ulong>(Rented, 0, (int)Count);
                Kept = true;
                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                if (!Kept)
                    ArrayPool<ulong>.Shared.Return(Rented);
            }
        }

        // Brovan does not model inheriting from the handle table of another parent.
        private static NTSTATUS CheckListParent(BinaryEmulator Instance, CreateAttribute[] Attributes)
        {
            if (!TryFindAttribute(Attributes, PsAttributeParentProcess, out ulong ParentHandle, out _) || HandleManager.IsCurrentProcessPseudoHandle(ParentHandle))
                return NTSTATUS.STATUS_SUCCESS;

            NTSTATUS Status = Instance.WinHelper.ResolveProcessHandle(ParentHandle, AccessMask.ProcessCreateProcess, out WinProcess Parent);
            if (Status != NTSTATUS.STATUS_SUCCESS || Instance.WinHelper.IsOwnProcess(Parent))
                return Status;

            Instance.TriggerEventMessage("[-] NtCreateUserProcess: a handle list for a child of another parent is not supported.", LogFlags.Issues);
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }

        // NT probes an output attribute for write when it captures the list.
        private static NTSTATUS FindOutputAttribute(BinaryEmulator Instance, CreateAttribute[] Attributes, ulong Attribute, uint Needed, out ulong ValuePointer)
        {
            if (!TryFindAttribute(Attributes, Attribute, out ValuePointer, out ulong Size) || ValuePointer == 0 || Size < Needed)
            {
                ValuePointer = 0;
                return NTSTATUS.STATUS_SUCCESS;
            }

            return Instance.IsAccessible(ValuePointer, Needed, true) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // NT reads only the Attributes field of these object attributes.
        private static NTSTATUS ReadHandleFlagsField(BinaryEmulator Instance, ulong ObjectAttributesPtr, out ObjectHandleFlags Flags)
        {
            Flags = ObjectHandleFlags.None;
            if (ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if ((ObjectAttributesPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            ulong Field = ObjectAttributesPtr + (Instance.WinHelper.PointerSize == 8 ? 0x18UL : 0x0CUL);
            if (!Instance.IsAccessible(Field, 4, false) || !Instance.WinHelper.TryReadUInt32(Field, out uint Attributes))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: the child takes the creator's mode unless CREATE_DEFAULT_ERROR_MODE passes one.
        private static uint ReadErrorMode(BinaryEmulator Instance, CreateAttribute[] Attributes)
        {
            Span<byte> Value = stackalloc byte[4];
            if (!TryFindAttribute(Attributes, PsAttributeErrorMode, out ulong ValuePointer, out ulong Size) || Size < 4
                || !Instance.ReadMemory(ValuePointer, Value))
                return Instance.WinHelper.DefaultHardErrorMode;

            return BinaryPrimitives.ReadUInt32LittleEndian(Value);
        }

        // PS_STD_HANDLE_INFO. The state is the low two bits of its first ULONG, the subsystem the second ULONG.
        private static uint ReadStdHandleState(BinaryEmulator Instance, CreateAttribute[] Attributes, out uint Subsystem)
        {
            Subsystem = 0;
            if (!TryFindAttribute(Attributes, PsAttributeStdHandleInfo, out ulong ValuePointer, out ulong Size))
                return 0;

            if (ValuePointer == 0 || Size < 8)
                return 0;

            Subsystem = Instance._emulator.ReadMemoryUInt(ValuePointer + 4);
            return Instance._emulator.ReadMemoryUInt(ValuePointer) & 3;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            bool RetriesAdmission = false;
            try
            {
                return Create(Instance, out RetriesAdmission);
            }
            finally
            {
                // The mark of a launch that missed the session lock lives only across the park that runs the launch again.
                if (!RetriesAdmission)
                    Instance.WinHelper.ClearBusyLaunch();
            }
        }

        /// <param name="RetriesAdmission">Set when the call parked to run its admission again, because the session lock was held.</param>
        private static NTSTATUS Create(BinaryEmulator Instance, out bool RetriesAdmission)
        {
            RetriesAdmission = false;
            Task<GuestProcessLauncher.PendingLaunch> Started = Instance.WinHelper.TakeRetriedHostWork<Task<GuestProcessLauncher.PendingLaunch>>();
            if (Started != null)
                return Finish(Instance, Started.Result);

            Task<SharedPublication> Published = Instance.WinHelper.TakeRetriedHostWork<Task<SharedPublication>>();
            if (Published != null)
            {
                Published.Result.Dropped = null;
                return Published.Result.Resume(Published.Result);
            }

            ulong ProcessParameters = Instance.WinHelper.GetArg(8);
            ulong AttributeList = Instance.WinHelper.GetArg(10);

            if (ProcessParameters == 0 || !Instance.IsRegionMapped(ProcessParameters, 0x40))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS CaptureStatus = ReadHandleFlagsField(Instance, Instance.WinHelper.GetArg(4), out ObjectHandleFlags ProcessHandleFlags);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            CaptureStatus = ReadHandleFlagsField(Instance, Instance.WinHelper.GetArg(5), out ObjectHandleFlags ThreadHandleFlags);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            CaptureStatus = CaptureAttributes(Instance, AttributeList, out CreateAttribute[] Attributes);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;
            CaptureStatus = FindOutputAttribute(Instance, Attributes, PsAttributeClientId, (uint)Instance.WinHelper.PointerSize * 2, out ulong ClientIdOutput);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            CaptureStatus = FindOutputAttribute(Instance, Attributes, PsAttributeImageInfo, SECTION_IMAGE_INFORMATION.SizeOf(Is64), out ulong ImageInformationOutput);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            CaptureStatus = ReadJobListAttribute(Instance, Attributes, out WinJob[] Jobs);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            string ImageNameHint = ReadImageNameAttribute(Instance, Attributes);

            // THREAD_CREATE_FLAGS_CREATE_SUSPENDED, the creator wants to act on the process before it runs.
            bool StartSuspended = (Instance.WinHelper.GetArg(7) & 1) != 0;

            uint ProcessFlags = (uint)Instance.WinHelper.GetArg(6);
            bool InheritHandles = (ProcessFlags & ProcessCreateFlagsInheritHandles) != 0;
            NTSTATUS ListStatus = ReadHandleListAttribute(Instance, Attributes, out ArraySegment<ulong> HandleList);
            if (ListStatus != NTSTATUS.STATUS_SUCCESS)
                return ListStatus;

            bool Admitted = false;
            try
            {
                if (HandleList.Array != null && !InheritHandles)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (HandleList.Array != null)
                {
                    NTSTATUS ParentStatus = CheckListParent(Instance, Attributes);
                    if (ParentStatus != NTSTATUS.STATUS_SUCCESS)
                        return ParentStatus;
                }

                uint StdHandleState = ReadStdHandleState(Instance, Attributes, out uint StdHandleSubsystem);

                NTSTATUS EnvironmentStatus = ProcessInheritance.ReadEnvironment(Instance, ProcessParameters, out byte[] Environment);
                if (EnvironmentStatus != NTSTATUS.STATUS_SUCCESS)
                    return EnvironmentStatus;

                if (!StartupParameters.TryRead(Instance, ProcessParameters, out StartupParameters Startup))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                ulong TokenHandle = TryFindAttribute(Attributes, PsAttributeToken, out ulong NamedToken, out _) ? NamedToken : 0;
                NTSTATUS TokenStatus = GuestProcessLauncher.ResolveLaunchToken(Instance, TokenHandle, Instance.WinHelper.OwnProcess, out WinToken Launch);
                if (TokenStatus != NTSTATUS.STATUS_SUCCESS)
                    return TokenStatus;

                NTSTATUS JobStatus = FindInheritedJob(Instance, ProcessFlags, out _);
                if (JobStatus != NTSTATUS.STATUS_SUCCESS)
                    return JobStatus;

                uint HardErrorMode = ReadErrorMode(Instance, Attributes);

                // A launch that fails these checks shares nothing.
                if (!GuestProcessLauncher.TryAdmitLaunch(Instance, ProcessParameters, ImageNameHint, StartSuspended, Launch, out LaunchRequest Request,
                        out LaunchAdmission Admission, out NTSTATUS AdmitStatus))
                {
                    // An admission is pending only when it parked for the session lock.
                    RetriesAdmission = AdmitStatus == NTSTATUS.STATUS_PENDING;
                    return AdmitStatus;
                }

                Admitted = true;

                // The rest runs now, or when the tickets of the shared objects are here. Then it reads only the standard handles from guest memory again.
                NTSTATUS Start(ArraySegment<ulong> Listed, SharedPublication Publication)
                {
                    LaunchHolds Holds = new LaunchHolds();
                    GuestProcessLauncher.InheritRecordBuilder InheritRecordFor = (uint ImageSubsystem, byte[] Identity, out NTSTATUS Refusal) => ProcessInheritance.Build(
                        Instance, ProcessParameters, Environment, Startup, InheritHandles, Listed, StdHandleState, StdHandleSubsystem, ImageSubsystem, Identity,
                        HardErrorMode, StartSuspended, Instance.WinHelper.PID, Instance.WinHelper.Background, Holds, Publication, out Refusal);

                    if (!GuestProcessLauncher.TryBeginLaunch(Instance, Request with { SpawnToken = Publication?.SpawnToken ?? 0 }, Admission, ProcessFlags, InheritRecordFor, Holds,
                            out GuestProcessLauncher.PendingLaunch Pending, out NTSTATUS Status))
                    {
                        Publication?.End(Instance);
                        return Status;
                    }

                    Pending.Outputs = new CreatorOutputs(ProcessHandleFlags, ThreadHandleFlags, ClientIdOutput, ImageInformationOutput, Jobs);
                    Pending.Publication = Publication;
                    if (Instance.WinHelper.TryRetrySyscallWhenDone(Pending.Startup))
                        return NTSTATUS.STATUS_PENDING;

                    Pending.Cancel();
                    Publication?.End(Instance);
                    return NTSTATUS.STATUS_UNSUCCESSFUL;
                }

                List<IHandleObject> Selected = new List<IHandleObject>();
                SharedPublication Carried = ProcessInheritance.TrySelectObjects(Instance, ProcessParameters, InheritHandles, HandleList, StdHandleState, Selected)
                    ? SharedPublication.TryBegin(Instance, Selected)
                    : null;
                if (Carried == null)
                {
                    Admitted = false;
                    return Start(HandleList, null);
                }

                // The rented list goes back when this call returns, so the second run reads a copy.
                ArraySegment<ulong> Kept = HandleList.Array != null ? new ArraySegment<ulong>(HandleList.ToArray()) : default;
                Carried.Resume = Publication => Start(Kept, Publication);
                Carried.Dropped = GuestProcessLauncher.CancelAdmission;
                Admitted = false;
                if (Instance.WinHelper.TryRetrySyscallWhenDone(Carried.Done))
                    return NTSTATUS.STATUS_PENDING;

                ((IAbandonableWork)Carried).Abandon();
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }
            finally
            {
                if (Admitted)
                    GuestProcessLauncher.CancelAdmission();

                if (HandleList.Array != null)
                    ArrayPool<ulong>.Shared.Return(HandleList.Array);
            }
        }

        private static NTSTATUS Finish(BinaryEmulator Instance, GuestProcessLauncher.PendingLaunch Pending)
        {
            ulong ProcessHandlePtr = Instance.WinHelper.GetArg(0);
            ulong ThreadHandlePtr = Instance.WinHelper.GetArg(1);
            ulong CreateInfo = Instance.WinHelper.GetArg(9);
            CreatorOutputs Outputs = Pending.Outputs;

            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;
            int PointerSize = Instance.WinHelper.PointerSize;

            ThreadTicket InitialThread = Pending.TakeInitialThread();
            bool Finished = GuestProcessLauncher.TryFinishLaunch(Instance, Pending, out WinProcess Process, out NTSTATUS Status);
            Pending.Publication?.End(Instance);
            if (!Finished)
            {
                Instance.WinHelper.RemoteThreads.Cancel(InitialThread);
                return Status;
            }

            WinRemoteThread Thread = Instance.WinHelper.RemoteThreads.Open(Process.Remote, Process.MainThreadId != 0 ? Process.MainThreadId : Process.PID, InitialThread);
            Thread.SuspendCount = Pending.Prepared.Request.StartSuspended ? 1 : 0;
            Thread.Initial = true;

            Instance.WinHelper.WinProcesses.Add(Process);
            Status = AssignJobs(Instance, Process, Pending);

            ulong ProcessHandle = Instance.WinHelper.HandleManager.AddHandle(Process, AccessMask.ProcessAllAccess, Outputs.ProcessHandleFlags).Handle;
            ulong ThreadHandle = Instance.WinHelper.HandleManager.AddHandle(Thread, AccessMask.ThreadAllAccess, Outputs.ThreadHandleFlags).Handle;
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Process.Remote.Terminate((uint)Status);
                Instance.WinHelper.CloseHandle(ThreadHandle);
                Instance.WinHelper.CloseHandle(ProcessHandle);
                return Status;
            }

            if (ProcessHandlePtr != 0 && Instance.IsRegionMapped(ProcessHandlePtr, (ulong)PointerSize))
                Instance.WinHelper.WritePointer(ProcessHandlePtr, ProcessHandle);

            if (ThreadHandlePtr != 0 && Instance.IsRegionMapped(ThreadHandlePtr, (ulong)PointerSize))
                Instance.WinHelper.WritePointer(ThreadHandlePtr, ThreadHandle);

            ulong ImageFileHandle = OpenImageFileForCreator(Instance, CreateInfo, Is64, Process);
            WriteCreateInfoSuccess(Instance, CreateInfo, Is64, ImageFileHandle, Process);
            if (Outputs.ClientId != 0)
            {
                Instance.WinHelper.WritePointer(Outputs.ClientId, Process.PID);
                Instance.WinHelper.WritePointer(Outputs.ClientId + (ulong)PointerSize, Thread.ThreadId);
            }

            if (Outputs.ImageInformation != 0)
            {
                Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(SECTION_IMAGE_INFORMATION.SizeOf(Is64));
                Pending.Started.ImageInformation.WriteTo(Buffer, Is64);
                Instance.WriteMemory(Outputs.ImageInformation, Buffer);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS AssignJobs(BinaryEmulator Instance, WinProcess Process, GuestProcessLauncher.PendingLaunch Pending)
        {
            NTSTATUS Status = FindInheritedJob(Instance, Pending.ProcessFlags, out WinJob Inherited);
            if (Status == NTSTATUS.STATUS_SUCCESS && Inherited != null)
                Status = Inherited.Assign(Process);

            foreach (WinJob Listed in Pending.Outputs.Jobs)
            {
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    break;

                Status = Listed.Assign(Process);
            }

            if (Process.Job != null)
                Instance.WinHelper.PublishJobMembers();

            return Status;
        }

        // NT: PspImplicitAssignProcessToJob.
        private static NTSTATUS FindInheritedJob(BinaryEmulator Instance, uint ProcessFlags, out WinJob Job)
        {
            const uint ProcessCreateFlagsBreakaway = 0x1;
            const uint JobLimitBreakawayOk = 0x800;
            const uint JobLimitSilentBreakawayOk = 0x1000;

            WinJob Own = Instance.WinHelper.OwnProcess?.Job;
            uint LeavesOn = JobLimitSilentBreakawayOk | ((ProcessFlags & ProcessCreateFlagsBreakaway) != 0 ? JobLimitBreakawayOk : 0);
            Job = Own;
            while (Job != null && (Job.LimitFlags & LeavesOn) != 0)
                Job = Job.Parent;

            if (Job == null)
                return NTSTATUS.STATUS_SUCCESS;

            if ((ProcessFlags & ProcessCreateFlagsBreakaway) != 0 && ReferenceEquals(Job, Own))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            return Job.CheckRoom(null);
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

            NTSTATUS Status = NtOpenFile.OpenPath(Instance, Path, NtCreateFile.MapGenericAccess(AdditionalFileAccess | ImageFileAccess), ImageFileShareAccess, ImageFileOpenOptions, false, out ulong Handle);
            if (Status != NTSTATUS.STATUS_SUCCESS && AdditionalFileAccess != 0)
                Status = NtOpenFile.OpenPath(Instance, Path, (AccessMask)ImageFileAccess, ImageFileShareAccess, ImageFileOpenOptions, false, out Handle);

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Utils.LogError($"[NtCreateUserProcess] Image file {Path} of process {Process.PID} could not be opened for its creator: {Status}.");
                return 0;
            }

            return Handle;
        }

        private static void WriteCreateInfoSuccess(BinaryEmulator Instance, ulong CreateInfo, bool Is64, ulong FileHandle, WinProcess Process)
        {
            bool Wow64 = Process.Arch == BinaryArchitecture.x86;
            ulong Peb = Process.Remote.PebAddress;
            ulong Parameters = Process.Remote.ProcessParameters;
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

            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(ParametersOffset, 8), Wow64 ? Peb - Guests.WindowsGuest.NativeParametersBelow : Parameters);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(PebOffset, 8), Wow64 ? Peb - Guests.WindowsGuest.NativePebBelow : Peb);

            if (Wow64)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(ParametersWow64Offset, 4), (uint)Parameters);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(PebWow64Offset, 4), (uint)Peb);
            }

            Instance.WriteMemory(CreateInfo + StateOffset, Buffer);
        }

        private static string ReadImageNameAttribute(BinaryEmulator Instance, CreateAttribute[] Attributes)
        {
            if (!TryFindAttribute(Attributes, PsAttributeImageName, out ulong ValuePointer, out ulong Size))
                return null;

            if (ValuePointer == 0 || Size == 0 || Size > 0x8000 || !Instance.IsRegionMapped(ValuePointer, Size))
                return null;

            return Instance._emulator.ReadMemoryString(ValuePointer, (int)Size, Encoding.Unicode)?.TrimEnd('\0');
        }

        // NT (PspBuildCreateProcessContext): the list holds at least one whole entry.
        private static NTSTATUS CaptureAttributes(BinaryEmulator Instance, ulong AttributeList, out CreateAttribute[] Attributes)
        {
            Attributes = Array.Empty<CreateAttribute>();
            if (AttributeList == 0)
                return NTSTATUS.STATUS_SUCCESS;

            int PointerSize = Instance.WinHelper.PointerSize;
            int EntrySize = PointerSize * 4;
            if (!Instance.IsAccessible(AttributeList, (ulong)PointerSize, false) || !Instance.WinHelper.TryReadPointer(AttributeList, out ulong TotalLength))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (TotalLength < (ulong)(PointerSize + EntrySize) || (TotalLength - (ulong)PointerSize) % (ulong)EntrySize != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Count = (TotalLength - (ulong)PointerSize) / (ulong)EntrySize;
            if (Count > MaxAttributes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Raw = stackalloc byte[MaxAttributes * 32];
            Raw = Raw.Slice(0, (int)Count * EntrySize);
            if (!Instance.IsAccessible(AttributeList + (ulong)PointerSize, (ulong)Raw.Length, false) || !Instance.ReadMemory(AttributeList + (ulong)PointerSize, Raw))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Attributes = new CreateAttribute[Count];
            for (int i = 0; i < (int)Count; i++)
            {
                Span<byte> Entry = Raw.Slice(i * EntrySize, EntrySize);
                Attributes[i] = PointerSize == 8
                    ? new CreateAttribute(BinaryPrimitives.ReadUInt64LittleEndian(Entry), BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(8)), BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(16)))
                    : new CreateAttribute(BinaryPrimitives.ReadUInt32LittleEndian(Entry), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4)), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(8)));
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool TryFindAttribute(CreateAttribute[] Attributes, ulong Attribute, out ulong ValuePointer, out ulong Size)
        {
            foreach (CreateAttribute Entry in Attributes)
            {
                if (Entry.Attribute != Attribute)
                    continue;

                Size = Entry.Size;
                ValuePointer = Entry.ValuePointer;
                return true;
            }

            ValuePointer = 0;
            Size = 0;
            return false;
        }
    }
}
