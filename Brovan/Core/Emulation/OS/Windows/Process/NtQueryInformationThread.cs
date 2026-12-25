using System.Buffers.Binary;
using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryInformationThread : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ThreadHandle = Instance.WinHelper.GetArg(0);
            uint ThreadInformationClass = (uint)Instance.WinHelper.GetArg(1);
            ulong ThreadInformation = Instance.WinHelper.GetArg(2);
            uint ThreadInformationLength = (uint)Instance.WinHelper.GetArg(3);
            ulong ReturnLengthPtr = Instance.WinHelper.GetArg(4);

            if (ReturnLengthPtr != 0 && !Instance.IsRegionMapped(ReturnLengthPtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            EmulatedThread ThreadObj = ResolveThreadFromHandle(Instance, ThreadHandle);
            if (ThreadObj == null)
                return QueryRemote(Instance, ThreadHandle, (THREADINFOCLASS)ThreadInformationClass, new Destination(ThreadInformation, ThreadInformationLength, ReturnLengthPtr));

            if (ThreadInformation != 0 && ThreadInformationLength != 0)
            {
                if (!Instance.IsRegionMapped(ThreadInformation, ThreadInformationLength))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            bool Is64 = Instance.WinHelper.PointerSize == 8;

            void WriteReturnLength(uint Length)
            {
                if (ReturnLengthPtr != 0)
                    Instance._emulator.WriteMemory(ReturnLengthPtr, Length);
            }

            NTSTATUS ValidateOutputBuffer(uint RequiredSize)
            {
                WriteReturnLength(RequiredSize);

                if (ThreadInformation == 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (ThreadInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                if (!Instance.IsRegionMapped(ThreadInformation, RequiredSize))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS WriteExact(Span<byte> Record)
            {
                if (ThreadInformationLength != (uint)Record.Length)
                    return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                if (ThreadInformation == 0 || !Instance.WriteMemory(ThreadInformation, Record))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                WriteReturnLength((uint)Record.Length);
                return NTSTATUS.STATUS_SUCCESS;
            }

            switch ((THREADINFOCLASS)ThreadInformationClass)
            {
                case THREADINFOCLASS.ThreadBasicInformation:
                    {
                        return BasicInformation.Of(Instance, ThreadObj).Write(Instance, Instance.WinHelper.PID, ThreadObj.ThreadId,
                            new Destination(ThreadInformation, ThreadInformationLength, ReturnLengthPtr));
                    }

                case THREADINFOCLASS.ThreadTimes:
                    {
                        Instance.WinHelper.GetThreadTimes(ThreadObj, out long CreateTime, out long ExitTime, out long KernelTime, out long UserTime);

                        Span<byte> Times = stackalloc byte[0x20];
                        BinaryPrimitives.WriteInt64LittleEndian(Times.Slice(0x00, 8), CreateTime);
                        BinaryPrimitives.WriteInt64LittleEndian(Times.Slice(0x08, 8), ExitTime);
                        BinaryPrimitives.WriteInt64LittleEndian(Times.Slice(0x10, 8), KernelTime);
                        BinaryPrimitives.WriteInt64LittleEndian(Times.Slice(0x18, 8), UserTime);
                        return WriteExact(Times);
                    }

                case THREADINFOCLASS.ThreadAmILastThread:
                    {
                        NTSTATUS Status = ValidateOutputBuffer(4);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        uint IsLast = HasOtherLiveThread(Instance, ThreadObj) ? 0u : 1u;
                        if (!Instance._emulator.WriteMemory(ThreadInformation, IsLast))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadQuerySetWin32StartAddress:
                    {
                        NTSTATUS Status = ValidateOutputBuffer((uint)Instance.WinHelper.PointerSize);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance.WinHelper.WritePointer(ThreadInformation, ThreadObj.StartAddress))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadAffinityMask:
                    {
                        NTSTATUS Status = ValidateOutputBuffer((uint)Instance.WinHelper.PointerSize);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance.WinHelper.WritePointer(ThreadInformation, AffinityOf(Instance, ThreadObj)))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadPriorityBoost:
                    {
                        NTSTATUS Status = ValidateOutputBuffer(4);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance._emulator.WriteMemory(ThreadInformation, ThreadObj.DisablePriorityBoost ? 1u : 0u))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadIsIoPending:
                case THREADINFOCLASS.ThreadDynamicCodePolicyInfo:
                    {
                        NTSTATUS Status = ValidateOutputBuffer(4);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance._emulator.WriteMemory(ThreadInformation, 0u))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadIsTerminated:
                    {
                        NTSTATUS Status = ValidateOutputBuffer(4);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        uint IsTerminated = ThreadObj.State == EmulatedThreadState.Terminated ? 1u : 0u;
                        if (!Instance._emulator.WriteMemory(ThreadInformation, IsTerminated))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadUmsInformation:
                    {
                        NTSTATUS Status = ValidateOutputBuffer((uint)Instance.WinHelper.PointerSize);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance.WinHelper.WritePointer(ThreadInformation, 0UL))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadHideFromDebugger:
                    {
                        NTSTATUS Status = ValidateOutputBuffer(1);
                        if (Status != NTSTATUS.STATUS_SUCCESS)
                            return Status;

                        if (!Instance.WinHelper.WriteByte(ThreadInformation, WinEmulatedThread.GetState(ThreadObj).HiddenFromDebugger ? (byte)1 : (byte)0))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadIoPriority:
                case THREADINFOCLASS.ThreadPagePriority:
                    {
                        if (ThreadInformationLength != sizeof(uint))
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        if ((ThreadInformation & 3) != 0)
                            return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

                        if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadQueryLimitedInformation))
                            return NTSTATUS.STATUS_ACCESS_DENIED;

                        WindowsThreadState State = WinEmulatedThread.GetState(ThreadObj);
                        Span<byte> Priority = stackalloc byte[sizeof(uint)];
                        BinaryPrimitives.WriteUInt32LittleEndian(Priority,
                            (THREADINFOCLASS)ThreadInformationClass == THREADINFOCLASS.ThreadIoPriority ? State.IoPriority : State.PagePriority);
                        return WriteExact(Priority);
                    }

                case THREADINFOCLASS.ThreadPowerThrottlingState:
                    {
                        // WOW64 converts the set of this class and not the query.
                        if (!Is64)
                            return NTSTATUS.STATUS_INVALID_INFO_CLASS;

                        Span<byte> Throttling = stackalloc byte[NtSetInformationThread.PowerThrottlingBytes];
                        if (ThreadInformationLength != (uint)Throttling.Length)
                        {
                            WriteReturnLength((uint)Throttling.Length);
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
                        }

                        if ((ThreadInformation & 3) != 0)
                            return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

                        if (!Instance.ReadMemory(ThreadInformation, Throttling))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        if (BinaryPrimitives.ReadUInt32LittleEndian(Throttling) != NtSetInformationThread.PowerThrottlingVersion)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadQueryInformation))
                            return NTSTATUS.STATUS_ACCESS_DENIED;

                        WindowsThreadState State = WinEmulatedThread.GetState(ThreadObj);
                        BinaryPrimitives.WriteUInt32LittleEndian(Throttling.Slice(4), State.ThrottledControls);
                        BinaryPrimitives.WriteUInt32LittleEndian(Throttling.Slice(8), State.ThrottledState);
                        return WriteExact(Throttling);
                    }

                case THREADINFOCLASS.ThreadIdealProcessorEx:
                    {
                        // PROCESSOR_NUMBER: Group, Number, Reserved.
                        Span<byte> Processor = stackalloc byte[4];
                        Processor.Clear();
                        Processor[2] = (byte)(WinEmulatedThread.GetState(ThreadObj).IdealProcessor % Instance.WinHelper.ProcessorCount);
                        return WriteExact(Processor);
                    }

                case THREADINFOCLASS.ThreadGroupInformation:
                    {
                        Span<byte> Group = stackalloc byte[Is64 ? 0x10 : 0x0C];
                        Group.Clear();
                        if (Is64)
                            BinaryPrimitives.WriteUInt64LittleEndian(Group, AffinityOf(Instance, ThreadObj));
                        else
                            BinaryPrimitives.WriteUInt32LittleEndian(Group, (uint)AffinityOf(Instance, ThreadObj));
                        return WriteExact(Group);
                    }

                case THREADINFOCLASS.ThreadSuspendCount:
                    {
                        Span<byte> Count = stackalloc byte[4];
                        BinaryPrimitives.WriteInt32LittleEndian(Count, ThreadObj.SuspendCount);
                        return WriteExact(Count);
                    }

                case THREADINFOCLASS.ThreadCycleTime:
                    {
                        Instance.WinHelper.GetThreadTimes(ThreadObj, out _, out _, out long KernelTime, out long UserTime);
                        ulong Cycles = WinSysHelper.TimeToCycles(KernelTime + UserTime);

                        Span<byte> CycleTime = stackalloc byte[0x10];
                        BinaryPrimitives.WriteUInt64LittleEndian(CycleTime.Slice(0x00, 8), Cycles);
                        BinaryPrimitives.WriteUInt64LittleEndian(CycleTime.Slice(0x08, 8), Cycles);
                        return WriteExact(CycleTime);
                    }

                case THREADINFOCLASS.ThreadNameInformation:
                    {
                        string Description = WinEmulatedThread.GetState(ThreadObj).Description ?? string.Empty;
                        uint HeaderSize = Is64 ? 0x10u : 0x08u;
                        uint NameBytes = (uint)Description.Length * 2;
                        uint RequiredSize = HeaderSize + NameBytes;

                        WriteReturnLength(RequiredSize);
                        if (ThreadInformation == 0 || ThreadInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Record = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                        Record.Clear();
                        BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x00, 2), (ushort)NameBytes);
                        BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x02, 2), (ushort)NameBytes);

                        if (NameBytes != 0)
                        {
                            if (Is64)
                                BinaryPrimitives.WriteUInt64LittleEndian(Record.Slice(0x08, 8), ThreadInformation + HeaderSize);
                            else
                                BinaryPrimitives.WriteUInt32LittleEndian(Record.Slice(0x04, 4), (uint)(ThreadInformation + HeaderSize));

                            Encoding.Unicode.GetBytes(Description.AsSpan(), Record.Slice((int)HeaderSize, (int)NameBytes));
                        }

                        return Instance.WriteMemory(ThreadInformation, Record) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
                    }

                default:
                    if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                        Instance.TriggerEventMessage($"[!] NtQueryInformationThread: Unsupported class=0x{ThreadInformationClass:X}, len=0x{ThreadInformationLength:X}", LogFlags.Issues);
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
            }
        }

        private static ulong AffinityOf(BinaryEmulator Instance, EmulatedThread Thread)
        {
            ulong Affinity = Thread.AffinityMask & Instance.WinHelper.ProcessAffinityMask;
            return Affinity != 0 ? Affinity : Instance.WinHelper.ProcessAffinityMask;
        }

        internal readonly record struct Destination(ulong Address, uint Length, ulong ReturnLength);

        // BasePriority is the increment over the process class, as NT reports it.
        internal readonly record struct BasicInformation(uint ExitStatus, ulong Teb, ulong Affinity, int Priority, int BasePriority)
        {
            internal const int PackedBytes = 28;

            internal static BasicInformation Of(BinaryEmulator Instance, EmulatedThread Thread)
            {
                bool Ended = Thread.State == EmulatedThreadState.Terminated;
                return new BasicInformation(Ended ? unchecked((uint)Thread.ExitCode) : (uint)NTSTATUS.STATUS_PENDING, Ended ? 0 : WinEmulatedThread.GetState(Thread).Teb,
                    AffinityOf(Instance, Thread), Thread.EffectivePriority, Instance.WinHelper.QueryThreadBasePriorityIncrement(Thread));
            }

            internal int Pack(Span<byte> Output)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Output, ExitStatus);
                BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(4), Priority);
                BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(8), BasePriority);
                BinaryPrimitives.WriteUInt64LittleEndian(Output.Slice(12), Teb);
                BinaryPrimitives.WriteUInt64LittleEndian(Output.Slice(20), Affinity);
                return PackedBytes;
            }

            internal static BasicInformation Unpack(ReadOnlySpan<byte> Input) => new BasicInformation(BinaryPrimitives.ReadUInt32LittleEndian(Input),
                BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(12)), BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(20)),
                BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(4)), BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(8)));

            internal NTSTATUS Write(BinaryEmulator Instance, uint ProcessId, uint ThreadId, in Destination To)
            {
                bool Is64 = Instance.WinHelper.PointerSize == 8;
                uint RequiredSize = Is64 ? 0x30u : 0x1Cu;
                if (To.ReturnLength != 0)
                    Instance.WinHelper.WriteUInt32(To.ReturnLength, RequiredSize);

                if (To.Address == 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (To.Length < RequiredSize)
                    return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                Span<byte> Buffer = stackalloc byte[(int)RequiredSize];
                Buffer.Clear();
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer, ExitStatus);
                if (Is64)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x08), Teb);
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x10), ProcessId);
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x18), ThreadId);
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x20), Affinity);
                    BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x28), Priority);
                    BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x2C), BasePriority);
                }
                else
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x04), (uint)Teb);
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08), ProcessId);
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x0C), ThreadId);
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x10), (uint)Affinity);
                    BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x14), Priority);
                    BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x18), BasePriority);
                }

                return Instance.WriteMemory(To.Address, Buffer) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }
        }

        private static NTSTATUS QueryRemote(BinaryEmulator Instance, ulong ThreadHandle, THREADINFOCLASS Class, in Destination To)
        {
            WinRemoteThread Remote = Instance.WinHelper.HandleManager.GetObjectByHandle<WinRemoteThread>(ThreadHandle);
            if (Remote == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadQueryLimitedInformation))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Class != THREADINFOCLASS.ThreadBasicInformation)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] NtQueryInformationThread: {Class} of a thread in another process is not answered.", LogFlags.Issues);
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            return Remote.HasEnded ? RemoteQuery.WriteLast(Instance, Remote, To) : RemoteCalls.Start(Instance, new RemoteQuery(Remote, To));
        }

        private sealed class RemoteQuery : RemoteCall
        {
            private readonly WinRemoteThread Remote;
            private readonly Destination To;

            internal RemoteQuery(WinRemoteThread Remote, in Destination To)
                : base(Remote.Process, SessionOperation.QueryThread, Remote.ThreadId, 0, Array.Empty<byte>(), BasicInformation.PackedBytes)
            {
                this.Remote = Remote;
                this.To = To;
            }

            internal static NTSTATUS WriteLast(BinaryEmulator Instance, WinRemoteThread Remote, in Destination To)
                => Remote.Last.Write(Instance, Remote.Process.ProcessId, Remote.ThreadId, To);

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                // A call that was not parked has no thread and runs on the current one.
                if (Thread != null && !IsLive)
                    return Final;

                if (Remote.HasEnded)
                    return WriteLast(Instance, Remote, To);

                if (Final != NTSTATUS.STATUS_SUCCESS || Answer.Length < BasicInformation.PackedBytes)
                    return Final != NTSTATUS.STATUS_SUCCESS ? Final : NTSTATUS.STATUS_UNSUCCESSFUL;

                return BasicInformation.Unpack(Answer).Write(Instance, Target.ProcessId, Remote.ThreadId, To);
            }
        }

        private static EmulatedThread ResolveThreadFromHandle(BinaryEmulator Instance, ulong ThreadHandle)
        {
            if (HandleManager.IsCurrentThreadPseudoHandle(ThreadHandle))
                return Instance.CurrentThread;

            return Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(ThreadHandle);
        }

        private static bool HasOtherLiveThread(BinaryEmulator Instance, EmulatedThread CurrentThread)
        {
            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Thread == null)
                    continue;

                if (CurrentThread != null && Thread.ThreadId == CurrentThread.ThreadId)
                    continue;

                if (Thread.State != EmulatedThreadState.Terminated)
                    return true;
            }

            return false;
        }
    }
}
