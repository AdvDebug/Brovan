using Brovan.Core.Emulation.Guests;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateThreadEx : IWinSyscall
    {
        private const ulong PS_ATTRIBUTE_CLIENT_ID = 0x10003;
        private const ulong PS_ATTRIBUTE_TEB_ADDRESS = 0x10004;

        private static void WriteThreadCreationAttributes(BinaryEmulator Instance, uint ProcessId, uint ThreadId, ulong Teb, ulong AttributeList)
        {
            if (Instance == null || AttributeList == 0)
                return;

            WinSysHelper Helper = Instance.WinHelper;
            ulong PointerSize = (ulong)Helper.PointerSize;
            ulong AttributeSize = PointerSize * 4;

            if (!Instance.IsRegionMapped(AttributeList, PointerSize))
                return;

            ulong TotalLength = Helper.ReadPointer(AttributeList);
            if (TotalLength < PointerSize + AttributeSize)
                return;

            ulong Count = (TotalLength - PointerSize) / AttributeSize;
            if (Count > 32)
                Count = 32;

            for (ulong Index = 0; Index < Count; Index++)
            {
                ulong AttributeAddress = AttributeList + PointerSize + Index * AttributeSize;
                if (!Instance.IsRegionMapped(AttributeAddress, AttributeSize))
                    break;

                ulong Attribute = Helper.ReadPointer(AttributeAddress);
                ulong Size = Helper.ReadPointer(AttributeAddress + PointerSize);
                ulong ValuePtr = Helper.ReadPointer(AttributeAddress + PointerSize * 2);

                if (Attribute == PS_ATTRIBUTE_CLIENT_ID && Size >= PointerSize * 2 && ValuePtr != 0 && Instance.IsRegionMapped(ValuePtr, PointerSize * 2))
                {
                    Helper.WritePointer(ValuePtr, ProcessId);
                    Helper.WritePointer(ValuePtr + PointerSize, ThreadId);
                }
                else if (Attribute == PS_ATTRIBUTE_TEB_ADDRESS && Teb != 0 && Size >= PointerSize && ValuePtr != 0 && Instance.IsRegionMapped(ValuePtr, PointerSize))
                {
                    Helper.WritePointer(ValuePtr, Teb);
                }
            }
        }

        // Matches RtlCreateUserStack.
        private static bool TryGetStackReserve(BinaryEmulator Instance, ulong ImageReserve, ulong CommitSize, ulong ReserveSize, out ulong Reserve)
        {
            const ulong Megabyte = 0x100000;

            Reserve = ReserveSize != 0 ? ReserveSize : ImageReserve;
            if (CommitSize > Instance.MaxAddress || Reserve > Instance.MaxAddress)
                return false;

            if (CommitSize >= Reserve)
                Reserve = BinaryEmulator.AlignUp(CommitSize, Megabyte);

            Reserve = BinaryEmulator.AlignUp(Reserve, WinSysHelper.AllocationGranularity);
            return Reserve != 0 && Reserve <= Instance.MaxAddress;
        }

        private sealed class RemoteStart : RemoteCall
        {
            private readonly ThreadTicket Ticket;
            internal uint ProcessId;
            internal ulong ThreadHandlePtr;
            internal ulong AttributeList;
            internal AccessMask Access;
            internal ObjectHandleFlags Flags;

            internal RemoteStart(RemoteGuestProcess Target, ulong StartRoutine, ulong Argument, byte[] Input, in ThreadTicket Ticket)
                : base(Target, SessionOperation.CreateThread, StartRoutine, Argument, Input, 0)
            {
                this.Ticket = Ticket;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                WinSysHelper Helper = Instance.WinHelper;
                NTSTATUS Final = StatusOf(Outcome, Status);

                // The new thread runs in the target whether its creator still lives or not. Without a handle nobody asks for its end.
                if (Final != NTSTATUS.STATUS_SUCCESS || LostThread)
                {
                    Helper.RemoteThreads.Cancel(Ticket);
                    return Final;
                }

                WinRemoteThread Remote = Helper.RemoteThreads.Open(Target, (uint)Result, Ticket);
                WinHandle Handle = Helper.HandleManager.AddHandle(Remote, Access, Flags);
                if (!Helper.WritePointer(ThreadHandlePtr, Handle.Handle))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                WriteThreadCreationAttributes(Instance, ProcessId, (uint)Result, 0, AttributeList);
                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ThreadHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ProcessHandle = Instance.WinHelper.GetArg(3);
            ulong StartRoutine = Instance.WinHelper.GetArg(4);
            ulong Argument = Instance.WinHelper.GetArg(5);
            ulong CreateFlags = (uint)Instance.WinHelper.GetArg(6);
            ulong CommitSize = Instance.WinHelper.GetArg(8);
            ulong ReserveSize = Instance.WinHelper.GetArg(9);
            ulong AttributeList = Instance.WinHelper.GetArg(10);

            if (ThreadHandlePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(ThreadHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS FlagsStatus = Instance.WinHelper.ReadNewHandleFlags(Instance.WinHelper.GetArg(2), out ObjectHandleFlags HandleFlags);
            if (FlagsStatus != NTSTATUS.STATUS_SUCCESS)
                return FlagsStatus;

            if (StartRoutine == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle))
            {
                if (!Instance.WinHelper.ValidProcessHandle(ProcessHandle))
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                WinProcess Target = Instance.WinHelper.GetProcessByHandle(ProcessHandle, AccessMask.ProcessCreateThread);
                if (Target == null)
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                if (!Instance.WinHelper.IsOwnProcess(Target))
                {
                    if (Target.Remote == null)
                        return NTSTATUS.STATUS_INVALID_CID;

                    // A remote thread cannot start suspended.
                    if ((CreateFlags & 0x1UL) != 0)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    if (!Instance.WinHelper.RemoteThreads.TryReserve(out ThreadTicket Ticket))
                        return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                    byte[] Input = new byte[ThreadTicket.Bytes];
                    Ticket.Write(Input);
                    return RemoteCalls.Start(Instance, new RemoteStart(Target.Remote, StartRoutine, Argument, Input, Ticket)
                    {
                        ProcessId = Target.PID,
                        ThreadHandlePtr = ThreadHandlePtr,
                        AttributeList = AttributeList,
                        Access = (AccessMask)(uint)DesiredAccess,
                        Flags = HandleFlags,
                    });
                }
            }

            if (Instance.WinHelper.OwnProcess.Exiting)
                return NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            WindowsGuest Guest = Instance.Guest as WindowsGuest;
            ulong? StackOverride = CommitSize != 0 ? CommitSize : null;
            if (Guest != null)
            {
                using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
                if (!TryGetStackReserve(Instance, Guest.StackSize, CommitSize, ReserveSize, out ulong Reserve) ||
                    !Instance.TryFindFreeBaseAddress(Instance.AlignToPageSize(Reserve), 0x10000, Instance.BaseAddress, Instance.MaxAddress, out _))
                    return NTSTATUS.STATUS_NO_MEMORY;

                StackOverride = Reserve;
            }

            EmulatedThread NewThread = Guest != null
                ? Guest.CreateEmulatedThread(Instance, StartRoutine, null, Argument, StackOverride, 8, (uint)CreateFlags, false, CommitSize)
                : Instance.CreateEmulatedThread(StartRoutine, null, Argument, StackOverride);
            if (NewThread == null)
                return NTSTATUS.STATUS_NO_MEMORY;

            if (Guest != null)
                Instance.WinHelper.ApplyThreadBasePriority(NewThread);

            AccessMask Permissions = (AccessMask)(uint)DesiredAccess;
            WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(NewThread, Permissions, HandleFlags);

            if (!Instance.WinHelper.WritePointer(ThreadHandlePtr, Handle.Handle))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Teb = Guest != null ? WinEmulatedThread.GetState(NewThread).Teb : 0;
            WriteThreadCreationAttributes(Instance, Instance.WinHelper.PID, NewThread.ThreadId, Teb, AttributeList);

            // THREAD_CREATE_FLAGS_CREATE_SUSPENDED
            if ((CreateFlags & 0x1UL) != 0)
            {
                using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
                NewThread.SuspendCount = 1;
                NewThread.State = EmulatedThreadState.Suspended;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
