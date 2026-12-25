using System.Linq;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtDuplicateObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Task<SharedPublication> Published = Instance.WinHelper.TakeRetriedHostWork<Task<SharedPublication>>();
            if (Published != null)
                return Published.Result.Resume(Published.Result);

            ulong SourceProcessHandle = Instance.WinHelper.GetArg(0);
            ulong SourceHandle = Instance.WinHelper.GetArg(1);
            ulong TargetProcessHandle = Instance.WinHelper.GetArg(2);
            ulong TargetHandlePtr = Instance.WinHelper.GetArg(3);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(4);
            uint HandleAttributes = (uint)Instance.WinHelper.GetArg(5);
            uint Options = (uint)Instance.WinHelper.GetArg(6);

            return DuplicateObject(Instance, SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandlePtr, DesiredAccess, HandleAttributes, Options, (uint)Instance.WinHelper.PointerSize);
        }

        private static NTSTATUS DuplicateObject(BinaryEmulator Instance, ulong SourceProcessHandle, ulong SourceHandle, ulong TargetProcessHandle, ulong TargetHandlePtr, ulong DesiredAccess, uint HandleAttributes, uint Options, uint HandleSize)
        {
            DuplicateRequest Request = new DuplicateRequest((DuplicateFlags)Options, (uint)DesiredAccess, HandleAttributes);
            bool CloseSource = Request.ClosesSource;

            // NT: the target process asks for the copy. The caller need not take the handle value.
            bool CreateDuplicate = TargetProcessHandle != 0;

            // NT probes the target handle first. The WOW64 thunk writes to a local, so on x86 the source is already
            // closed when the copy faults.
            bool Writable = TargetHandlePtr == 0 || Instance.AccessibleLength(TargetHandlePtr, HandleSize, true) == HandleSize;
            if (!Writable && HandleSize == 8)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT: a duplicate that fails leaves a zero handle.
            if (TargetHandlePtr != 0 && Writable)
                Instance.WinHelper.WritePointer(TargetHandlePtr, 0);

            NTSTATUS Status = ResolveProcess(Instance, SourceProcessHandle, out WinProcess SourceProcess);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ObjectSecurity.RefusesDuplicate(Request.Flags, Request.Access))
                return SourceFailure(Instance, CreateDuplicate, TargetProcessHandle, NTSTATUS.STATUS_ACCESS_DENIED);

            if (!Instance.WinHelper.IsOwnProcess(SourceProcess))
            {
                RemoteGuestProcess? Source = SourceProcess.Remote;
                if (Source == null)
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                if (Source.HasExited)
                    return SourceFailure(Instance, CreateDuplicate, TargetProcessHandle, HandleDelivery.Exited);

                if (!IsCurrentProcessPseudo(SourceHandle) && !IsCurrentThreadPseudo(SourceHandle))
                    return Pull(Instance, Source, SourceHandle, TargetProcessHandle, TargetHandlePtr, Request);
            }

            if (!TryResolveSourceObject(Instance, SourceProcess, SourceHandle, out IHandleObject SourceObject, out AccessMask SourceAccess, out ObjectHandleFlags SourceAttributes, out ulong SourceKey))
                return SourceFailure(Instance, CreateDuplicate, TargetProcessHandle, NTSTATUS.STATUS_INVALID_HANDLE);

            if (!CreateDuplicate && !CloseSource)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinHandle NewHandle = null;

            if (CreateDuplicate)
            {
                Status = ResolveProcess(Instance, TargetProcessHandle, out WinProcess TargetProcess);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                {
                    if (CloseSource)
                        CloseSourceHandle(Instance, SourceHandle);

                    return Status;
                }

                bool Local = TargetProcess != null && Instance.WinHelper.IsOwnProcess(TargetProcess);
                RemoteGuestProcess? Remote = Local ? null : TargetProcess?.Remote;
                if (!Local && Remote == null)
                {
                    if (CloseSource)
                        CloseSourceHandle(Instance, SourceHandle);

                    return NTSTATUS.STATUS_NOT_SUPPORTED;
                }

                Status = Request.Grant(Instance, SourceObject, SourceAccess, SourceAttributes, null, out AccessMask NewAccess, out ObjectHandleFlags NewAttributes);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                {
                    if (CloseSource)
                        CloseSourceHandle(Instance, SourceHandle);

                    return Status;
                }

                if (!Writable)
                {
                    if (CloseSource)
                        CloseSourceHandle(Instance, SourceHandle);

                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }

                if (Remote != null)
                    return Push(Instance, Remote, SourceHandle, SourceObject, NewAccess, NewAttributes, TargetHandlePtr, CloseSource);

                NewHandle = Instance.WinHelper.OpenObjectHandle(SourceObject, NewAccess, NewAttributes);
                if (SourceObject is WinPort Port)
                    AlpcMessaging.ShareServedClient(Port, SourceKey, NewHandle.Handle);

                if (TargetHandlePtr != 0 && !Instance.WinHelper.WritePointer(TargetHandlePtr, NewHandle.Handle))
                {
                    Instance.WinHelper.CloseHandle(NewHandle.Handle);

                    if (CloseSource)
                        CloseSourceHandle(Instance, SourceHandle);

                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }
            }

            bool Closed = CloseSource && CloseSourceHandle(Instance, SourceHandle);

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
            {
                if (NewHandle != null)
                    Instance.TriggerEventMessage($"[+] NtDuplicateObject: Duplicated handle of {SourceObject.ObjectType} 0x{SourceHandle:X} -> 0x{NewHandle.Handle:X}.", LogFlags.Syscall);
                else
                    Instance.TriggerEventMessage(Closed
                        ? $"[+] NtDuplicateObject: Closed source handle 0x{SourceHandle:X}."
                        : $"[+] NtDuplicateObject: Left source handle 0x{SourceHandle:X} open.", LogFlags.Syscall);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT answers a bad target process before any failure of the source.
        private static NTSTATUS SourceFailure(BinaryEmulator Instance, bool CreateDuplicate, ulong TargetProcessHandle, NTSTATUS Failure)
        {
            NTSTATUS Target = CreateDuplicate ? ResolveProcess(Instance, TargetProcessHandle, out _) : NTSTATUS.STATUS_SUCCESS;
            return Target != NTSTATUS.STATUS_SUCCESS ? Target : Failure;
        }

        private readonly record struct DuplicateRequest(DuplicateFlags Flags, uint Access, uint Attributes)
        {
            internal bool ClosesSource => (Flags & DuplicateFlags.DUPLICATE_CLOSE_SOURCE) != 0;

            internal NTSTATUS Grant(BinaryEmulator Instance, IHandleObject Object, AccessMask Held, ObjectHandleFlags HeldAttributes, WinToken? Caller,
                out AccessMask NewAccess, out ObjectHandleFlags NewAttributes)
            {
                NewAttributes = (Flags & DuplicateFlags.DUPLICATE_SAME_ATTRIBUTES) != 0 ? HeldAttributes : WinSysHelper.HandleFlagsOf(Attributes);
                NTSTATUS Status = ObjectSecurity.CheckDuplicate(Instance, Object, Flags, Held, Access, Caller, out NewAccess);
                if (Status == NTSTATUS.STATUS_SUCCESS && Object is WinProcess)
                    NewAccess = WinSysHelper.ProcessOpenRights(NewAccess);
                return Status;
            }
        }

        private static NTSTATUS Pull(BinaryEmulator Instance, RemoteGuestProcess Source, ulong SourceHandle, ulong TargetProcessHandle, ulong TargetHandlePtr,
            in DuplicateRequest Request)
        {
            NTSTATUS Refused = NTSTATUS.STATUS_SUCCESS;
            bool Copies = TargetProcessHandle != 0;
            if (Copies)
            {
                Refused = ResolveProcess(Instance, TargetProcessHandle, out WinProcess TargetProcess);
                if (Refused == NTSTATUS.STATUS_SUCCESS && !Instance.WinHelper.IsOwnProcess(TargetProcess))
                {
                    if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                        Instance.TriggerEventMessage($"[-] Handle 0x{SourceHandle:X} of process {Source.ProcessId} cannot pass to a third process.", LogFlags.Issues);
                    Refused = NTSTATUS.STATUS_NOT_SUPPORTED;
                }
            }

            if (Refused != NTSTATUS.STATUS_SUCCESS)
            {
                if (!Request.ClosesSource)
                    return Refused;

                Copies = false;
            }

            return RemoteCalls.Start(Instance, new HandleTake(Instance, Source, SourceHandle, Copies, TargetHandlePtr, Request, Refused));
        }

        private sealed class HandleTake : RemoteCall
        {
            private readonly ulong TargetHandlePtr;
            private readonly DuplicateRequest Request;
            private readonly NTSTATUS Refused;
            private readonly WinToken Caller;

            /// <param name="Refused">The answer of a call that only closes the source because its copy was refused here, else success.</param>
            internal HandleTake(BinaryEmulator Instance, RemoteGuestProcess Source, ulong SourceHandle, bool Copies, ulong TargetHandlePtr, in DuplicateRequest Request,
                NTSTATUS Refused)
                : base(Source, SessionOperation.TakeHandle, SourceHandle, (Copies ? TakenHandles.WantsCopy : 0) | (Request.ClosesSource ? TakenHandles.ClosesSource : 0),
                    Array.Empty<byte>(), Copies ? GuestSessionMailbox.MaxPayloadBytes : 0)
            {
                this.TargetHandlePtr = TargetHandlePtr;
                this.Request = Request;
                this.Refused = Refused;
                Caller = NtQueryInformationToken.EffectiveToken(Instance);
            }

            internal override NTSTATUS ExitedStatus => HandleDelivery.Exited;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                if (Refused != NTSTATUS.STATUS_SUCCESS)
                    return Refused;

                NTSTATUS Final = StatusOf(Outcome, Status);
                if (Final != NTSTATUS.STATUS_SUCCESS)
                    return Final;

                if (Result == 0)
                    return Request.ClosesSource ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;

                // NT: the source has no reference left when the call returns, so the thread waits for the release too.
                Final = NTSTATUS.STATUS_UNSUCCESSFUL;
                try
                {
                    // A call that was not parked has no thread and runs on the current one.
                    Final = Thread != null && !IsLive ? NTSTATUS.STATUS_CANCELLED : Open(Instance, Answer);
                }
                finally
                {
                    EndsLater = true;
                    RemoteCalls.Post(Instance, new TakenRelease(this, Result, Final));
                }

                return Final;
            }

            private NTSTATUS Open(BinaryEmulator Instance, ReadOnlySpan<byte> Record)
            {
                if (!HandleTransfer.TryReadRecord(Instance, Record, out HandleTransfer.Arrived Arrived))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (Arrived.Object == null)
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                NTSTATUS Status = Request.Grant(Instance, Arrived.Object, Arrived.Access, Arrived.Flags, Caller, out AccessMask Access, out ObjectHandleFlags Attributes);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                {
                    HandleTransfer.Drop(Instance.WinHelper, Arrived.Object);
                    return Status;
                }

                Arrived = Arrived with { Access = Access, Flags = Attributes };
                if (!HandleTransfer.TryPlace(Instance, Instance.WinHelper, Arrived, HandleTransfer.Placement.NewValue, out ulong Handle))
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                return TargetHandlePtr == 0 ? NTSTATUS.STATUS_SUCCESS : Instance.WinHelper.PublishNewHandle(TargetHandlePtr, Handle);
            }
        }

        private sealed class TakenRelease : RemoteCall
        {
            private readonly HandleTake Take;
            private readonly NTSTATUS Final;

            internal TakenRelease(HandleTake Take, ulong Id, NTSTATUS Final)
                : base(Take.Target!, SessionOperation.ReleaseTakenHandle, Id, 0, Array.Empty<byte>(), 0)
            {
                this.Take = Take;
                this.Final = Final;
                NoDeadline = true;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                Take.Complete(Instance, Final);
                return Final;
            }
        }

        private static NTSTATUS Push(BinaryEmulator Instance, RemoteGuestProcess Target, ulong SourceHandle, IHandleObject SourceObject, AccessMask Access,
            ObjectHandleFlags Attributes, ulong TargetHandlePtr, bool CloseSource)
        {
            NTSTATUS Refused = NTSTATUS.STATUS_SUCCESS;
            byte[] Record = Array.Empty<byte>();
            WinEvent Event = SourceObject as WinEvent;
            WinMutex Mutex = SourceObject as WinMutex;
            WinSemaphore Semaphore = SourceObject as WinSemaphore;
            HandleEntry Entry = new HandleEntry { Object = SourceObject, Permissions = Access, Flags = Attributes };
            if (Target.HasExited)
                Refused = HandleDelivery.Exited;
            else if (Event != null ? !SharedPush.MayPush(Instance, SourceHandle, Event)
                : Mutex != null ? !SharedPush.MayPush(Instance, SourceHandle, Mutex)
                : Semaphore != null ? !SharedPush.MayPush(Instance, SourceHandle, Semaphore)
                : !HandleTransfer.TryWriteRecord(Instance, SourceHandle, Entry, out Record))
                Refused = NTSTATUS.STATUS_NOT_SUPPORTED;

            if (Refused != NTSTATUS.STATUS_SUCCESS)
            {
                if (CloseSource)
                    CloseSourceHandle(Instance, SourceHandle);

                return Refused;
            }

            // NT closes the source whatever the outcome, so a held handle keeps the object until the target opens it.
            HeldHandle Held = Instance.WinHelper.Hold(SourceObject, Access);
            if (CloseSource)
                CloseSourceHandle(Instance, SourceHandle);

            if (Event == null && Mutex == null && Semaphore == null)
                return RemoteCalls.Start(Instance, new HandleDelivery(Target, Record, TargetHandlePtr, Held, null));

            // The record names a ticket of the home, so the call runs again when the ticket is here.
            SharedPublication Publication = Event != null
                ? SharedPublication.BeginPush(Instance, Event, Target.Incarnation, Held)
                : Mutex != null ? SharedPublication.BeginPush(Instance, Mutex, Target.Incarnation, Held)
                : SharedPublication.BeginPush(Instance, Semaphore, Target.Incarnation, Held);
            Publication.Resume = Ticketed => DeliverShared(Instance, Target, SourceHandle, Entry, TargetHandlePtr, Ticketed);
            if (Instance.WinHelper.TryRetrySyscallWhenDone(Publication.Done))
                return NTSTATUS.STATUS_PENDING;

            Publication.End(Instance);
            return NTSTATUS.STATUS_UNSUCCESSFUL;
        }

        private static NTSTATUS DeliverShared(BinaryEmulator Instance, RemoteGuestProcess Target, ulong SourceHandle, HandleEntry Entry, ulong TargetHandlePtr,
            SharedPublication Publication)
        {
            SharedEventKey Key;
            ulong Ticket;
            bool Issued = Entry.Object switch
            {
                WinEvent Event => Publication.TryGetTicket(Event, out Key, out Ticket),
                WinSemaphore => Publication.TryGetSemaphoreTicket(out Key, out Ticket),
                _ => Publication.TryGetMutexTicket(out Key, out Ticket),
            };
            if (!Issued)
            {
                Publication.End(Instance);
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] {(Entry.Object is WinEvent ? "Event" : Entry.Object is WinSemaphore ? "Semaphore" : "Mutex")} handle 0x{SourceHandle:X} {Publication.Failure}, so it cannot pass to another process.", LogFlags.Issues);
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            if (Target.HasExited)
            {
                Publication.End(Instance);
                return HandleDelivery.Exited;
            }

            byte[] Record = Entry.Object switch
            {
                WinEvent Event => HandleTransfer.WriteSharedEventRecord(SourceHandle, Entry, Event, Key, Ticket),
                WinSemaphore Semaphore => HandleTransfer.WriteSharedSemaphoreRecord(SourceHandle, Entry, Semaphore, Key, Ticket),
                _ => HandleTransfer.WriteSharedMutexRecord(SourceHandle, Entry, Key, Ticket),
            };
            return RemoteCalls.Start(Instance, new HandleDelivery(Target, Record, TargetHandlePtr, Publication.TakeHold(), Publication));
        }

        private sealed class HandleDelivery : RemoteCall
        {
            internal const NTSTATUS Exited = NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            private readonly ulong TargetHandlePtr;
            private readonly HeldHandle Held;

            // The ticket of a pushed event, mutex or semaphore, which ends here when the target did not take the handle and is left to the
            // target when it did.
            private readonly SharedPublication Ticketed;

            internal HandleDelivery(RemoteGuestProcess Target, byte[] Record, ulong TargetHandlePtr, HeldHandle Held, SharedPublication Ticketed)
                : base(Target, SessionOperation.ReceiveHandle, 0, 0, Record, 0)
            {
                this.TargetHandlePtr = TargetHandlePtr;
                this.Held = Held;
                this.Ticketed = Ticketed;
            }

            internal override NTSTATUS ExitedStatus => Exited;

            // The target keeps the handle when the store faults, which NT avoids by probing first.
            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                Instance.WinHelper.Release(Held);

                NTSTATUS Final = StatusOf(Outcome, Status);
                if (Final != NTSTATUS.STATUS_SUCCESS)
                    Ticketed?.End(Instance);
                else
                    Ticketed?.Deliver(Instance);

                // A call that was not parked has no thread and runs on the current one.
                if (Final != NTSTATUS.STATUS_SUCCESS || (Thread != null && !IsLive))
                    return Final;

                return TargetHandlePtr == 0 || Instance.WinHelper.WritePointer(TargetHandlePtr, Result) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }
        }

        private static NTSTATUS ResolveProcess(BinaryEmulator Instance, ulong ProcessHandle, out WinProcess Process)
        {
            Process = null;

            if (IsCurrentProcessPseudo(ProcessHandle))
            {
                Process = Instance.WinHelper.OwnProcess;
                return Process != null ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
            }

            if (!Instance.WinHelper.HandleExists(ProcessHandle, HandleType.ProcessHandle))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (!HasProcessDuplicateAccess(Instance, ProcessHandle))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Process = Instance.WinHelper.HandleManager.GetObjectByHandle<WinProcess>(ProcessHandle);
            return Process != null ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
        }

        // NT: in another source process, -1 names that process and -2 still names the calling thread.
        private static bool TryResolveSourceObject(BinaryEmulator Instance, WinProcess SourceProcess, ulong SourceHandle, out IHandleObject SourceObject, out AccessMask SourceAccess, out ObjectHandleFlags SourceAttributes, out ulong SourceKey)
        {
            SourceObject = null;
            SourceAccess = AccessMask.None;
            SourceAttributes = ObjectHandleFlags.None;
            SourceKey = 0;

            if (IsCurrentProcessPseudo(SourceHandle))
            {
                SourceObject = SourceProcess;
                SourceAccess = AccessMask.ProcessAllAccess;
                return true;
            }

            if (IsCurrentThreadPseudo(SourceHandle))
            {
                SourceObject = Instance.CurrentThread;
                SourceAccess = AccessMask.ThreadAllAccess;
                return SourceObject != null;
            }

            if (!Instance.WinHelper.HandleManager.TryGetLiveHandle(SourceHandle, out SourceKey, out HandleEntry Entry))
                return false;

            SourceObject = Entry.Object;
            SourceAccess = Entry.Permissions;
            SourceAttributes = Entry.Flags;
            return true;
        }

        private static bool HasProcessDuplicateAccess(BinaryEmulator Instance, ulong ProcessHandle)
        {
            AccessMask Granted = Instance.WinHelper.HandleManager.GetPermissionsByHandle(ProcessHandle);
            if (Granted == AccessMask.GiveTemp)
                return true;

            if ((Granted & AccessMask.GenericAll) != 0)
                return true;

            if ((Granted & AccessMask.ProcessAllAccess) == AccessMask.ProcessAllAccess)
                return true;

            return (Granted & AccessMask.ProcessDupHandle) != 0;
        }

        internal static bool CloseSourceHandle(BinaryEmulator Instance, ulong SourceHandle)
        {
            if (IsCurrentProcessPseudo(SourceHandle) || IsCurrentThreadPseudo(SourceHandle) || Instance.WinHelper.MayNotClose(SourceHandle))
                return false;

            Instance.WinHelper.CloseHandle(SourceHandle);
            return true;
        }

        private static bool IsCurrentProcessPseudo(ulong Handle)
        {
            return HandleManager.IsCurrentProcessPseudoHandle(Handle) || Handle == uint.MaxValue;
        }

        private static bool IsCurrentThreadPseudo(ulong Handle)
        {
            return HandleManager.IsCurrentThreadPseudoHandle(Handle) || Handle == 0xFFFFFFFEu;
        }
    }
}
