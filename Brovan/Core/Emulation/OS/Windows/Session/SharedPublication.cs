using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class SharedPublication : IAbandonableWork
    {
        // The delivery's timeout, then the time the target's redeem may take to reach the home.
        private const int PushMilliseconds = 2 * GuestSessionMailbox.ResponseTimeoutMilliseconds;

        // A state that changed while the home made the record, or a wait that only passed, gets another attempt.
        private const int Attempts = 3;

        // The tickets of a launch name this token, so the launch never draws another one. Zero for a push.
        internal readonly uint SpawnToken;

        internal Func<SharedPublication, NTSTATUS> Resume;

        // Can run under SchedulerLock.
        internal Action Dropped;

        private readonly TaskCompletionSource<SharedPublication> Completion;
        private readonly TicketRecipient Recipient;

        // The proxy of a mutex takes its place once the home keeps its state.
        private readonly List<IHandleObject> Objects;
        private int _publishing;

        private readonly Dictionary<IHandleObject, string> Failures = new Dictionary<IHandleObject, string>(ReferenceEqualityComparer.Instance);
        private readonly Dictionary<IHandleObject, ulong> Tickets = new Dictionary<IHandleObject, ulong>(ReferenceEqualityComparer.Instance);

        // A push keeps a handle on its object until the delivery has it, so the object has a holder at the home.
        private HeldHandle Held;
        private bool _exported;
        private int _ended;

        private SharedPublication(in TicketRecipient Recipient, List<IHandleObject> Objects)
        {
            this.Recipient = Recipient;
            this.Objects = Objects;
            SpawnToken = Recipient.Launch;
            Completion = new TaskCompletionSource<SharedPublication>(this, TaskCreationOptions.RunContinuationsAsynchronously);
        }

        internal Task<SharedPublication> Done => Completion.Task;

        private string Subject => Recipient.IsLaunch ? "a launch" : "a push";

        // Runs under KernelLock.
        internal static SharedPublication TryBegin(BinaryEmulator Instance, List<IHandleObject> Objects)
        {
            if (SharedObjectHome.Disabled || GuestSession.OwnSlot < 0)
                return null;

            List<IHandleObject> Carried = null;
            int Skipped = 0;
            foreach (IHandleObject Object in Objects)
            {
                if (Object is not (WinEvent or WinMutex or WinSemaphore) || RefusalOf(Object) != null || (Carried != null && Carried.Contains(Object)))
                    continue;

                if (Carried != null && Carried.Count == SharedObjectHome.MaxLaunchObjects)
                    Skipped++;
                else
                    (Carried ??= new List<IHandleObject>()).Add(Object);
            }

            if (Carried == null)
                return null;

            if (Skipped != 0)
                Utils.LogError($"[SharedPublication] One launch carries {SharedObjectHome.MaxLaunchObjects} shared objects, so {Skipped} more do not cross.");

            SharedPublication Publication = new SharedPublication(TicketRecipient.OfLaunch(GuestProcessLauncher.NextSpawnToken()), Carried);
            Publication.Publish(Instance);
            return Publication;
        }

        // Null when the object can go to the home.
        internal static string RefusalOf(IHandleObject Object)
            => Object is WaitableHandleObject { IsNamed: true } && !SharedObjectClient.TryGetKey(Object, out _) ? "has a name that only this process knows"
                : Object is WinEvent { IsShared: false, EverUsedLocally: true } ? "was used in this process"
                : null;

        internal static string KindOf(IHandleObject Object) => Object is WinEvent ? "Event" : Object is WinSemaphore ? "Semaphore" : "Mutex";

        internal string FailureOf(IHandleObject Object) => Failures.GetValueOrDefault(Object, "got no ticket from the home");

        // Runs under KernelLock.
        internal static SharedPublication BeginPush(BinaryEmulator Instance, IHandleObject Object, in MemberIncarnation Target, in HeldHandle Held)
        {
            SharedPublication Publication = new SharedPublication(TicketRecipient.OfMember(Target), new List<IHandleObject> { Object }) { Held = Held };
            Publication.Publish(Instance);
            return Publication;
        }

        // The delivery keeps the object from here on.
        internal HeldHandle TakeHold()
        {
            // Another publication can have put a proxy at the held handle.
            HeldHandle Taken = Held.Object is WinMutex { MovedTo: { } Moved } ? Held with { Object = Moved } : Held;
            Held = default;
            return Taken;
        }

        internal bool TryGetTicket(IHandleObject Object, out SharedEventKey Key, out ulong Ticket)
        {
            if (Object is WinMutex { MovedTo: { } Moved })
                Object = Moved;

            Ticket = 0;
            return SharedObjectClient.TryGetKey(Object, out Key) && Tickets.TryGetValue(Object, out Ticket);
        }

        // A push holds its object. An object of a launch stays with the handles of this process.
        private bool IsKept(BinaryEmulator Instance, IHandleObject Object)
            => Recipient.IsLaunch ? Instance.WinHelper.HandleManager.HasHandleToObject(Object) : Instance.WinHelper.StillHolds(Held);

        private void Replace(int Index, IHandleObject Object)
        {
            if (ReferenceEquals(Held.Object, Objects[Index]))
                Held = Held with { Object = Object };
            Objects[Index] = Object;
        }

        // The record starts with a count of zero. The share takes the count the semaphore has then, and a release gives it to the home.
        private void PublishSemaphore(BinaryEmulator Instance, WinSemaphore Semaphore, int Attempt)
        {
            byte[] Input = SharedObjectClient.Request(Instance, sizeof(int), out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Semaphore.MaximumCount);
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Semaphore, 0, Input, SharedObjectHome.RecordBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status != NTSTATUS.STATUS_SUCCESS || Answer.Length < SharedObjectHome.RecordBytes || Result != SharedObjectHome.TableEpoch)
                    {
                        Utils.LogError($"[SharedPublication] The home made no record for a semaphore of {Subject} ({Status}), so it does not cross.");
                        Fail(Instance, Semaphore, "got no record from the home");
                        return Status;
                    }

                    SharedEventKey Key = new SharedEventKey(BinaryPrimitives.ReadInt32LittleEndian(Answer), BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4)), Result);

                    // The last close of a semaphore that is not shared yet tells the home nothing, so the check comes after the share.
                    int Count = 0;
                    if (IsEnded || !Semaphore.TryShare(Instance, Key, out Count) || !IsKept(Instance, Semaphore))
                    {
                        PostClose(Instance, Key.RecordId, Key.RecordGeneration);

                        // Another publication can have shared the semaphore while this one waited for its record.
                        if (Semaphore.IsShared || IsEnded)
                            Published(Instance);
                        else if (Attempt < Attempts)
                            PublishSemaphore(Instance, Semaphore, Attempt + 1);
                        else
                            Fail(Instance, Semaphore, "has a wait of this process or a use that stays in it");
                        return Status;
                    }

                    if (Count != 0)
                    {
                        byte[] Release = SharedObjectClient.Request(Instance, sizeof(int), out Span<byte> Units);
                        BinaryPrimitives.WriteInt32LittleEndian(Units, Count);
                        RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectReleaseSemaphore, (uint)Key.RecordId, Key.RecordGeneration, Release, 0,
                            SharedObjectClient.Ignore));
                    }

                    Published(Instance);
                    return Status;
                }));
        }

        // The record starts in the state the mutex has now. The answer moves the mutex only if it still has that state,
        // so the home and this process never both decide it.
        private void PublishMutex(BinaryEmulator Instance, int Index, int Attempt)
        {
            WinMutex Local = (WinMutex)Objects[Index];
            uint OwnerThread;
            int Recursion;
            bool WasAbandoned;
            ulong OwnerSequence = 0;
            bool OwnerEnded = false;

            // A thread end is published under SchedulerLock, where it reads the mark this sets. So the owner has ended
            // here, or it tells the home of its end later. NT: a mutex whose owner ended is abandoned.
            using (Instance.SchedulerLock.EnterScope())
            {
                Local.ReadState(out OwnerThread, out Recursion, out WasAbandoned);
                if (Recursion > 0)
                {
                    WindowsThreadState OwnerState = Instance.TryGetThread(OwnerThread, out EmulatedThread Owner) && Owner.State != EmulatedThreadState.Terminated
                        ? WinEmulatedThread.TryGetState(Owner)
                        : null;
                    OwnerEnded = OwnerState == null;
                    if (OwnerState != null)
                    {
                        OwnerState.UsesSharedObjects = true;
                        OwnerSequence = OwnerState.CreationSequence;
                    }
                }
            }

            byte[] Input = SharedObjectClient.Request(Instance, SharedObjectHome.MutexStateBytes, out Span<byte> Body);
            if (OwnerEnded)
                SharedObjectHome.EncodeMutexState(Body, 0, 0, 0, true);
            else
                SharedObjectHome.EncodeMutexState(Body, OwnerThread, OwnerSequence, Recursion, WasAbandoned);
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Mutex, 0, Input, SharedObjectHome.RecordBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status != NTSTATUS.STATUS_SUCCESS || Answer.Length < SharedObjectHome.RecordBytes || Result != SharedObjectHome.TableEpoch)
                    {
                        Utils.LogError($"[SharedPublication] The home made no record for a mutex of {Subject} ({Status}), so it does not cross.");
                        Fail(Instance, Local, "got no record from the home");
                        return Status;
                    }

                    int Id = BinaryPrimitives.ReadInt32LittleEndian(Answer);
                    uint Generation = BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4));
                    if (TryMove(Instance, Index, new SharedEventKey(Id, Generation, Result), OwnerThread, Recursion, WasAbandoned))
                    {
                        Published(Instance);
                        return Status;
                    }

                    // The record names a state the mutex no longer has, so it goes.
                    PostClose(Instance, Id, Generation);
                    if (Objects[Index] is WinSharedMutex || IsEnded)
                        Published(Instance);
                    else if (!IsKept(Instance, Local))
                        Fail(Instance, Local, "lost the handle that kept it");
                    else if (Attempt < Attempts)
                        PublishMutex(Instance, Index, Attempt + 1);
                    else
                        Fail(Instance, Local, "has a wait of this process, or its state changed each time");
                    return Status;
                }));
        }

        private bool IsEnded => Volatile.Read(ref _ended) != 0;

        private void Fail(BinaryEmulator Instance, IHandleObject Object, string Reason)
        {
            Failures[Object] = Reason;
            Published(Instance);
        }

        private static void PostClose(BinaryEmulator Instance, int Id, uint Generation)
            => RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectClose, (uint)Id, Generation, SharedObjectClient.Request(Instance, 0, out _), 0,
                SharedObjectClient.Ignore));

        // Runs under KernelLock. Every handle of the mutex names the proxy afterwards, the held one too.
        private bool TryMove(BinaryEmulator Instance, int Index, SharedEventKey Key, uint OwnerThread, int Recursion, bool WasAbandoned)
        {
            WinSysHelper Helper = Instance.WinHelper;
            WinMutex Local = (WinMutex)Objects[Index];

            // Another publication moved the mutex while this one waited for its record.
            if (Local.MovedTo is { } Moved)
                Replace(Index, Moved);
            if (IsEnded || Local.IsMoved || !IsKept(Instance, Local) || !Local.TryMove(Instance, OwnerThread, Recursion, WasAbandoned))
                return false;

            WinSharedMutex Proxy = new WinSharedMutex { Name = Local.Name, RecordId = Key.RecordId, RecordGeneration = Key.RecordGeneration, TableEpoch = Key.TableEpoch };
            Helper.HandleManager.ReplaceObject(Local, Proxy);
            Helper.WinMutexes.Remove(Local);
            Helper.WinMutexes.Add(Proxy);
            Local.MovedTo = Proxy;
            Replace(Index, Proxy);
            return true;
        }

        private void Publish(BinaryEmulator Instance)
        {
            // This process can be the home, and then an answer comes inside the request.
            _publishing = 1;
            PublishEvents(Instance);
            for (int Index = 0; Index < Objects.Count; Index++)
            {
                switch (Objects[Index])
                {
                    case WinMutex Mutex when Mutex is not WinSharedMutex:
                        _publishing++;
                        PublishMutex(Instance, Index, 1);
                        break;

                    case WinSemaphore { IsShared: false } Semaphore:
                        _publishing++;
                        PublishSemaphore(Instance, Semaphore, 1);
                        break;
                }
            }

            Published(Instance);
        }

        private void Published(BinaryEmulator Instance)
        {
            if (--_publishing == 0)
                Export(Instance);
        }

        private void PublishEvents(BinaryEmulator Instance)
        {
            List<WinEvent> Fresh = new List<WinEvent>();
            foreach (IHandleObject Object in Objects)
            {
                if (Object is WinEvent { IsShared: false } Event)
                    Fresh.Add(Event);
            }

            if (Fresh.Count == 0)
                return;

            _publishing++;
            byte[] Input = SharedObjectClient.Request(Instance, SharedObjectHome.LaunchHeaderBytes + Fresh.Count, out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Fresh.Count);
            for (int Index = 0; Index < Fresh.Count; Index++)
                Body[SharedObjectHome.LaunchHeaderBytes + Index] = Fresh[Index].EventType == 1 ? (byte)0 : (byte)1;

            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectPublish, 0, 0, Input, Fresh.Count * SharedObjectHome.RecordBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status == NTSTATUS.STATUS_SUCCESS && Answer.Length >= Fresh.Count * SharedObjectHome.RecordBytes && Result == SharedObjectHome.TableEpoch)
                        Install(Instance, Fresh, Result, Answer);
                    else
                        Utils.LogError($"[SharedPublication] The home made no records for {Fresh.Count} events of {Subject} ({Status}), so they do not cross.");

                    Published(Instance);
                    return Status;
                }));
        }

        // The record goes when a wait or a producer took the event in the meantime, or when the last handle of the event
        // closed before the share, because that close told the home nothing.
        private static void Install(BinaryEmulator Instance, List<WinEvent> Fresh, ulong Epoch, ReadOnlySpan<byte> Answer)
        {
            for (int Index = 0; Index < Fresh.Count; Index++)
            {
                ReadOnlySpan<byte> Entry = Answer.Slice(Index * SharedObjectHome.RecordBytes);
                SharedEventKey Key = new SharedEventKey(BinaryPrimitives.ReadInt32LittleEndian(Entry), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4)), Epoch);
                bool Shared = Fresh[Index].TryShare(Key, out bool WasSignaled) && Instance.WinHelper.HandleManager.HasHandleToObject(Fresh[Index]);
                if (Shared && !WasSignaled)
                    continue;

                RemoteCalls.Post(Instance, new SharedObjectCall(Shared ? SessionOperation.ObjectSetEvent : SessionOperation.ObjectClose, (uint)Key.RecordId,
                    Key.RecordGeneration, SharedObjectClient.Request(Instance, 0, out _), 0, SharedObjectClient.Ignore));
            }
        }

        // The request goes behind the set of each new record, so no ticket reaches a record before its state.
        private void Export(BinaryEmulator Instance)
        {
            ulong Epoch = SharedObjectHome.TableEpoch;
            List<IHandleObject> Shared = new List<IHandleObject>();
            foreach (IHandleObject Object in Objects)
            {
                // An object with no handle left has no hold at the home, and one refused record would refuse the whole request.
                if (SharedObjectClient.TryGetKey(Object, out SharedEventKey Key) && Key.TableEpoch == Epoch && Instance.WinHelper.HandleManager.HasHandleToObject(Object))
                    Shared.Add(Object);
            }

            if (Shared.Count == 0 || IsEnded)
            {
                Complete(Instance);
                return;
            }

            int RecordsEnd = SharedObjectHome.LaunchHeaderBytes + Shared.Count * SharedObjectHome.RecordBytes;
            byte[] Input = SharedObjectClient.Request(Instance, RecordsEnd + (Recipient.IsLaunch ? 0 : SharedObjectHome.MemberBytes), out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Shared.Count);
            for (int Index = 0; Index < Shared.Count; Index++)
            {
                SharedObjectClient.TryGetKey(Shared[Index], out SharedEventKey Key);
                SharedObjectHome.EncodeRecord(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RecordBytes), Key.RecordId, Key.RecordGeneration);
            }

            if (!Recipient.IsLaunch)
                SharedObjectHome.EncodeMember(Body.Slice(RecordsEnd), Recipient.Member);

            // The deadline is on the host clock, which the home reads too.
            long Deadline = Environment.TickCount64 + (Recipient.IsLaunch ? GuestProcessLauncher.LongestStartupMilliseconds : PushMilliseconds);
            _exported = true;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectExport, SpawnToken, (ulong)Deadline, Input, Shared.Count * SharedObjectHome.TicketBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status == NTSTATUS.STATUS_SUCCESS && Answer.Length >= Shared.Count * SharedObjectHome.TicketBytes && Result == Epoch)
                    {
                        for (int Index = 0; Index < Shared.Count; Index++)
                            Tickets[Shared[Index]] = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(Index * SharedObjectHome.TicketBytes));

                        // The end of a push names its ticket, which an end that came before this answer did not have.
                        if (!Recipient.IsLaunch && IsEnded)
                            EndPush(Instance);
                    }
                    else
                    {
                        Utils.LogError($"[SharedPublication] The home issued no tickets for {Shared.Count} objects of {Subject} ({Status}), so they do not cross.");
                    }

                    Complete(Instance);
                    return Status;
                }));
        }

        private void Complete(BinaryEmulator Instance)
        {
            Completion.TrySetResult(this);
            Instance.WakeSignal.Bump();
        }

        // Runs under KernelLock. A launch ends when it is over, and a push only when its handle did not arrive.
        internal void End(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0)
                return;

            if (!Recipient.IsLaunch)
                EndPush(Instance);
            else if (_exported)
                SharedLaunch.PostEnd(Instance, SpawnToken, 0);
        }

        // Runs under KernelLock, once the target took the handle. The ticket is the target's from here, and the home keeps
        // it past the end of this process.
        internal void Deliver(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0)
                return;

            foreach (ulong Ticket in Tickets.Values)
                SharedLaunch.PostEnd(Instance, 0, Ticket, Delivered: true);
            Tickets.Clear();
        }

        // Runs under KernelLock, from the pump, after Abandon.
        internal void EndAbandoned(BinaryEmulator Instance)
        {
            if (Recipient.IsLaunch)
                SharedLaunch.PostEnd(Instance, SpawnToken, 0);
            else
                EndPush(Instance);
        }

        private void EndPush(BinaryEmulator Instance)
        {
            Instance.WinHelper.Release(TakeHold());
            foreach (ulong Ticket in Tickets.Values)
                SharedLaunch.PostEnd(Instance, 0, Ticket);
            Tickets.Clear();
        }

        // Can run under SchedulerLock, so the pump tells the home.
        void IAbandonableWork.Abandon()
        {
            Interlocked.Exchange(ref Dropped, null)?.Invoke();
            if (Interlocked.Exchange(ref _ended, 1) == 0)
                SharedLaunch.QueueEnd(this);
        }
    }
}
