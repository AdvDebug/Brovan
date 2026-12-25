using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// The events that one launch shares, or the event, mutex or semaphore that one push shares, and the tickets that carry
    /// them to the recipient.
    /// </summary>
    internal sealed class SharedPublication : IAbandonableWork
    {
        // The delivery's timeout, then the time the target's redeem may take to reach the home.
        private const int PushMilliseconds = 2 * GuestSessionMailbox.ResponseTimeoutMilliseconds;

        // A mutex whose state changed while the home made its record is published again this many times.
        private const int MutexAttempts = 3;

        // The tickets of a launch name this token, so the launch never draws another one. Zero for a push.
        internal readonly uint SpawnToken;

        internal Func<SharedPublication, NTSTATUS> Resume;

        // Can run under SchedulerLock.
        internal Action Dropped;

        private readonly TaskCompletionSource<SharedPublication> Completion;
        private readonly TicketRecipient Recipient;
        private readonly WinEvent[] Selected;

        // The mutex of a push, and its proxy once the home keeps its state.
        private WinMutex Mutex;

        // The semaphore of a push.
        private WinSemaphore Semaphore;

        // Why a push has no ticket, in the words of its Issues line.
        internal string Failure { get; private set; } = "got no ticket from the home";
        private readonly Dictionary<IHandleObject, ulong> Tickets = new Dictionary<IHandleObject, ulong>(ReferenceEqualityComparer.Instance);

        // A push keeps a handle on its object until the delivery has it, so the object has a holder at the home.
        private HeldHandle Held;
        private bool _exported;
        private int _ended;

        private SharedPublication(in TicketRecipient Recipient, WinEvent[] Selected)
        {
            this.Recipient = Recipient;
            this.Selected = Selected;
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

            List<WinEvent> Events = null;
            int Skipped = 0;
            foreach (IHandleObject Object in Objects)
            {
                if (Object is not WinEvent { IsNamed: false } Event || (!Event.IsShared && Event.EverUsedLocally) || (Events != null && Events.Contains(Event)))
                    continue;

                if (Events != null && Events.Count == SharedObjectHome.MaxLaunchEvents)
                    Skipped++;
                else
                    (Events ??= new List<WinEvent>()).Add(Event);
            }

            if (Events == null)
                return null;

            if (Skipped != 0)
                Utils.LogError($"[SharedPublication] One launch carries {SharedObjectHome.MaxLaunchEvents} shared events, so {Skipped} more do not cross.");

            SharedPublication Publication = new SharedPublication(TicketRecipient.OfLaunch(GuestProcessLauncher.NextSpawnToken()), Events.ToArray());
            Publication.Publish(Instance);
            return Publication;
        }

        // Runs under KernelLock, for an event with no name that this process never used.
        internal static SharedPublication BeginPush(BinaryEmulator Instance, WinEvent Event, in MemberIncarnation Target, in HeldHandle Held)
        {
            SharedPublication Publication = new SharedPublication(TicketRecipient.OfMember(Target), new[] { Event }) { Held = Held };
            Publication.Publish(Instance);
            return Publication;
        }

        // Runs under KernelLock, for a mutex with no name that no wait in this process named.
        internal static SharedPublication BeginPush(BinaryEmulator Instance, WinMutex Mutex, in MemberIncarnation Target, in HeldHandle Held)
        {
            SharedPublication Publication = new SharedPublication(TicketRecipient.OfMember(Target), Array.Empty<WinEvent>()) { Mutex = Mutex, Held = Held };
            if (Mutex is WinSharedMutex)
                Publication.Export(Instance);
            else
                Publication.PublishMutex(Instance, 1);
            return Publication;
        }

        // Runs under KernelLock, for a semaphore with no name.
        internal static SharedPublication BeginPush(BinaryEmulator Instance, WinSemaphore Semaphore, in MemberIncarnation Target, in HeldHandle Held)
        {
            SharedPublication Publication = new SharedPublication(TicketRecipient.OfMember(Target), Array.Empty<WinEvent>()) { Semaphore = Semaphore, Held = Held };
            if (Semaphore.IsShared)
                Publication.Export(Instance);
            else
                Publication.PublishSemaphore(Instance);
            return Publication;
        }

        // The delivery keeps the object from here on.
        internal HeldHandle TakeHold()
        {
            HeldHandle Taken = Held;
            Held = default;
            return Taken;
        }

        internal bool TryGetTicket(WinEvent Event, out SharedEventKey Key, out ulong Ticket)
        {
            Key = Event.Shared;
            return Tickets.TryGetValue(Event, out Ticket) && Key != null;
        }

        internal bool TryGetMutexTicket(out SharedEventKey Key, out ulong Ticket)
        {
            Ticket = 0;
            return SharedObjectClient.TryGetKey(Mutex, out Key) && Tickets.TryGetValue(Mutex, out Ticket);
        }

        internal bool TryGetSemaphoreTicket(out SharedEventKey Key, out ulong Ticket)
        {
            Ticket = 0;
            return SharedObjectClient.TryGetKey(Semaphore, out Key) && Tickets.TryGetValue(Semaphore, out Ticket);
        }

        // The record starts with a count of zero. The share takes the count the semaphore has then, and a release gives it to the home.
        private void PublishSemaphore(BinaryEmulator Instance)
        {
            byte[] Input = SharedObjectClient.Request(Instance, sizeof(int), out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Semaphore.MaximumCount);
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Semaphore, 0, Input, SharedObjectHome.RecordBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status != NTSTATUS.STATUS_SUCCESS || Answer.Length < SharedObjectHome.RecordBytes || Result != SharedObjectHome.TableEpoch)
                    {
                        Utils.LogError($"[SharedPublication] The home made no record for the semaphore of a push ({Status}), so it does not cross.");
                        Fail(Instance, "got no record from the home");
                        return Status;
                    }

                    SharedEventKey Key = new SharedEventKey(BinaryPrimitives.ReadInt32LittleEndian(Answer), BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4)), Result);
                    if (!Instance.WinHelper.StillHolds(Held) || !Semaphore.TryShare(Instance, Key, out int Count))
                    {
                        PostClose(Instance, Key.RecordId, Key.RecordGeneration);

                        // Another push can have shared the semaphore while this one waited for its record.
                        if (Semaphore.IsShared)
                            Export(Instance);
                        else
                            Fail(Instance, "has a wait of this process or a use that stays in it");
                        return Status;
                    }

                    if (Count != 0)
                    {
                        byte[] Release = SharedObjectClient.Request(Instance, sizeof(int), out Span<byte> Units);
                        BinaryPrimitives.WriteInt32LittleEndian(Units, Count);
                        RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectReleaseSemaphore, (uint)Key.RecordId, Key.RecordGeneration, Release, 0,
                            SharedObjectClient.Ignore));
                    }

                    Export(Instance);
                    return Status;
                }));
        }

        // The record starts in the state the mutex has now. The answer moves the mutex only if it still has that state,
        // so the home and this process never both decide it.
        private void PublishMutex(BinaryEmulator Instance, int Attempt)
        {
            WinMutex Local = Mutex;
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
                        Utils.LogError($"[SharedPublication] The home made no record for the mutex of a push ({Status}), so it does not cross.");
                        Fail(Instance, "got no record from the home");
                        return Status;
                    }

                    int Id = BinaryPrimitives.ReadInt32LittleEndian(Answer);
                    uint Generation = BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4));
                    if (TryMove(Instance, Local, new SharedEventKey(Id, Generation, Result), OwnerThread, Recursion, WasAbandoned))
                    {
                        Export(Instance);
                        return Status;
                    }

                    // The record names a state the mutex no longer has, so it goes.
                    PostClose(Instance, Id, Generation);
                    if (Mutex is WinSharedMutex)
                        Export(Instance);
                    else if (Local.EverWaitedLocally)
                        Fail(Instance, "was waited on in this process");
                    else if (!Instance.WinHelper.StillHolds(Held))
                        Fail(Instance, "lost the handle that kept it");
                    else if (Attempt < MutexAttempts && Volatile.Read(ref _ended) == 0)
                        PublishMutex(Instance, Attempt + 1);
                    else
                        Fail(Instance, "changed its state while the home made its record");
                    return Status;
                }));
        }

        private void Fail(BinaryEmulator Instance, string Reason)
        {
            Failure = Reason;
            Complete(Instance);
        }

        private static void PostClose(BinaryEmulator Instance, int Id, uint Generation)
            => RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectClose, (uint)Id, Generation, SharedObjectClient.Request(Instance, 0, out _), 0,
                SharedObjectClient.Ignore));

        // Runs under KernelLock. Every handle of the mutex names the proxy afterwards, the held one too.
        private bool TryMove(BinaryEmulator Instance, WinMutex Local, SharedEventKey Key, uint OwnerThread, int Recursion, bool WasAbandoned)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (!Helper.StillHolds(Held) || !Local.TryMove(OwnerThread, Recursion, WasAbandoned))
            {
                // Another push moved the mutex while this one waited for its record.
                if (Helper.HandleManager.GetObjectByHandle(Held.Handle) is WinSharedMutex Moved && ReferenceEquals(Held.Object, Local) && Local.IsMoved)
                {
                    Mutex = Moved;
                    Held = Held with { Object = Moved };
                }

                return false;
            }

            WinSharedMutex Proxy = new WinSharedMutex { Name = Local.Name, RecordId = Key.RecordId, RecordGeneration = Key.RecordGeneration, TableEpoch = Key.TableEpoch };
            Helper.HandleManager.ReplaceObject(Local, Proxy);
            Helper.WinMutexes.Remove(Local);
            Helper.WinMutexes.Add(Proxy);
            Mutex = Proxy;
            Held = Held with { Object = Proxy };
            return true;
        }

        private void Publish(BinaryEmulator Instance)
        {
            List<WinEvent> Fresh = new List<WinEvent>();
            foreach (WinEvent Event in Selected)
            {
                if (!Event.IsShared)
                    Fresh.Add(Event);
            }

            if (Fresh.Count == 0)
            {
                Export(Instance);
                return;
            }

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

                    Export(Instance);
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
            foreach (WinEvent Event in Selected)
            {
                // An event with no handle left has no hold at the home, and one refused record would refuse the whole request.
                if (Event.Shared is SharedEventKey Key && Key.TableEpoch == Epoch && Instance.WinHelper.HandleManager.HasHandleToObject(Event))
                    Shared.Add(Event);
            }

            if (SharedObjectClient.TryGetKey(Mutex, out SharedEventKey MutexKey) && MutexKey.TableEpoch == Epoch && Instance.WinHelper.HandleManager.HasHandleToObject(Mutex))
                Shared.Add(Mutex);

            if (SharedObjectClient.TryGetKey(Semaphore, out SharedEventKey SemaphoreKey) && SemaphoreKey.TableEpoch == Epoch && Instance.WinHelper.HandleManager.HasHandleToObject(Semaphore))
                Shared.Add(Semaphore);

            if (Shared.Count == 0 || Volatile.Read(ref _ended) != 0)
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
                        if (!Recipient.IsLaunch && Volatile.Read(ref _ended) != 0)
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
                SharedEventLaunch.PostEnd(Instance, SpawnToken, 0);
        }

        // Runs under KernelLock, once the target took the handle. The ticket is the target's from here, and the home keeps
        // it past the end of this process.
        internal void Deliver(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0)
                return;

            foreach (ulong Ticket in Tickets.Values)
                SharedEventLaunch.PostEnd(Instance, 0, Ticket, Delivered: true);
            Tickets.Clear();
        }

        // Runs under KernelLock, from the pump, after Abandon.
        internal void EndAbandoned(BinaryEmulator Instance)
        {
            if (Recipient.IsLaunch)
                SharedEventLaunch.PostEnd(Instance, SpawnToken, 0);
            else
                EndPush(Instance);
        }

        private void EndPush(BinaryEmulator Instance)
        {
            Instance.WinHelper.Release(TakeHold());
            foreach (ulong Ticket in Tickets.Values)
                SharedEventLaunch.PostEnd(Instance, 0, Ticket);
            Tickets.Clear();
        }

        // Can run under SchedulerLock, so the pump tells the home.
        void IAbandonableWork.Abandon()
        {
            Interlocked.Exchange(ref Dropped, null)?.Invoke();
            if (Interlocked.Exchange(ref _ended, 1) == 0)
                SharedEventLaunch.QueueEnd(this);
        }
    }
}
