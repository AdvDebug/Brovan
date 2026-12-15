using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class LaunchPublication : IAbandonableWork
    {
        // The tickets name this token, so the launch never draws another one.
        internal readonly uint SpawnToken;

        internal Func<LaunchPublication, NTSTATUS> Resume;

        // Can run under SchedulerLock.
        internal Action Dropped;

        private readonly TaskCompletionSource<LaunchPublication> Completion;
        private readonly WinEvent[] Selected;
        private readonly Dictionary<WinEvent, ulong> Tickets = new Dictionary<WinEvent, ulong>(ReferenceEqualityComparer.Instance);
        private bool _exported;
        private int _ended;

        private LaunchPublication(uint SpawnToken, WinEvent[] Selected)
        {
            this.SpawnToken = SpawnToken;
            this.Selected = Selected;
            Completion = new TaskCompletionSource<LaunchPublication>(this, TaskCreationOptions.RunContinuationsAsynchronously);
        }

        internal Task<LaunchPublication> Done => Completion.Task;

        // Runs under KernelLock.
        internal static LaunchPublication TryBegin(BinaryEmulator Instance, List<IHandleObject> Objects)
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
                Utils.LogError($"[LaunchPublication] One launch carries {SharedObjectHome.MaxLaunchEvents} shared events, so {Skipped} more do not cross.");

            LaunchPublication Publication = new LaunchPublication(GuestProcessLauncher.NextSpawnToken(), Events.ToArray());
            Publication.Publish(Instance);
            return Publication;
        }

        internal bool TryGetTicket(WinEvent Event, out SharedEventKey Key, out ulong Ticket)
        {
            Key = Event.Shared;
            return Tickets.TryGetValue(Event, out Ticket) && Key != null;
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
                        Utils.LogError($"[LaunchPublication] The home made no records for {Fresh.Count} events of a launch ({Status}), so they do not cross.");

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
            List<WinEvent> Shared = new List<WinEvent>();
            foreach (WinEvent Event in Selected)
            {
                // An event with no handle left has no hold at the home, and one refused record would refuse the whole request.
                if (Event.Shared is SharedEventKey Key && Key.TableEpoch == Epoch && Instance.WinHelper.HandleManager.HasHandleToObject(Event))
                    Shared.Add(Event);
            }

            if (Shared.Count == 0 || Volatile.Read(ref _ended) != 0)
            {
                Complete(Instance);
                return;
            }

            byte[] Input = SharedObjectClient.Request(Instance, SharedObjectHome.LaunchHeaderBytes + Shared.Count * SharedObjectHome.RecordBytes, out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Shared.Count);
            for (int Index = 0; Index < Shared.Count; Index++)
            {
                SharedEventKey Key = Shared[Index].Shared;
                SharedObjectHome.EncodeRecord(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RecordBytes), Key.RecordId, Key.RecordGeneration);
            }

            // The deadline is on the host clock, which the home reads too.
            long Deadline = Environment.TickCount64 + GuestProcessLauncher.LongestStartupMilliseconds;
            _exported = true;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectExport, SpawnToken, (ulong)Deadline, Input, Shared.Count * SharedObjectHome.TicketBytes,
                (Instance, _, Status, Result, Answer) =>
                {
                    if (Status == NTSTATUS.STATUS_SUCCESS && Answer.Length >= Shared.Count * SharedObjectHome.TicketBytes && Result == Epoch)
                    {
                        for (int Index = 0; Index < Shared.Count; Index++)
                            Tickets[Shared[Index]] = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(Index * SharedObjectHome.TicketBytes));
                    }
                    else
                    {
                        Utils.LogError($"[LaunchPublication] The home issued no tickets for {Shared.Count} events of a launch ({Status}), so they do not cross.");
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

        // Runs under KernelLock.
        internal void End(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0 || !_exported)
                return;

            SharedEventLaunch.PostEnd(Instance, SpawnToken);
        }

        // Can run under SchedulerLock, so the pump tells the home.
        void IAbandonableWork.Abandon()
        {
            Interlocked.Exchange(ref Dropped, null)?.Invoke();
            if (Interlocked.Exchange(ref _ended, 1) == 0)
                SharedEventLaunch.QueueEnd(SpawnToken);
        }
    }

    internal static class SharedEventLaunch
    {
        private sealed class Inherited
        {
            internal WinEvent Event;
            internal SharedEventKey Key;
            internal ulong Ticket;
            internal readonly List<ulong> Handles = new List<ulong>();
        }

        private static readonly List<Inherited> Arrived = new List<Inherited>();

        private static readonly List<uint> EndedLaunches = new List<uint>();
        private static volatile bool _endsDue;

        internal static bool EndsDue => _endsDue;

        internal static void QueueEnd(uint SpawnToken)
        {
            lock (EndedLaunches)
                EndedLaunches.Add(SpawnToken);
            _endsDue = true;
        }

        // Runs under KernelLock, from the pump.
        internal static void SendEnds(BinaryEmulator Instance)
        {
            uint[] Ended;
            lock (EndedLaunches)
            {
                _endsDue = false;
                Ended = EndedLaunches.ToArray();
                EndedLaunches.Clear();
            }

            foreach (uint SpawnToken in Ended)
                PostEnd(Instance, SpawnToken);
        }

        internal static void PostEnd(BinaryEmulator Instance, uint SpawnToken)
            => RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectEndLaunch, SpawnToken, 0, SharedObjectClient.Request(Instance, 0, out _), 0,
                SharedObjectClient.Ignore));

        internal static WinEvent Adopt(WinSysHelper Helper, uint EventType, SharedEventKey Key, ulong Ticket, ulong Handle)
        {
            foreach (Inherited Each in Arrived)
            {
                if (Each.Key.RecordId == Key.RecordId && Each.Key.RecordGeneration == Key.RecordGeneration && Each.Key.TableEpoch == Key.TableEpoch)
                {
                    Each.Handles.Add(Handle);
                    return Each.Event;
                }
            }

            if (Arrived.Count == SharedObjectHome.MaxLaunchEvents)
            {
                Utils.LogError($"[SharedEventLaunch] The launch record carries too many shared events, so handle 0x{Handle:X} stays reserved.");
                return null;
            }

            Inherited Added = new Inherited { Event = new WinEvent { Name = Helper.GenerateAnonymousObjectName("Event_"), EventType = EventType }, Key = Key, Ticket = Ticket };
            Added.Event.TryShare(Key, out _);
            Added.Handles.Add(Handle);
            Arrived.Add(Added);
            return Added.Event;
        }

        // Runs before this process publishes its startup, because the creator ends the launch after that and the unused tickets go.
        internal static void BindInherited(BinaryEmulator Instance)
        {
            if (Arrived.Count == 0)
                return;

            HandleManager Handles = Instance.WinHelper.HandleManager;
            List<Inherited> Pending = new List<Inherited>();
            foreach (Inherited Each in Arrived)
            {
                Each.Handles.RemoveAll(Handle => !ReferenceEquals(Handles.GetObjectByHandle(Handle), Each.Event));
                if (Each.Handles.Count != 0)
                    Pending.Add(Each);
            }

            Arrived.Clear();
            if (Pending.Count == 0)
                return;

            byte[] Output = new byte[Pending.Count * 4];
            NTSTATUS Status = Redeem(Instance, Pending, Output, out ulong Epoch);

            for (int Index = 0; Index < Pending.Count; Index++)
            {
                Inherited Each = Pending[Index];
                NTSTATUS Answer = Status != NTSTATUS.STATUS_SUCCESS ? Status
                    : Each.Key.TableEpoch != Epoch ? NTSTATUS.STATUS_INVALID_HANDLE
                    : (NTSTATUS)BinaryPrimitives.ReadUInt32LittleEndian(Output.AsSpan(Index * 4));
                if (Answer == NTSTATUS.STATUS_SUCCESS)
                    continue;

                foreach (ulong Handle in Each.Handles)
                {
                    Utils.LogError($"[SharedEventLaunch] The home gave no hold for the inherited event at handle 0x{Handle:X} ({Answer}), so the value stays reserved.");
                    if (Handles.TryRemoveHandle(Handle, out HandleEntry Entry))
                        Handles.AddHandleAt(Handle, new WinUncarriedHandle(), Entry.Permissions, Entry.Flags);
                }
            }
        }

        // Takes KernelLock for each attempt, and sleeps between two attempts with no lock held.
        private static NTSTATUS Redeem(BinaryEmulator Instance, List<Inherited> Pending, byte[] Output, out ulong Epoch)
        {
            Epoch = 0;
            if (SharedObjectHome.Disabled || GuestSession.OwnSlot < 0)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            byte[] Input = null;
            long Deadline = Environment.TickCount64 + GuestSessionMailbox.ResponseTimeoutMilliseconds;
            while (true)
            {
                NTSTATUS Status;
                int Length;
                using (Instance.KernelLock.EnterScope())
                {
                    Input ??= EncodeRedeem(Instance, Pending);
                    Status = TryRedeem(Instance, Input, Output, out Epoch, out Length);
                }

                if (Status == NTSTATUS.STATUS_SUCCESS && Length < Output.Length)
                    return NTSTATUS.STATUS_UNSUCCESSFUL;
                if (Status != NTSTATUS.STATUS_RETRY)
                    return Status;
                if (Environment.TickCount64 >= Deadline)
                    return NTSTATUS.STATUS_IO_TIMEOUT;

                Thread.Sleep(GuestProcessLauncher.StartupPollMilliseconds);
            }
        }

        private static byte[] EncodeRedeem(BinaryEmulator Instance, List<Inherited> Pending)
        {
            byte[] Input = SharedObjectClient.Request(Instance, SharedObjectHome.LaunchHeaderBytes + Pending.Count * SharedObjectHome.RedeemBytes, out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Pending.Count);
            for (int Index = 0; Index < Pending.Count; Index++)
            {
                Span<byte> Entry = Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RedeemBytes);
                BinaryPrimitives.WriteUInt64LittleEndian(Entry, Pending[Index].Ticket);
                SharedObjectHome.EncodeRecord(Entry.Slice(8), Pending[Index].Key.RecordId, Pending[Index].Key.RecordGeneration);
            }

            return Input;
        }

        // Runs under KernelLock. STATUS_RETRY when no home took the request.
        private static NTSTATUS TryRedeem(BinaryEmulator Instance, byte[] Input, byte[] Output, out ulong Epoch, out int Length)
        {
            Epoch = 0;
            Length = 0;
            uint Launch = GuestSession.SpawnToken;
            if (!SharedObjectHome.IsHome && SharedObjectHome.TryReadHome(out MemberIncarnation Home, out uint ProcessId, out uint State, out _)
                && State == SharedObjectHome.StateServing && Home != GuestSession.OwnIncarnation)
            {
                MailboxOutcome Outcome = RemoteCalls.Send(Instance, SharedObjectClient.FindMember(Instance, ProcessId, Home), SessionOperation.ObjectRedeem, Launch, 0,
                    Input, Output, out NTSTATUS Status, out Length, out Epoch);
                if (Outcome == MailboxOutcome.Answered)
                    return Status;
                if (Outcome == MailboxOutcome.TooLarge)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            // No home answered. The member that takes the role reads what the last home handed over.
            if (!SharedObjectHome.TryClaim(Instance))
                return NTSTATUS.STATUS_RETRY;

            return SharedObjectHome.Serve(Instance, GuestSession.OwnIncarnation, SessionOperation.ObjectRedeem, Launch, 0, Input, Output, out Epoch, out Length);
        }
    }
}
