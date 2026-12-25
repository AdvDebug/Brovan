using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class SharedLaunch
    {
        private sealed class Inherited
        {
            internal IHandleObject Object;
            internal bool IsNamed;
            internal SharedEventKey Key;
            internal ulong Ticket;
            internal readonly List<ulong> Handles = new List<ulong>();
        }

        private static readonly List<Inherited> Arrived = new List<Inherited>();

        private static readonly List<SharedPublication> Abandoned = new List<SharedPublication>();
        private static volatile bool _endsDue;

        internal static bool EndsDue => _endsDue;

        internal static void QueueEnd(SharedPublication Publication)
        {
            lock (Abandoned)
                Abandoned.Add(Publication);
            _endsDue = true;
        }

        // Runs under KernelLock, from the pump.
        internal static void SendEnds(BinaryEmulator Instance)
        {
            SharedPublication[] Ended;
            lock (Abandoned)
            {
                _endsDue = false;
                Ended = Abandoned.ToArray();
                Abandoned.Clear();
            }

            foreach (SharedPublication Publication in Ended)
                Publication.EndAbandoned(Instance);
        }

        // Ends the tickets of a launch, or the one ticket of a push when the spawn token is zero. A delivered ticket of a
        // push is left to its member instead.
        internal static void PostEnd(BinaryEmulator Instance, uint SpawnToken, ulong Ticket, bool Delivered = false)
        {
            byte[] Input = SharedObjectClient.Request(Instance, Delivered ? 1 : 0, out Span<byte> Body);
            if (Delivered)
                Body[0] = SharedObjectHome.TicketDelivered;

            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectEndTickets, SpawnToken, Ticket, Input, 0, SharedObjectClient.Ignore));
        }

        internal static IHandleObject Adopt(SharedEventKey Key, ulong Ticket, ulong Handle, string Name, Func<IHandleObject> Make)
        {
            foreach (Inherited Each in Arrived)
            {
                if (Each.Key.Names(Key))
                {
                    Each.Handles.Add(Handle);
                    return Each.Object;
                }
            }

            if (Arrived.Count == SharedObjectHome.MaxLaunchObjects)
            {
                Utils.LogError($"[SharedLaunch] The launch record carries too many shared objects, so handle 0x{Handle:X} stays reserved.");
                return null;
            }

            Inherited Added = new Inherited { Object = Make(), IsNamed = Name.Length != 0, Key = Key, Ticket = Ticket };
            Added.Handles.Add(Handle);
            Arrived.Add(Added);
            return Added.Object;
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
                Each.Handles.RemoveAll(Handle => !ReferenceEquals(Handles.GetObjectByHandle(Handle), Each.Object));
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
                {
                    if (Each.Object is WinSharedMutex Mutex)
                        Instance.WinHelper.WinMutexes.Add(Mutex);
                    if (Each.IsNamed)
                        SharedObjectClient.TakeName(Instance, Each.Object);
                    continue;
                }

                foreach (ulong Handle in Each.Handles)
                {
                    Utils.LogError($"[SharedLaunch] The home gave no hold for the inherited object at handle 0x{Handle:X} ({Answer}), so the value stays reserved.");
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
                SharedObjectHome.EncodeRedeem(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RedeemBytes), Pending[Index].Ticket, Pending[Index].Key);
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
