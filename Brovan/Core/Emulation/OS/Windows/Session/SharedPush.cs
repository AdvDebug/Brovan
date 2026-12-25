using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// An event, a mutex or a semaphore with no name that NtDuplicateObject gives to a process that already runs. The pusher shares it
    /// as a launch shares an event, with a ticket for the target member, and the target takes its hold with that ticket.
    /// </summary>
    internal static class SharedPush
    {
        // Runs under KernelLock, in the pusher.
        internal static bool MayPush(BinaryEmulator Instance, ulong Handle, WinEvent Event)
        {
            string Reason = Event.IsNamed ? "has a name"
                : !Event.IsShared && Event.EverUsedLocally ? "was used in this process"
                : SharedObjectHome.Disabled || GuestSession.OwnSlot < 0 ? "has no session to share it in"
                : null;
            if (Reason == null)
                return true;

            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[-] Event handle 0x{Handle:X} {Reason}, so it cannot pass to another process.", LogFlags.Issues);
            return false;
        }

        // Runs under KernelLock, in the pusher. A mutex that a wait in this process named stays here, because the home cannot
        // take over what those waits left.
        internal static bool MayPush(BinaryEmulator Instance, ulong Handle, WinMutex Mutex)
        {
            string Reason = Mutex.IsNamed ? "has a name"
                : Mutex is not WinSharedMutex && Mutex.EverWaitedLocally ? "was waited on in this process"
                : SharedObjectHome.Disabled || GuestSession.OwnSlot < 0 ? "has no session to share it in"
                : null;
            if (Reason == null)
                return true;

            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[-] Mutex handle 0x{Handle:X} {Reason}, so it cannot pass to another process.", LogFlags.Issues);
            return false;
        }

        // Runs under KernelLock, in the pusher.
        internal static bool MayPush(BinaryEmulator Instance, ulong Handle, WinSemaphore Semaphore)
        {
            string Reason = Semaphore.IsNamed ? "has a name"
                : SharedObjectHome.Disabled || GuestSession.OwnSlot < 0 ? "has no session to share it in"
                : null;
            if (Reason == null)
                return true;

            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[-] Semaphore handle 0x{Handle:X} {Reason}, so it cannot pass to another process.", LogFlags.Issues);
            return false;
        }

        // Runs under KernelLock, in the target. A process holds each record through one object, so a record that a handle
        // here already names keeps its proxy.
        private static T? FindHeld<T>(WinSysHelper Helper, SharedEventKey Key) where T : class, IHandleObject
        {
            foreach (KeyValuePair<ulong, IHandleObject> Entry in Helper.HandleManager.SnapshotHandles())
            {
                if (Entry.Value is T Known && SharedObjectClient.TryGetKey(Known, out SharedEventKey Held) && Held.Names(Key))
                    return Known;
            }

            return null;
        }

        internal static WinSemaphore AdoptSemaphore(WinSysHelper Helper, int Maximum, SharedEventKey Key)
            => FindHeld<WinSemaphore>(Helper, Key) ?? new WinSemaphore { Name = Helper.GenerateAnonymousObjectName("Semaphore_"), MaximumCount = Maximum, Shared = Key };

        internal static WinEvent Adopt(WinSysHelper Helper, uint EventType, SharedEventKey Key)
        {
            WinEvent? Known = FindHeld<WinEvent>(Helper, Key);
            if (Known != null)
                return Known;

            WinEvent Proxy = new WinEvent { Name = Helper.GenerateAnonymousObjectName("Event_"), EventType = EventType };
            Proxy.TryShare(Key, out _);
            return Proxy;
        }

        // Runs under KernelLock, in the target. The proxy of a record this process already holds is in the list of its
        // mutexes. A new proxy joins the list with its first handle, in Redeem.
        internal static WinSharedMutex AdoptMutex(WinSysHelper Helper, SharedEventKey Key)
        {
            foreach (WinMutex Mutex in Helper.WinMutexes)
            {
                if (SharedObjectClient.TryGetKey(Mutex, out SharedEventKey Held) && Held.Names(Key))
                    return (WinSharedMutex)Mutex;
            }

            return new WinSharedMutex { Name = Helper.GenerateAnonymousObjectName("Mutant_"), RecordId = Key.RecordId, RecordGeneration = Key.RecordGeneration,
                TableEpoch = Key.TableEpoch };
        }

        /// <summary>
        /// The redeems of a proxy that this process did not hold when its first pushed handle arrived. One hold keeps the
        /// record for every handle of the proxy, so a handle whose own redeem the home refused stays usable when another
        /// redeem gave the hold.
        /// </summary>
        internal sealed class Arrival
        {
            private static readonly IReadOnlyList<ulong> None = Array.Empty<ulong>();

            private readonly List<ulong> Refused = new List<ulong>();
            private int Pending;
            private bool Held;

            internal void Sent() => Pending++;

            /// <returns>True once every redeem on its way has answered. Unheld then names the refused handles when no redeem
            /// gave a hold, and nothing when one did.</returns>
            internal bool Answered(ulong Handle, bool Gave, out IReadOnlyList<ulong> Unheld)
            {
                Unheld = None;
                Pending--;
                if (Gave)
                    Held = true;
                else
                    Refused.Add(Handle);

                if (Pending != 0)
                    return false;

                if (!Held)
                    Unheld = Refused;
                return true;
            }
        }

        private static readonly Dictionary<IHandleObject, Arrival> Arrivals = new Dictionary<IHandleObject, Arrival>(ReferenceEqualityComparer.Instance);

        // Runs under KernelLock, in the target, once the handle is placed. The request is ordered, so the home has it before
        // any set, reset, release or wait that this process sends for the new handle.
        internal static void Redeem(BinaryEmulator Instance, IHandleObject Object, ulong Ticket, ulong Handle)
        {
            SharedObjectClient.TryGetKey(Object, out SharedEventKey Key);

            // An object with another handle and no redeem on its way was held before this push.
            if (!Arrivals.TryGetValue(Object, out Arrival Arriving) && Instance.WinHelper.HandleManager.CountHandlesByObjectId(Object.ObjectId) == 1)
            {
                Arriving = new Arrival();
                Arrivals[Object] = Arriving;
                if (Object is WinSharedMutex Adopted)
                    Instance.WinHelper.WinMutexes.Add(Adopted);
            }

            Arriving?.Sent();

            byte[] Input = SharedObjectClient.Request(Instance, SharedObjectHome.LaunchHeaderBytes + SharedObjectHome.RedeemBytes, out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, 1);
            SharedObjectHome.EncodeRedeem(Body.Slice(SharedObjectHome.LaunchHeaderBytes), Ticket, Key);

            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectRedeem, 0, 0, Input, 4, (Instance, _, Status, Result, Answer) =>
            {
                NTSTATUS Held = Status != NTSTATUS.STATUS_SUCCESS ? Status
                    : Result != Key.TableEpoch || Answer.Length < 4 ? NTSTATUS.STATUS_INVALID_HANDLE
                    : (NTSTATUS)BinaryPrimitives.ReadUInt32LittleEndian(Answer);
                Settle(Instance, Object, Arriving, Handle, Held);
                return Held;
            }));
        }

        // A process that held the record before the push has no arrival, and its refused handle stays usable.
        private static void Settle(BinaryEmulator Instance, IHandleObject Object, Arrival Arriving, ulong Handle, NTSTATUS Status)
        {
            if (Status != NTSTATUS.STATUS_SUCCESS)
                Utils.LogError($"[SharedPush] The home gave no hold for the pushed object at handle 0x{Handle:X} ({Status}).");

            if (Arriving == null || !Arriving.Answered(Handle, Status == NTSTATUS.STATUS_SUCCESS, out IReadOnlyList<ulong> Unheld))
                return;

            Arrivals.Remove(Object);
            foreach (ulong Refused in Unheld)
                Reserve(Instance, Object, Refused);
        }

        // The proxy held nothing at the home, so it leaves without a close.
        private static void Reserve(BinaryEmulator Instance, IHandleObject Object, ulong Handle)
        {
            HandleManager Handles = Instance.WinHelper.HandleManager;
            if (!ReferenceEquals(Handles.GetObjectByHandle(Handle), Object) || !Handles.TryRemoveHandle(Handle, out HandleEntry Entry, out bool LastHandle))
                return;

            Utils.LogError($"[SharedPush] No redeem gave a hold for the pushed object at handle 0x{Handle:X}, so the value stays reserved.");
            Handles.AddHandleAt(Handle, new WinUncarriedHandle(), Entry.Permissions, Entry.Flags);
            if (LastHandle && Object is WinSharedMutex Proxy)
                Instance.WinHelper.WinMutexes.Remove(Proxy);
        }
    }
}
