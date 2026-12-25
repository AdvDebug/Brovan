using System.Collections.Generic;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The rules follow DXGKEYEDMUTEX in dxgkrnl. The handle that acquired is the owner, not the thread.
    internal sealed class DxgkKeyedMutex : DxgkNtObject, IDxgkNamed
    {
        private enum Ownership : byte
        {
            Owned,
            Free,
            Abandoned,
        }

        internal readonly bool NtSecuritySharing;

        private Ownership State = Ownership.Free;
        private ulong Key;
        private ulong FenceValue;
        private DxgkKeyedMutexHandle Owner;
        private byte[] PrivateData = [];

        // In order of arrival. A wait that ran into its deadline stays until the next acquire.
        private readonly List<DxgkKeyedMutexWait> Waiters = new();

        // NT: the first acquire gets the first key as its fence value too.
        private DxgkKeyedMutex(ulong InitialValue, bool NtSecuritySharing)
        {
            Key = InitialValue;
            FenceValue = InitialValue;
            this.NtSecuritySharing = NtSecuritySharing;
        }

        public DxgkGlobalShare GlobalName { get; set; }

        public override HandleType ObjectType => HandleType.DxgkSharedKeyedMutexHandle;

        internal override string TypeName => "DxgkSharedKeyedMutexObject";

        internal static NTSTATUS TryCreate(BinaryEmulator Instance, DxgkProcess Process, ulong InitialValue, bool NtSecuritySharing, ulong DataPtr, uint DataSize,
            out DxgkKeyedMutex Mutex, out DxgkKeyedMutexHandle Opened)
        {
            Mutex = new DxgkKeyedMutex(InitialValue, NtSecuritySharing);
            Mutex.InsertHeld(Instance);
            Opened = null;
            NTSTATUS Status = NtSecuritySharing || DxgkGlobalShare.TryName(Process, Mutex)
                ? Mutex.TryOpen(Instance, Process, DataPtr, DataSize, out Opened)
                : NTSTATUS.STATUS_NO_MEMORY;

            // An open handle keeps the mutex.
            Mutex.Unreference(Instance);
            return Status;
        }

        // The first open that has private data gives the mutex its size.
        internal NTSTATUS TryOpen(BinaryEmulator Instance, DxgkProcess Process, ulong DataPtr, uint DataSize, out DxgkKeyedMutexHandle Opened)
        {
            Opened = null;
            if (DataSize == 0 ? DataPtr != 0 : PrivateData.Length != 0 ? DataSize != (uint)PrivateData.Length : DataPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            byte[] Data = PrivateData;
            if (DataSize != 0 && PrivateData.Length == 0)
            {
                if (DataSize > MemoryBudget.PooledIoBytes)
                    return NTSTATUS.STATUS_NO_MEMORY;

                Data = new byte[DataSize];
                if (!Instance.ReadMemory(DataPtr, Data))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            DxgkKeyedMutexHandle Created = new(this);
            if (!Process.TryAdd(Created, out _))
                return NTSTATUS.STATUS_NO_MEMORY;

            PrivateData = Data;
            Reference();
            Opened = Created;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT writes a fence value of 0 with each answer that is no error and gives no mutex.
        internal NTSTATUS Acquire(BinaryEmulator Instance, DxgkKeyedMutexHandle Taker, ulong WantedKey, long? Timeout, ulong FenceValuePtr)
        {
            if (State == Ownership.Owned && Owner == Taker)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            bool Taken = State == Ownership.Free && Key == WantedKey;
            if (!Instance.WinHelper.WriteUInt64(FenceValuePtr, Taken ? FenceValue : 0))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (State == Ownership.Abandoned)
                return NTSTATUS.STATUS_ABANDONED;

            if (Taken)
            {
                Own(Taker);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Timeout == 0)
                return NTSTATUS.STATUS_TIMEOUT;

            Waiters.RemoveAll(static Waiter => !Waiter.IsLive);
            DxgkKeyedMutexWait Wait = new() { Taker = Taker, Key = WantedKey, FenceValuePtr = FenceValuePtr };
            Instance.WinHelper.ParkForIoRequest(Wait, Instance.WinHelper.ParseRelativeDeadlineMs(Timeout));
            Waiters.Add(Wait);
            return NTSTATUS.STATUS_PENDING;
        }

        internal NTSTATUS Release(BinaryEmulator Instance, DxgkKeyedMutexHandle Giver, ulong NextKey, ulong NextFenceValue)
        {
            if (State == Ownership.Abandoned)
                return NTSTATUS.STATUS_ABANDONED;

            if (State != Ownership.Owned || Owner != Giver)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Owner = null;
            for (int Index = 0; Index < Waiters.Count; Index++)
            {
                DxgkKeyedMutexWait Waiter = Waiters[Index];
                if (Waiter.Key != NextKey || !Waiter.IsLive)
                    continue;

                // NT copies the value out after the acquire, so a fault leaves the mutex with the waiter.
                Waiters.RemoveAt(Index);
                Own(Waiter.Taker);
                Waiter.Complete(Instance, Instance.WinHelper.WriteUInt64(Waiter.FenceValuePtr, NextFenceValue)
                    ? NTSTATUS.STATUS_SUCCESS
                    : NTSTATUS.STATUS_ACCESS_VIOLATION);
                return NTSTATUS.STATUS_SUCCESS;
            }

            State = Ownership.Free;
            Key = NextKey;
            FenceValue = NextFenceValue;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: SignalAbandonedInternal. The waits of the handle end, and with it as the owner every wait does, now and later.
        internal void Abandon(BinaryEmulator Instance, DxgkKeyedMutexHandle Gone)
        {
            bool WasOwner = State == Ownership.Owned && Owner == Gone;
            if (WasOwner)
            {
                State = Ownership.Abandoned;
                Owner = null;
            }

            for (int Index = Waiters.Count - 1; Index >= 0; Index--)
            {
                DxgkKeyedMutexWait Waiter = Waiters[Index];
                if (!WasOwner && Waiter.Taker != Gone)
                    continue;

                Waiters.RemoveAt(Index);
                if (Waiter.IsLive)
                    Waiter.Complete(Instance, NTSTATUS.STATUS_ABANDONED);
            }
        }

        private void Own(DxgkKeyedMutexHandle Taker)
        {
            State = Ownership.Owned;
            Owner = Taker;
        }

        protected override void OnRelease(BinaryEmulator Instance)
        {
            if (GlobalName != null)
                Instance.WinHelper.DxgkProcess.Destroy(Instance, GlobalName);
        }
    }

    internal sealed class DxgkKeyedMutexHandle(DxgkKeyedMutex Mutex) : DxgkObject
    {
        internal readonly DxgkKeyedMutex Mutex = Mutex;

        internal override void Release(BinaryEmulator Instance, DxgkProcess Process)
        {
            Mutex.Abandon(Instance, this);
            Mutex.Unreference(Instance);
        }
    }

    // NT: an alert or an APC does not end it.
    internal sealed class DxgkKeyedMutexWait : ParkedIoRequest
    {
        internal DxgkKeyedMutexHandle Taker;
        internal ulong Key;
        internal ulong FenceValuePtr;

        internal override WinFile File => null;

        internal override string WaitLabel => "dxgk-keyed-mutex";
    }
}
