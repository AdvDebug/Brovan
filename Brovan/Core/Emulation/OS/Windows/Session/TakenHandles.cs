namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// The objects of handles that other processes take out of this one. A record is valid only while its writer keeps the
    /// object, so each one is held here until the taker opened it, gave it up or ended. All of it runs under KernelLock.
    /// </summary>
    internal sealed class TakenHandles
    {
        internal const ulong WantsCopy = 1;
        internal const ulong ClosesSource = 2;

        private readonly record struct Hold(MemberIncarnation Taker, HeldHandle Held);

        private readonly Dictionary<ulong, Hold> Holds = new Dictionary<ulong, Hold>();
        private ulong LastId;

        /// <param name="Id">Names the hold of the copy, or 0 when nothing is held.</param>
        internal NTSTATUS Take(BinaryEmulator Instance, in MemberIncarnation Taker, ulong Handle, ulong Wanted, Span<byte> Output, out int OutputLength, out ulong Id)
        {
            OutputLength = 0;
            Id = 0;
            if (Instance.WinHelper.OwnProcess?.Exiting == true)
                return NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            if (!Instance.WinHelper.HandleManager.TryGetLiveHandle(Handle, out _, out HandleEntry Entry))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            if ((Wanted & WantsCopy) != 0)
            {
                // The end of a taker without a slot cannot be seen, so nothing is held for it.
                if (Taker.Slot >= 0 && HandleTransfer.TryWriteRecord(Instance, Handle, Entry, out byte[] Record) && Record.Length <= Output.Length)
                {
                    Record.CopyTo(Output);
                    OutputLength = Record.Length;
                    Id = ++LastId;
                    Holds.Add(Id, new Hold(Taker, Instance.WinHelper.Hold(Entry.Object, Entry.Permissions)));
                }
                else
                {
                    Status = NTSTATUS.STATUS_NOT_SUPPORTED;
                }
            }

            if ((Wanted & ClosesSource) != 0)
                NtDuplicateObject.CloseSourceHandle(Instance, Handle);

            return Status;
        }

        internal void Release(BinaryEmulator Instance, in MemberIncarnation Taker, ulong Id)
        {
            if (Holds.TryGetValue(Id, out Hold Hold) && Hold.Taker == Taker)
                Release(Instance, Id);
        }

        internal void Release(BinaryEmulator Instance, ulong Id)
        {
            if (Holds.Remove(Id, out Hold Hold))
                Instance.WinHelper.Release(Hold.Held);
        }

        // The end of a member rings every doorbell, so the pump calls this after it.
        internal void ReleaseEnded(BinaryEmulator Instance)
        {
            if (Holds.Count == 0)
                return;

            List<ulong> Ended = null;
            using (SessionLock Lock = GuestSession.TryAcquire())
            {
                if (!Lock.Held)
                {
                    SessionPump.Rescan();
                    return;
                }

                foreach (KeyValuePair<ulong, Hold> Entry in Holds)
                {
                    if (!GuestSession.HasMailboxLocked(Entry.Value.Taker))
                        (Ended ??= new List<ulong>()).Add(Entry.Key);
                }
            }

            if (Ended == null)
                return;

            foreach (ulong Id in Ended)
                Release(Instance, Id);
        }
    }
}
