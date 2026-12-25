namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class ConsoleRecord
    {
        private const uint Magic = 0x4E4F4342;
        private const int MagicOffset = 0x00;
        private const int StateOffset = 0x04;
        private const int ServingHolderOffset = 0x08;
        private const int ServingProcessOffset = 0x10;
        private const int ServingSlotOffset = 0x18;
        private const int ChangesOffset = 0x1C;
        private const int PortCharsOffset = 0x20;
        private const int PortOffset = 0x24;
        private const int MaxPortChars = 64;
        private const int HolderSlots = GuestSession.SlotCount;
        private const int ServersOffset = 0x100;
        private const int UsersOffset = ServersOffset + HolderSlots * SessionHolders.EntryBytes;
        private const int ObjectsOffset = UsersOffset + HolderSlots * SessionHolders.EntryBytes;
        private const int ObjectSlots = 512;
        private const int ObjectBytes = 16;

        private const uint StateDisconnected = 1;
        private const uint StateWasUsed = 2;
        private const uint StateHasEvent = 4;

        private static readonly SessionRecord.Kind FileKind = new SessionRecord.Kind("consoles", ".console", "BrovanConsole_", ObjectsOffset + ObjectSlots * ObjectBytes);

        private readonly SessionRecord Record;
        private readonly byte* Base;
        private bool IsClosed;

        internal string Location => Record.Location;

        private ConsoleRecord(SessionRecord Record)
        {
            this.Record = Record;
            Base = Record.Base;
        }

        private ref uint State => ref *(uint*)(Base + StateOffset);

        private byte* Servers => Base + ServersOffset;

        private byte* Users => Base + UsersOffset;

        private ulong* Object(int Index) => (ulong*)(Base + ObjectsOffset + Index * ObjectBytes);

        internal static ConsoleRecord Create()
        {
            if (SessionRecord.Create(in FileKind) is not SessionRecord Made)
                return null;

            ConsoleRecord Console = new ConsoleRecord(Made);
            *(int*)(Console.Base + ServingSlotOffset) = -1;
            Volatile.Write(ref *(uint*)(Console.Base + MagicOffset), Magic);
            return Console;
        }

        internal static ConsoleRecord Open(string Location)
        {
            if (SessionRecord.Open(in FileKind, Location) is not SessionRecord Opened)
                return null;

            ConsoleRecord Console = new ConsoleRecord(Opened);
            if (Volatile.Read(ref *(uint*)(Console.Base + MagicOffset)) == Magic)
                return Console;

            Opened.Close();
            return null;
        }

        internal void Close()
        {
            if (!IsClosed)
                Record.Close();
            IsClosed = true;
        }

        private bool TryEnter() => !IsClosed && Record.TryEnter();

        internal bool IsDisconnected => IsClosed || (Volatile.Read(ref State) & StateDisconnected) != 0;

        internal bool HasEvent => !IsClosed && (Volatile.Read(ref State) & StateHasEvent) != 0;

        internal ulong ServingProcess => IsClosed ? 0 : Volatile.Read(ref *(ulong*)(Base + ServingProcessOffset));

        internal uint Changes => IsClosed ? 0 : Volatile.Read(ref *(uint*)(Base + ChangesOffset));

        internal bool IsServed => !IsClosed && Volatile.Read(ref *(ulong*)(Base + ServingHolderOffset)) != 0;

        // False when another process serves the console.
        internal bool TryServe(string PortName)
        {
            if (!TryEnter())
                return false;

            ref ulong Serving = ref *(ulong*)(Base + ServingHolderOffset);
            bool Taken = Serving == 0;
            if (Taken)
            {
                PortName.AsSpan().CopyTo(new Span<char>(Base + PortOffset, MaxPortChars));
                *(int*)(Base + PortCharsOffset) = PortName.Length;
                *(int*)(Base + ServingSlotOffset) = GuestSession.OwnSlot;
                Volatile.Write(ref Serving, GuestSession.OwnHolder);
            }

            Record.Exit();
            if (Taken)
                SessionPump.RingAll();
            return Taken;
        }

        internal string PortName => new string((char*)(Base + PortOffset), 0, Math.Clamp(*(int*)(Base + PortCharsOffset), 0, MaxPortChars));

        internal void NoteEvent(uint ProcessId)
        {
            Volatile.Write(ref *(ulong*)(Base + ServingProcessOffset), ProcessId);
            Interlocked.Or(ref State, StateHasEvent);
        }

        internal void Disconnect()
        {
            if (!IsClosed && (Interlocked.Or(ref State, StateDisconnected) & StateDisconnected) == 0)
                SessionPump.RingAll();
        }

        // -1 when no process can use the console any more, or 64 do.
        internal int AddServer() => Add(Servers, 0);

        internal int AddUser() => Add(Users, StateWasUsed);

        private int Add(byte* Table, uint Mark)
        {
            if (!TryEnter())
                return -1;

            int Slot = IsDisconnected ? -1 : SessionHolders.Register(Table, HolderSlots);
            if (Slot >= 0)
            {
                Interlocked.Or(ref State, Mark);
                if (Mark == StateWasUsed)
                    ForgetUser(Slot);
            }

            Record.Exit();
            return Slot;
        }

        // The process that had the slot before can have died with objects.
        private void ForgetUser(int Slot)
        {
            for (int i = 0; i < ObjectSlots; i++)
                Object(i)[1] &= ~(1UL << Slot);
        }

        internal void RemoveServer(int Slot) => Remove(Servers, Slot);

        internal void RemoveUser(int Slot) => Remove(Users, Slot);

        // For a process that opened the record and holds nothing of it.
        internal void RemoveUnused() => Remove(Servers, -1);

        // NT: the pipe of the server ends with the last handle of the server, and with the last user the server had.
        private void Remove(byte* Table, int Slot)
        {
            if (IsClosed)
                return;

            if (!TryEnter())
            {
                SessionHolders.Release(Table, Slot);
                NoteChange();
                RingServer();
                return;
            }

            if (Table == Users && Slot >= 0)
                ForgetUser(Slot);
            SessionHolders.Release(Table, Slot);
            bool Ends = SessionHolders.AllGone(Table, HolderSlots);
            if (Ends && SessionHolders.AllGone(Table == Users ? Servers : Users, HolderSlots))
            {
                Interlocked.Or(ref State, StateDisconnected);
                Record.End();
                IsClosed = true;
                return;
            }

            NoteChange();
            Record.Exit();
            if (Ends)
                Disconnect();
            else
                RingServer();
        }

        private void NoteChange() => Interlocked.Increment(ref *(int*)(Base + ChangesOffset));

        private void RingServer() => SessionPump.Ring(Volatile.Read(ref *(int*)(Base + ServingSlotOffset)));

        internal bool TryAddObject(ulong Number, int User)
        {
            if (Number == 0 || (uint)User >= HolderSlots || !TryEnter())
                return false;

            int Free = Find(0);
            if (Free >= 0)
            {
                Object(Free)[0] = Number;
                Object(Free)[1] = 1UL << User;
            }

            Record.Exit();
            return Free >= 0;
        }

        private int Find(ulong Number)
        {
            for (int i = 0; i < ObjectSlots; i++)
            {
                if (Object(i)[0] == Number)
                    return i;
            }

            return -1;
        }

        internal bool HasObject(ulong Number) => Number != 0 && !IsClosed && Find(Number) >= 0;

        internal bool TryShareObject(ulong Number, int User)
        {
            if (Number == 0 || !TryEnter())
                return false;

            int Index = Find(Number);
            if (Index >= 0)
                Object(Index)[1] |= 1UL << User;
            Record.Exit();
            return Index >= 0;
        }

        internal void LeaveObject(ulong Number, int User)
        {
            if (!TryEnter())
                return;

            int Index = Find(Number);
            if (Index >= 0)
                Object(Index)[1] &= ~(1UL << User);
            NoteChange();
            Record.Exit();
            RingServer();
        }

        internal bool TrySweep(List<ulong> Closed)
        {
            if (!TryEnter())
                return false;

            ulong Alive = 0;
            for (int i = 0; i < HolderSlots; i++)
            {
                ulong Holder = Volatile.Read(ref *(ulong*)(Users + i * SessionHolders.EntryBytes));
                if (Holder != 0 && GuestSession.MayHolderBeAlive(Holder))
                    Alive |= 1UL << i;
            }

            for (int i = 0; i < ObjectSlots; i++)
            {
                ulong* Entry = Object(i);
                if (Entry[0] == 0 || (Entry[1] & Alive) != 0)
                    continue;

                Closed.Add(Entry[0]);
                Entry[0] = 0;
                Entry[1] = 0;
            }

            bool Ends = Alive == 0 && (State & StateWasUsed) != 0 && SessionHolders.AllGone(Users, HolderSlots);
            Record.Exit();
            if (Ends)
                Disconnect();
            return true;
        }

        internal bool HasLiveServer => !IsClosed && SessionHolders.HasLive(Servers, HolderSlots, ClearDead: false);
    }
}
