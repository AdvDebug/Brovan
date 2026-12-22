using System.Buffers.Binary;
using System.Globalization;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// The entry that receives the end of one thread. The default names none.
    /// </summary>
    /// <param name="Holder">The host process that owns the table.</param>
    /// <param name="Slot">Its session slot, or -1.</param>
    internal readonly record struct ThreadTicket(ulong Holder, int Slot, int Index, uint Tag)
    {
        internal const int Bytes = 20;

        internal bool IsNone => Tag == 0;

        internal void Write(Span<byte> Output)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(Output, Holder);
            BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(8), Slot);
            BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(12), Index);
            BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(16), Tag);
        }

        internal static ThreadTicket Read(ReadOnlySpan<byte> Input) => Input.Length < Bytes ? default : new ThreadTicket(
            BinaryPrimitives.ReadUInt64LittleEndian(Input), BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(8)),
            BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(12)), BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(16)));
    }

    /// <summary>
    /// The ends of the threads that one process started in others. That process owns the table and its file. The process
    /// that runs a thread writes the end here before that end, or its own exit, can be seen.
    /// </summary>
    internal sealed unsafe class RemoteThreadTable : IDisposable
    {
        private const uint Magic = 0x54525642;
        private const int MagicOffset = 0x00;
        private const int ChangesOffset = 0x04;
        private const int EntriesOffset = 0x40;

        // An entry holds the tag in the high half of its word and the state in the low half, and the packed end behind it.
        private const int EntryBytes = 40;
        private const int EntryEndOffset = 8;
        private const int EntryCount = 1024;
        private const int TableBytes = EntriesOffset + EntryCount * EntryBytes;

        private const uint StateFree = 0;
        private const uint StateRunning = 1;
        private const uint StateWriting = 2;
        private const uint StateEnded = 3;

        private const string DirectoryName = "threads";

        private readonly SessionMapping Mapping;
        private readonly string OwnedPath;
        private byte* Base;
        private int Next;

        private RemoteThreadTable(SessionMapping Mapping, string OwnedPath)
        {
            this.Mapping = Mapping;
            this.OwnedPath = OwnedPath;
            Base = Mapping.Base;
        }

        private static string PathOf(string Session, ulong Holder)
            => Path.Combine(Session, DirectoryName, Holder.ToString("x16", CultureInfo.InvariantCulture) + ".ends");

        internal static RemoteThreadTable Create()
        {
            string Session = GuestSession.OpenDirectory;
            if (Session == null)
                return null;

            string Location = PathOf(Session, GuestSession.OwnHolder);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Location));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[RemoteThreadTable] Cannot make the directory of {Location}: {Error.Message}");
                return null;
            }

            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.Create, TableBytes);
            if (Mapping == null)
                return null;

            RemoteThreadTable Table = new RemoteThreadTable(Mapping, Location);
            Volatile.Write(ref *(uint*)(Table.Base + MagicOffset), Magic);
            return Table;
        }

        internal static RemoteThreadTable Open(ulong Holder)
        {
            string Session = GuestSession.OpenDirectory;
            SessionMapping Mapping = Session == null ? null : SessionMapping.OpenFile(PathOf(Session, Holder), FileMode.Open, TableBytes);
            if (Mapping == null)
                return null;

            RemoteThreadTable Table = new RemoteThreadTable(Mapping, null);
            if (Volatile.Read(ref *(uint*)(Table.Base + MagicOffset)) == Magic)
                return Table;

            Table.Dispose();
            return null;
        }

        private byte* EntryAt(int Index) => Base + EntriesOffset + Index * EntryBytes;

        private static ulong WordOf(uint Tag, uint State) => ((ulong)Tag << 32) | State;

        private bool Names(in ThreadTicket Ticket) => Base != null && !Ticket.IsNone && (uint)Ticket.Index < EntryCount;

        internal uint Changes => Base == null ? 0 : Volatile.Read(ref *(uint*)(Base + ChangesOffset));

        internal bool TryReserve(out ThreadTicket Ticket)
        {
            for (int i = 0; i < EntryCount; i++)
            {
                int Index = Next;
                Next = (Next + 1) % EntryCount;
                ref ulong Word = ref *(ulong*)EntryAt(Index);
                ulong Current = Volatile.Read(ref Word);
                if ((uint)Current != StateFree)
                    continue;

                uint Tag = Math.Max((uint)(Current >> 32) + 1, 1);
                Volatile.Write(ref Word, WordOf(Tag, StateRunning));
                Ticket = new ThreadTicket(GuestSession.OwnHolder, GuestSession.OwnSlot, Index, Tag);
                return true;
            }

            Ticket = default;
            return false;
        }

        // An entry that is being written is given up, because its writer can have died in the write.
        internal void Free(in ThreadTicket Ticket)
        {
            if (!Names(Ticket))
                return;

            ref ulong Word = ref *(ulong*)EntryAt(Ticket.Index);
            ulong Free = WordOf(Ticket.Tag, StateFree);
            if (Interlocked.CompareExchange(ref Word, Free, WordOf(Ticket.Tag, StateRunning)) != WordOf(Ticket.Tag, StateRunning))
                Interlocked.CompareExchange(ref Word, Free, WordOf(Ticket.Tag, StateEnded));
        }

        internal bool TryReadEnd(in ThreadTicket Ticket, out NtQueryInformationThread.BasicInformation End)
        {
            End = default;
            if (!Names(Ticket))
                return false;

            byte* Entry = EntryAt(Ticket.Index);
            if (Volatile.Read(ref *(ulong*)Entry) != WordOf(Ticket.Tag, StateEnded))
                return false;

            End = NtQueryInformationThread.BasicInformation.Unpack(new ReadOnlySpan<byte>(Entry + EntryEndOffset, EntryBytes - EntryEndOffset));
            return true;
        }

        internal bool TryWriteEnd(in ThreadTicket Ticket, in NtQueryInformationThread.BasicInformation End)
        {
            if (!Names(Ticket))
                return false;

            byte* Entry = EntryAt(Ticket.Index);
            ulong Running = WordOf(Ticket.Tag, StateRunning);
            if (Interlocked.CompareExchange(ref *(ulong*)Entry, WordOf(Ticket.Tag, StateWriting), Running) != Running)
                return false;

            End.Pack(new Span<byte>(Entry + EntryEndOffset, EntryBytes - EntryEndOffset));
            Volatile.Write(ref *(ulong*)Entry, WordOf(Ticket.Tag, StateEnded));
            Interlocked.Increment(ref *(uint*)(Base + ChangesOffset));
            return true;
        }

        public void Dispose()
        {
            if (Base == null)
                return;

            Base = null;
            Mapping.Dispose();
            if (OwnedPath == null)
                return;

            try
            {
                File.Delete(OwnedPath);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[RemoteThreadTable] Cannot remove {OwnedPath}: {Error.Message}");
            }
        }
    }
}
