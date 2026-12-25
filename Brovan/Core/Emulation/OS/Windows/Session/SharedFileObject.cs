using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using HostFileStamp = Brovan.GeneralHelper.IO.HostFileStamp;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// What NT keeps per file object, for a file that several guest processes hold: its position, its name and its delete
    /// state. A file of the session folder holds it, and each process that has the file object is one of its holders.
    /// </summary>
    internal sealed unsafe class SharedFileObject
    {
        /// <param name="Deletes">The file goes with this holder.</param>
        /// <param name="Name">The name the file has now, or null when it is not known.</param>
        /// <param name="File">The host file to delete, or default when it is not known.</param>
        internal readonly record struct End(bool Deletes, string Name, HostFileStamp File);

        private const uint Magic = 0x4F465642;
        private const int MagicOffset = 0x00;
        private const int StateOffset = 0x04;
        private const int PositionOffset = 0x08;
        private const int NameVersionOffset = 0x10;
        private const int NameCharsOffset = 0x14;
        private const int HostFileOffset = 0x18;
        private const int HoldersOffset = 0x30;
        private const int HolderSlots = 64;
        private const int NameOffset = HoldersOffset + HolderSlots * SessionHolders.EntryBytes;
        private const int MaxNameChars = 32767;
        private const int CellBytes = NameOffset + MaxNameChars * sizeof(char);

        private const uint StateDeleteOnClose = 1;
        private const uint StateDeletePending = 2;

        // The last holder is gone, and nobody can become one.
        private const uint StateEnded = 4;

        private static readonly SessionRecord.Kind CellKind = new SessionRecord.Kind("files", ".object", "BrovanFile_", CellBytes);

        // Its lock guards the holders, the name and the end, and a request holds it from the claim of the position to its update.
        private readonly SessionRecord Record;
        private readonly byte* Base;
        private int Slot = -1;

        internal string CellPath => Record.Location;

        private SharedFileObject(SessionRecord Record)
        {
            this.Record = Record;
            Base = Record.Base;
        }

        private ref uint State => ref *(uint*)(Base + StateOffset);

        internal long Position
        {
            get => Volatile.Read(ref *(long*)(Base + PositionOffset));
            set => Volatile.Write(ref *(long*)(Base + PositionOffset), value);
        }

        internal bool TryEnterPosition() => Record.TryEnter();

        internal void LeavePosition() => Record.Exit();

        internal bool DeletePending
        {
            get => (Volatile.Read(ref State) & StateDeletePending) != 0;
            set
            {
                if (value)
                    Interlocked.Or(ref State, StateDeletePending);
                else
                    Interlocked.And(ref State, ~StateDeletePending);
            }
        }

        internal static SharedFileObject Create(long Position, string Name, bool DeleteOnClose, bool DeletePending, in HostFileStamp File)
        {
            if (Name.Length > MaxNameChars || SessionRecord.Create(in CellKind) is not SessionRecord Made)
                return null;

            SharedFileObject Cell = new SharedFileObject(Made);
            Cell.Position = Position;
            Cell.State = (DeleteOnClose ? StateDeleteOnClose : 0) | (DeletePending ? StateDeletePending : 0);
            Cell.WriteName(Name, File);
            Cell.Slot = SessionHolders.Register(Cell.Base + HoldersOffset, HolderSlots);
            Volatile.Write(ref *(uint*)(Cell.Base + MagicOffset), Magic);
            return Cell;
        }

        // Null for a path outside this session's cells, and for an object whose last holder is gone.
        internal static SharedFileObject Open(string CellPath)
        {
            if (SessionRecord.Open(in CellKind, CellPath) is not SessionRecord Opened)
                return null;

            SharedFileObject Cell = new SharedFileObject(Opened);
            if (Volatile.Read(ref *(uint*)(Cell.Base + MagicOffset)) == Magic && Opened.TryEnter())
            {
                if ((Cell.State & StateEnded) == 0)
                    Cell.Slot = SessionHolders.Register(Cell.Base + HoldersOffset, HolderSlots);
                Opened.Exit();
            }

            if (Cell.Slot >= 0)
                return Cell;

            Opened.Close();
            return null;
        }

        internal void Rename(string Name, in HostFileStamp File)
        {
            if (Name.Length > MaxNameChars || !Record.TryEnter())
                return;

            WriteName(Name, File);
            Record.Exit();
        }

        /// <param name="Version">The name the caller has. Zero is none.</param>
        internal bool TryReadNewName(ref uint Version, out string Name)
        {
            Name = null;
            if (Volatile.Read(ref *(uint*)(Base + NameVersionOffset)) == Version || !Record.TryEnter())
                return false;

            Version = *(uint*)(Base + NameVersionOffset);
            Name = ReadName();
            Record.Exit();
            return true;
        }

        private void WriteName(string Name, in HostFileStamp File)
        {
            Name.AsSpan().CopyTo(new Span<char>(Base + NameOffset, MaxNameChars));
            *(int*)(Base + NameCharsOffset) = Name.Length;
            ulong* Host = (ulong*)(Base + HostFileOffset);
            Host[0] = File.Volume;
            Host[1] = File.IdLow;
            Host[2] = File.IdHigh;
            Volatile.Write(ref *(uint*)(Base + NameVersionOffset), *(uint*)(Base + NameVersionOffset) + 1);
        }

        private string ReadName() => new string((char*)(Base + NameOffset), 0, Math.Clamp(*(int*)(Base + NameCharsOffset), 0, MaxNameChars));

        /// <summary>
        /// Ends the hold of this process. The object cannot be used after it.
        /// </summary>
        /// <param name="Passing">The object is on its way to another process, which is a holder soon and decides then.</param>
        internal End Leave(bool Passing = false)
        {
            End Result = default;
            bool Entered = Record.TryEnter();
            SessionHolders.Release(Base + HoldersOffset, Slot);
            if (Entered && !Passing && SessionHolders.AllGone(Base + HoldersOffset, HolderSlots))
            {
                ulong* Host = (ulong*)(Base + HostFileOffset);
                Result = new End((State & (StateDeleteOnClose | StateDeletePending)) != 0, ReadName(), new HostFileStamp(Host[0], Host[1], Host[2], 0, 0, 0));
                State |= StateEnded;
                Record.End();
                return Result;
            }

            if (Entered)
                Record.Exit();
            Record.Close();
            return Result;
        }
    }
}
