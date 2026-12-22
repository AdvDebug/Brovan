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

        private const string CellDirectoryName = "files";
        private const string CellExtension = ".object";

        private readonly SessionMapping Mapping;
        private readonly byte* Base;

        // A leaf. It guards the holders, the name and the end, and a request holds it from the claim of the position to its update.
        private readonly CrossProcessLock Lock;
        private int Slot = -1;

        internal string CellPath { get; }

        private SharedFileObject(string CellPath, SessionMapping Mapping, CrossProcessLock Lock)
        {
            this.CellPath = CellPath;
            this.Mapping = Mapping;
            this.Lock = Lock;
            Base = Mapping.Base;
        }

        private static string CellDirectory => Path.Combine(GuestSession.Directory, CellDirectoryName);

        private ref uint State => ref *(uint*)(Base + StateOffset);

        internal long Position
        {
            get => Volatile.Read(ref *(long*)(Base + PositionOffset));
            set => Volatile.Write(ref *(long*)(Base + PositionOffset), value);
        }

        internal bool TryEnterPosition() => TryEnter();

        internal void LeavePosition() => Lock.Exit();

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
            if (Name.Length > MaxNameChars)
                return null;

            if (GuestSession.OpenDirectory == null)
                return null;

            try
            {
                Directory.CreateDirectory(CellDirectory);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[SharedFileObject] Cannot make {CellDirectory}: {Error.Message}");
                return null;
            }

            SharedFileObject Cell = Map(Path.Combine(CellDirectory, Guid.NewGuid().ToString("N") + CellExtension), FileMode.CreateNew);
            if (Cell == null)
                return null;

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
            if (string.IsNullOrEmpty(CellPath) || !CellPath.EndsWith(CellExtension, StringComparison.Ordinal))
                return null;

            string Full = Path.GetFullPath(CellPath);
            string Root = Path.GetFullPath(CellDirectory) + Path.DirectorySeparatorChar;
            if (!Full.StartsWith(Root, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                return null;

            SharedFileObject Cell = Map(Full, FileMode.Open);
            if (Cell == null)
                return null;

            if (Volatile.Read(ref *(uint*)(Cell.Base + MagicOffset)) == Magic && Cell.TryEnter())
            {
                if ((Cell.State & StateEnded) == 0)
                    Cell.Slot = SessionHolders.Register(Cell.Base + HoldersOffset, HolderSlots);
                Cell.Lock.Exit();
            }

            if (Cell.Slot >= 0)
                return Cell;

            Cell.Close();
            return null;
        }

        private static SharedFileObject Map(string CellPath, FileMode Mode)
        {
            CrossProcessLock Lock = CrossProcessLock.Open("BrovanFile_" + Path.GetFileNameWithoutExtension(CellPath), Path.GetDirectoryName(CellPath));
            if (Lock == null)
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(CellPath, Mode, CellBytes);
            if (Mapping != null)
                return new SharedFileObject(CellPath, Mapping, Lock);

            Lock.Dispose();
            return null;
        }

        private bool TryEnter()
        {
            if (Lock.Enter(GuestSession.LockTimeoutMilliseconds).IsAcquired())
                return true;

            Utils.LogError($"[SharedFileObject] The lock of {CellPath} was not taken.");
            return false;
        }

        internal void Rename(string Name, in HostFileStamp File)
        {
            if (Name.Length > MaxNameChars || !TryEnter())
                return;

            WriteName(Name, File);
            Lock.Exit();
        }

        /// <param name="Version">The name the caller has. Zero is none.</param>
        internal bool TryReadNewName(ref uint Version, out string Name)
        {
            Name = null;
            if (Volatile.Read(ref *(uint*)(Base + NameVersionOffset)) == Version || !TryEnter())
                return false;

            Version = *(uint*)(Base + NameVersionOffset);
            Name = ReadName();
            Lock.Exit();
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
            bool Entered = TryEnter();
            SessionHolders.Release(Base + HoldersOffset, Slot);
            bool Last = Entered && !Passing && SessionHolders.AllGone(Base + HoldersOffset, HolderSlots);
            if (Last)
            {
                ulong* Host = (ulong*)(Base + HostFileOffset);
                Result = new End((State & (StateDeleteOnClose | StateDeletePending)) != 0, ReadName(), new HostFileStamp(Host[0], Host[1], Host[2], 0, 0, 0));
                State |= StateEnded;
                Lock.ExitAndDelete();
            }
            else if (Entered)
            {
                Lock.Exit();
            }

            Close();
            if (Last)
                RemoveCell();
            return Result;
        }

        private void RemoveCell()
        {
            try
            {
                File.Delete(CellPath);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[SharedFileObject] Cannot remove {CellPath}: {Error.Message}");
            }
        }

        private void Close()
        {
            Mapping.Dispose();
            Lock.Dispose();
        }
    }
}
