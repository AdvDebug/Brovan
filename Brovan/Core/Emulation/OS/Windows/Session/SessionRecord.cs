using System.IO;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class SessionRecord
    {
        internal readonly record struct Kind(string Folder, string Extension, string LockPrefix, int Bytes)
        {
            internal string Directory => Path.Combine(GuestSession.Directory, Folder);
        }

        private readonly SessionMapping Mapping;

        // A leaf in the order of locks.
        private readonly CrossProcessLock Lock;

        internal string Location { get; }

        internal byte* Base => Mapping.Base;

        private SessionRecord(string Location, SessionMapping Mapping, CrossProcessLock Lock)
        {
            this.Location = Location;
            this.Mapping = Mapping;
            this.Lock = Lock;
        }

        // Null when this process has no session folder, or cannot write to it.
        internal static SessionRecord Create(in Kind Kind)
        {
            if (GuestSession.OpenDirectory == null)
                return null;

            string Folder = Kind.Directory;
            try
            {
                Directory.CreateDirectory(Folder);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[SessionRecord] Cannot make {Folder}: {Error.Message}");
                return null;
            }

            return Map(in Kind, Path.GetFullPath(Path.Combine(Folder, Guid.NewGuid().ToString("N") + Kind.Extension)), FileMode.CreateNew);
        }

        // Null for a path outside the folder of the kind.
        internal static SessionRecord Open(in Kind Kind, string Location)
        {
            if (string.IsNullOrEmpty(Location) || !Location.EndsWith(Kind.Extension, StringComparison.Ordinal))
                return null;

            string Full = Path.GetFullPath(Location);
            string Root = Path.GetFullPath(Kind.Directory) + Path.DirectorySeparatorChar;
            if (!Full.StartsWith(Root, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                return null;

            return Map(in Kind, Full, FileMode.Open);
        }

        private static SessionRecord Map(in Kind Kind, string Location, FileMode Mode)
        {
            CrossProcessLock Lock = CrossProcessLock.Open(Kind.LockPrefix + Path.GetFileNameWithoutExtension(Location), Path.GetDirectoryName(Location));
            if (Lock == null)
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(Location, Mode, Kind.Bytes);
            if (Mapping != null)
                return new SessionRecord(Location, Mapping, Lock);

            Lock.Dispose();
            return null;
        }

        internal bool TryEnter()
        {
            if (Lock.Enter(GuestSession.LockTimeoutMilliseconds).IsAcquired())
                return true;

            Utils.LogError($"[SessionRecord] The lock of {Location} was not taken.");
            return false;
        }

        internal void Exit() => Lock.Exit();

        internal void Close()
        {
            Mapping.Dispose();
            Lock.Dispose();
        }

        // The caller holds the lock and wrote into the record that it ended.
        internal void End()
        {
            Lock.ExitAndDelete();
            Close();
            try
            {
                File.Delete(Location);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[SessionRecord] Cannot remove {Location}: {Error.Message}");
            }
        }
    }
}
