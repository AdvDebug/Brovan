using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.ComponentModel;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: the FsRtlNotify record of an open directory. The first request decides the filter, the depth and the size of the
    // buffer that gathers changes, and each change ends one waiting request.
    internal sealed class DirectoryWatch : IPendingIoSource, IDisposable
    {
        private const uint ActionAdded = 1;
        private const uint ActionRemoved = 2;
        private const uint ActionModified = 3;
        private const uint ActionOldName = 4;
        private const uint ActionNewName = 5;
        private const int EntryHeaderSize = 12;
        private const int MaxHostBufferBytes = 0x10000;

        // The filters a host watcher knows. Changes of extended attributes and streams are not reported.
        private const uint HostFilters = 0x17F;

        internal readonly struct Report
        {
            internal readonly NTSTATUS Status;
            internal readonly byte[] Data;

            internal Report(NTSTATUS Status, byte[] Data)
            {
                this.Status = Status;
                this.Data = Data;
            }
        }

        // Taken last, on host watcher threads too.
        private readonly object Gate = new object();
        private readonly List<FileSystemWatcher> Hosts = new List<FileSystemWatcher>();
        private readonly List<Report> Reports = new List<Report>();
        private readonly List<byte> Changes = new List<byte>();
        private readonly PendingIoQueue Queue;
        private readonly WakeSignal Wake;
        private readonly int Capacity;
        private int LastEntry;

        // The requests that wait, and those of them no change has ended yet. What ended the others is in Reports.
        private int Requests;
        private int Waiting;
        private bool Overflowed;
        private bool Deleted;
        private bool Disposed;
        private long GenerationValue;

        public long Generation => Volatile.Read(ref GenerationValue);

        public bool RingsDoorbell => true;

        private DirectoryWatch(PendingIoQueue Queue, WakeSignal Wake, uint BufferSize)
        {
            this.Queue = Queue;
            this.Wake = Wake;
            Capacity = (int)Math.Min(BufferSize, (uint)MemoryBudget.DirectoryChangeBytes);
        }

        // On a Linux host the start adds a watch to each folder of the tree.
        internal static Task<DirectoryWatch> StartAsync(PendingIoQueue Queue, WakeSignal Wake, string GuestPath, uint Filter, bool Tree, uint BufferSize)
        {
            WindowsFileStream Watched = WindowsFileStream.FromGuestPath(GuestPath);
            string Written = Watched.WriteHostPath;
            string Native = GeneralHelper.IO.ResolveNativeHostPath(GuestPath);

            // A folder of the host's own store has no folder for what the guest writes until the first write to it.
            try
            {
                if (!Directory.Exists(Written) && Directory.Exists(Native))
                    Watched.CreateDirectory();
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[DirectoryWatch] {Written}: {Error.Message}");
            }

            Task<DirectoryWatch> Start = Task.Run(() => TryStart(new DirectoryWatch(Queue, Wake, BufferSize), Written, Native, Filter, Tree));
            Start.ContinueWith(_ => Wake.Bump(), TaskScheduler.Default);
            return Start;
        }

        // Null when the host cannot watch the directory.
        private static DirectoryWatch TryStart(DirectoryWatch Watch, string Written, string Native, uint Filter, bool Tree)
        {
            try
            {
                Watch.AddHost(Written, Directory.Exists(Native) && !WindowsFileStream.IsSamePath(Written, Native) ? Native : null, Filter, Tree);
                if (!WindowsFileStream.IsSamePath(Written, Native))
                    Watch.AddHost(Native, null, Filter, Tree);
                if (Watch.Hosts.Count != 0)
                    return Watch;

                Utils.LogError($"[DirectoryWatch] {Written}: the host reports nothing for the filter 0x{Filter:X} there.");
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
            {
                Utils.LogError($"[DirectoryWatch] {Written}: {Error.Message}");
            }

            Watch.Dispose();
            return null;
        }

        private void AddHost(string HostPath, string Below, uint Filter, bool Tree)
        {
            if (string.IsNullOrEmpty(HostPath) || (Filter & HostFilters) == 0 || !Directory.Exists(HostPath))
                return;

            FileSystemWatcher Host = new FileSystemWatcher(HostPath)
            {
                NotifyFilter = (NotifyFilters)(Filter & HostFilters),
                IncludeSubdirectories = Tree,
                InternalBufferSize = Math.Min(MaxHostBufferBytes, MemoryBudget.DirectoryChangeBytes / 4),
            };

            // The first write to a file of the host's own store makes its copy, and the guest had the file before.
            Host.Created += (_, Change) => Add(Below != null && Path.Exists(Path.Combine(Below, Change.Name ?? string.Empty)) ? ActionModified : ActionAdded, Change.Name);
            Host.Deleted += (_, Change) => Add(ActionRemoved, Change.Name);
            Host.Changed += (_, Change) => Add(ActionModified, Change.Name);
            Host.Renamed += (_, Change) => Add(ActionOldName, Change.OldName, Change.Name);

            // After any error but a full buffer the watcher of a Windows host is off, because its folder went.
            Host.Error += (_, Change) => Fail(Change.GetException() is Win32Exception);
            Hosts.Add(Host);
            Host.EnableRaisingEvents = true;
        }

        // Both names of a rename go into one report.
        private void Add(uint Action, string Name, string NewName = null)
        {
            lock (Gate)
            {
                if (Disposed || Deleted || (string.IsNullOrEmpty(Name) && string.IsNullOrEmpty(NewName)))
                    return;

                AppendEntry(Action, Name);
                AppendEntry(ActionNewName, NewName);
                AnswerOne();
            }
        }

        private void AppendEntry(uint Action, string Name)
        {
            if (string.IsNullOrEmpty(Name))
                return;

            if (Path.DirectorySeparatorChar != '\\')
                Name = Name.Replace(Path.DirectorySeparatorChar, '\\');

            int Start = (Changes.Count + 3) & ~3;
            int NameBytes = Name.Length * sizeof(char);
            if (Overflowed || Start + EntryHeaderSize + NameBytes > Capacity)
            {
                Overflowed = true;
                Changes.Clear();
                return;
            }

            if (Changes.Count != 0)
                BinaryPrimitives.WriteInt32LittleEndian(CollectionsMarshal.AsSpan(Changes).Slice(LastEntry), Start - LastEntry);

            int Previous = Changes.Count;
            CollectionsMarshal.SetCount(Changes, Start + EntryHeaderSize + NameBytes);
            Span<byte> Entry = CollectionsMarshal.AsSpan(Changes).Slice(Previous);
            Entry.Clear();
            Entry = Entry.Slice(Start - Previous);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(4), Action);
            BinaryPrimitives.WriteInt32LittleEndian(Entry.Slice(8), NameBytes);
            MemoryMarshal.AsBytes(Name.AsSpan()).CopyTo(Entry.Slice(EntryHeaderSize));
            LastEntry = Start;
        }

        internal void EndRemoved() => Fail(true);

        private void Fail(bool Removed)
        {
            lock (Gate)
            {
                Overflowed = true;
                Deleted |= Removed;
                Changes.Clear();
                do
                    AnswerOne();
                while (Deleted && Waiting != 0);
            }
        }

        private void AnswerOne()
        {
            if (Waiting == 0)
                return;

            Waiting--;
            Reports.Add(Take());
            Interlocked.Increment(ref GenerationValue);
            Queue.Ring(Wake);
        }

        private Report Take()
        {
            NTSTATUS Status = Deleted ? NTSTATUS.STATUS_DELETE_PENDING : Overflowed || Changes.Count == 0 ? NTSTATUS.STATUS_NOTIFY_ENUM_DIR : NTSTATUS.STATUS_SUCCESS;
            Report Taken = new Report(Status, Status == NTSTATUS.STATUS_SUCCESS ? Changes.ToArray() : Array.Empty<byte>());
            Changes.Clear();
            Overflowed = false;
            return Taken;
        }

        // Waits says that the request is counted among the waiting ones, which happens at its first try.
        internal bool TryTake(ref bool Waits, out Report Taken)
        {
            lock (Gate)
            {
                // The first reports belong to the requests that wait, in their order. One more was left by a request that gave up.
                int Mine = Waits ? 0 : Requests - Waiting;
                if (Mine < Reports.Count)
                {
                    Taken = Reports[Mine];
                    Reports.RemoveAt(Mine);
                    if (Waits)
                        Requests--;

                    Waits = false;
                    return true;
                }

                if (Waits)
                {
                    Taken = default;
                    return false;
                }

                if (Deleted || Overflowed || Changes.Count != 0)
                {
                    Taken = Take();
                    return true;
                }

                Taken = default;
                Waits = true;
                Requests++;
                Waiting++;
                return false;
            }
        }

        // What had already ended for a request that gives up waits for the next one.
        internal void Leave()
        {
            lock (Gate)
            {
                Requests--;
                if (Waiting != 0)
                    Waiting--;
            }
        }

        public void Dispose()
        {
            lock (Gate)
                Disposed = true;

            foreach (FileSystemWatcher Host in Hosts)
                Host.Dispose();
        }
    }

    internal sealed class DirectoryWatchRequest : PendingIoRequest
    {
        private readonly DirectoryWatch Watch;
        private readonly ulong Buffer;
        private readonly uint Length;
        private bool Waits;

        internal DirectoryWatchRequest(DirectoryWatch Watch, in WinPendingIo Io, ulong Buffer, uint Length)
        {
            this.Watch = Watch;
            this.Io = Io;
            this.Buffer = Buffer;
            this.Length = Length;
        }

        internal override string WaitLabel => "directory-watch";

        internal override IPendingIoSource WaitsOn => Watch;

        // NT: the file system marks every request pending, except on a folder that is gone.
        internal override bool AlwaysPends => Status != NTSTATUS.STATUS_DELETE_PENDING;

        internal override bool TryProgress(BinaryEmulator Instance)
        {
            if (!Watch.TryTake(ref Waits, out DirectoryWatch.Report Taken))
                return false;

            NTSTATUS Status = Taken.Data.Length > Length ? NTSTATUS.STATUS_NOTIFY_ENUM_DIR : Taken.Status;
            if (Status == NTSTATUS.STATUS_SUCCESS && !Instance.WriteMemory(Buffer, Taken.Data))
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;

            End(Status, Status == NTSTATUS.STATUS_SUCCESS ? (ulong)Taken.Data.Length : 0);
            return true;
        }

        protected override void Ended()
        {
            if (!Waits)
                return;

            Waits = false;
            Watch.Leave();
        }
    }
}
