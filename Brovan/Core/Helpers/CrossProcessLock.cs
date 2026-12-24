using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Helpers
{
    internal enum CrossProcessLockResult
    {
        Held,

        // The last holder ended without releasing the lock. The caller holds it now.
        Abandoned,

        TimedOut,

        Failed,
    }

    internal static class CrossProcessLockResults
    {
        internal static bool IsAcquired(this CrossProcessLockResult Result) =>
            Result == CrossProcessLockResult.Held || Result == CrossProcessLockResult.Abandoned;
    }

    /// <summary>
    /// A lock that host processes share by name, which is a named mutex on Windows and a flock on a lock file elsewhere.
    /// A process has one entry per name, as a named mutex is one kernel object, so every owner of a name in the
    /// process shares the thread affinity, the recursion and the file lock.
    /// </summary>
    internal sealed class CrossProcessLock : IDisposable
    {
        private static readonly object TableSync = new();
        private static readonly Dictionary<string, Entry> Entries = new(StringComparer.Ordinal);

        private readonly Entry _entry;
        private int _disposed;

        private CrossProcessLock(Entry Entry) => _entry = Entry;

        /// <returns>null when the host refuses the lock, which is logged.</returns>
        internal static CrossProcessLock Open(string Name, string Directory)
        {
            string Key;
            try
            {
                Key = GeneralHelper.IsWindows ? Name : Path.GetFullPath(Path.Combine(Directory, Name + ".lock"));
            }
            catch (Exception Error) when (Error is ArgumentException or IOException or NotSupportedException)
            {
                Utils.LogError($"[CrossProcessLock] Cannot name the lock {Name}: {Error.Message}");
                return null;
            }

            lock (TableSync)
            {
                if (!Entries.TryGetValue(Key, out Entry Found))
                {
                    Found = GeneralHelper.IsWindows ? WindowsEntry.TryCreate(Name) : UnixEntry.TryCreate(Key);
                    if (Found == null)
                        return null;

                    Found.Key = Key;
                    Entries.Add(Key, Found);
                }

                Found.References++;
                return new CrossProcessLock(Found);
            }
        }

        internal static CrossProcessLock OpenForBase(string Name, string BaseDirectory)
        {
            string Folder = Path.Combine(BaseDirectory, GuestSession.DirectoryName);
            try
            {
                if (!GeneralHelper.IsWindows)
                    System.IO.Directory.CreateDirectory(Folder);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[CrossProcessLock] Cannot create {Folder}: {Error.Message}");
                return null;
            }

            return Open(Name, Folder);
        }

        internal CrossProcessLockResult Enter(int TimeoutMilliseconds) =>
            Volatile.Read(ref _disposed) != 0 ? CrossProcessLockResult.Failed : _entry.Enter(TimeoutMilliseconds);

        // An Exit after Dispose still releases, so a scope that entered before an inner Dispose ends normally.
        internal void Exit() => _entry.Exit(false);

        /// <summary>
        /// The holder's last act: exits and removes the lock file, so the lock can go with what it guarded.
        /// </summary>
        /// <returns>false when the thread entered more than once, which exits one level and removes nothing.</returns>
        internal bool ExitAndDelete() => _entry.Exit(true);

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            lock (TableSync)
            {
                _entry.References--;
                RetireIfUnused(_entry);
            }
        }

        // The caller holds TableSync.
        private static void RetireIfUnused(Entry Owned)
        {
            if (Owned.Retired || Owned.References > 0 || Owned.Users > 0 || Owned.Busy)
                return;

            Owned.Retired = true;
            if (Entries.TryGetValue(Owned.Key, out Entry Current) && Current == Owned)
                Entries.Remove(Owned.Key);

            Owned.Close();
        }

        private static int Remaining(long Start, int TimeoutMilliseconds)
        {
            if (TimeoutMilliseconds < 0)
                return Timeout.Infinite;

            long Left = TimeoutMilliseconds - (Environment.TickCount64 - Start);
            return Left > 0 ? (int)Left : 0;
        }

        private abstract class Entry
        {
            internal string Key;

            // Under TableSync. A user is an Enter in progress or a level held, and keeps the entry open after its
            // last reference goes.
            internal int References;
            internal int Users;
            internal bool Retired;

            // Owned by the thread inside the monitor.
            private int _depth;

            // True while the entry has to stay open without references or users.
            internal virtual bool Busy => false;

            internal CrossProcessLockResult Enter(int TimeoutMilliseconds)
            {
                lock (TableSync)
                {
                    if (Retired)
                        return CrossProcessLockResult.Failed;

                    Users++;
                }

                CrossProcessLockResult Result = CrossProcessLockResult.Failed;
                try
                {
                    Result = EnterPinned(TimeoutMilliseconds);
                }
                finally
                {
                    if (!Result.IsAcquired())
                        Unpin();
                }

                return Result;
            }

            private CrossProcessLockResult EnterPinned(int TimeoutMilliseconds)
            {
                long Start = Environment.TickCount64;
                bool Taken = false;
                Monitor.TryEnter(this, TimeoutMilliseconds, ref Taken);
                if (!Taken)
                    return CrossProcessLockResult.TimedOut;

                if (_depth > 0)
                {
                    _depth++;
                    return CrossProcessLockResult.Held;
                }

                CrossProcessLockResult Result = CrossProcessLockResult.Failed;
                try
                {
                    Result = AcquireOuter(Remaining(Start, TimeoutMilliseconds));
                }
                finally
                {
                    if (Result.IsAcquired())
                        _depth = 1;
                    else
                        Monitor.Exit(this);
                }

                return Result;
            }

            internal bool Exit(bool Delete)
            {
                if (!Monitor.IsEntered(this) || _depth == 0)
                {
                    Utils.LogError($"[CrossProcessLock] {Key} was released by a thread that does not hold it.");
                    return false;
                }

                bool Outermost = --_depth == 0;
                try
                {
                    if (Outermost)
                        ReleaseOuter(Delete);
                }
                finally
                {
                    Monitor.Exit(this);
                    Unpin();
                }

                return Outermost;
            }

            private void Unpin()
            {
                lock (TableSync)
                {
                    Users--;
                    RetireIfUnused(this);
                }
            }

            protected abstract CrossProcessLockResult AcquireOuter(int TimeoutMilliseconds);

            protected abstract void ReleaseOuter(bool Delete);

            internal abstract void Close();
        }

        private sealed class WindowsEntry : Entry
        {
            private Mutex _mutex;

            internal static WindowsEntry TryCreate(string Name)
            {
                try
                {
                    return new WindowsEntry { _mutex = new Mutex(false, Name) };
                }
                catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or WaitHandleCannotBeOpenedException)
                {
                    Utils.LogError($"[CrossProcessLock] Cannot open the mutex {Name}: {Error.Message}");
                    return null;
                }
            }

            protected override CrossProcessLockResult AcquireOuter(int TimeoutMilliseconds)
            {
                try
                {
                    return _mutex.WaitOne(TimeoutMilliseconds) ? CrossProcessLockResult.Held : CrossProcessLockResult.TimedOut;
                }
                catch (AbandonedMutexException)
                {
                    return CrossProcessLockResult.Abandoned;
                }
            }

            protected override void ReleaseOuter(bool Delete) => _mutex.ReleaseMutex();

            internal override void Close() => _mutex.Dispose();
        }

        private sealed class UnixEntry : Entry
        {
            private const int ReadWrite = 0x2, Create = 0x40, CloseOnExec = 0x80000, OwnerReadWrite = 0x180;
            private const int LockExclusive = 2, LockNonBlocking = 4, LockRelease = 8;
            private const int Interrupted = 4, WouldBlock = 11;
            private const int MaxReopens = 8;

            private static bool IdentityUnavailableReported;

            private readonly string _path;
            private SafeFileHandle _handle;
            private int _descriptor = -1;

            // The waiter state, under _waitSync. One waiter per entry, blocked in flock on this entry's descriptor.
            private readonly object _waitSync = new();
            private bool _waiterRunning;
            private bool _callerWaiting;
            private bool _waiterAcquired;
            private int _waiterError;

            private UnixEntry(string Path) => _path = Path;

            internal override bool Busy
            {
                get
                {
                    lock (_waitSync)
                        return _waiterRunning;
                }
            }

            internal static UnixEntry TryCreate(string Path)
            {
                UnixEntry Entry = new UnixEntry(Path);
                return Entry.TryOpenFile() ? Entry : null;
            }

            private bool TryOpenFile()
            {
                try
                {
                    // A FileStream takes LOCK_SH on a shared read-write open, which would keep every exclusive flock out.
                    int Descriptor = NativeUnixImports.Open(_path, ReadWrite | Create | CloseOnExec, OwnerReadWrite);
                    if (Descriptor < 0)
                    {
                        Utils.LogError($"[CrossProcessLock] Cannot open {_path}: errno {Marshal.GetLastPInvokeError()}.");
                        return false;
                    }

                    _handle = new SafeFileHandle((IntPtr)Descriptor, true);
                    _descriptor = Descriptor;
                    return true;
                }
                catch (Exception Error) when (Error is EntryPointNotFoundException or DllNotFoundException)
                {
                    Utils.LogError($"[CrossProcessLock] Cannot open {_path}: {Error.Message}");
                    return false;
                }
            }

            protected override CrossProcessLockResult AcquireOuter(int TimeoutMilliseconds)
            {
                long Start = Environment.TickCount64;
                for (int Reopens = 0; ; Reopens++)
                {
                    if (_descriptor < 0 && !TryOpenFile())
                        return CrossProcessLockResult.Failed;

                    CrossProcessLockResult Locked = LockFile(Remaining(Start, TimeoutMilliseconds));
                    if (Locked != CrossProcessLockResult.Held)
                        return Locked;

                    if (StillNamesFile())
                        return TakeOwnership();

                    // The file was removed or replaced after this process opened it, so the lock it holds guards nothing.
                    Flock(_descriptor, LockRelease);
                    if (Remaining(Start, TimeoutMilliseconds) == 0)
                        return CrossProcessLockResult.TimedOut;

                    if (Reopens == MaxReopens)
                    {
                        Utils.LogError($"[CrossProcessLock] {_path} keeps being replaced.");
                        return CrossProcessLockResult.Failed;
                    }

                    _handle.Dispose();
                    _descriptor = -1;
                }
            }

            private CrossProcessLockResult LockFile(int TimeoutMilliseconds)
            {
                lock (_waitSync)
                {
                    // A flock on the descriptor while the waiter blocks on it would be given back by that waiter.
                    if (!_waiterRunning)
                    {
                        if (Flock(_descriptor, LockExclusive | LockNonBlocking) == 0)
                            return CrossProcessLockResult.Held;

                        int Error = Marshal.GetLastPInvokeError();
                        if (Error != WouldBlock)
                        {
                            Utils.LogError($"[CrossProcessLock] Cannot lock {_path}: errno {Error}.");
                            return CrossProcessLockResult.Failed;
                        }

                        if (TimeoutMilliseconds == 0)
                            return CrossProcessLockResult.TimedOut;

                        if (!TryStartWaiter())
                            return CrossProcessLockResult.Failed;
                    }

                    long Start = Environment.TickCount64;
                    _callerWaiting = true;
                    try
                    {
                        while (_waiterRunning && !_waiterAcquired)
                        {
                            int Left = Remaining(Start, TimeoutMilliseconds);
                            if (Left == 0)
                                break;

                            Monitor.Wait(_waitSync, Left);
                        }
                    }
                    catch
                    {
                        // The waiter may have handed over the lock already, and nobody takes it now.
                        if (_waiterAcquired)
                        {
                            _waiterAcquired = false;
                            Flock(_descriptor, LockRelease);
                        }

                        throw;
                    }
                    finally
                    {
                        _callerWaiting = false;
                    }

                    if (_waiterAcquired)
                    {
                        _waiterAcquired = false;
                        return CrossProcessLockResult.Held;
                    }

                    if (!_waiterRunning && _waiterError != 0)
                    {
                        Utils.LogError($"[CrossProcessLock] Cannot lock {_path}: errno {_waiterError}.");
                        _waiterError = 0;
                        return CrossProcessLockResult.Failed;
                    }

                    return CrossProcessLockResult.TimedOut;
                }
            }

            // The caller holds _waitSync.
            private bool TryStartWaiter()
            {
                _waiterRunning = true;
                _waiterAcquired = false;
                _waiterError = 0;
                int Descriptor = _descriptor;

                try
                {
                    Thread Waiter = new Thread(() => Wait(Descriptor))
                    {
                        IsBackground = true,
                        Name = "BrovanLockWaiter",
                    };

                    Waiter.Start();
                    return true;
                }
                catch (Exception Error) when (Error is OutOfMemoryException or ThreadStartException)
                {
                    _waiterRunning = false;
                    Utils.LogError($"[CrossProcessLock] Cannot wait for {_path}: {Error.Message}");
                    return false;
                }
            }

            private void Wait(int Descriptor)
            {
                int Status = Flock(Descriptor, LockExclusive);
                int Error = Status == 0 ? 0 : Marshal.GetLastPInvokeError();

                lock (_waitSync)
                {
                    if (Status == 0 && _callerWaiting)
                    {
                        _waiterAcquired = true;
                    }
                    else
                    {
                        // Nobody waits for it, so holding it would keep every other process out with no owner.
                        if (Status == 0)
                            Flock(Descriptor, LockRelease);

                        _waiterError = Error;
                    }

                    _waiterRunning = false;
                    Monitor.PulseAll(_waitSync);
                }

                lock (TableSync)
                    RetireIfUnused(this);
            }

            private static int Flock(int Descriptor, int Operation)
            {
                int Status;
                do
                {
                    Status = NativeUnixImports.Flock(Descriptor, Operation);
                }
                while (Status != 0 && Marshal.GetLastPInvokeError() == Interrupted);

                return Status;
            }

            private bool StillNamesFile()
            {
                if (!GeneralHelper.IO.TryGetUnixFileIdentity(_descriptor, null, out ulong Device, out ulong Inode))
                {
                    if (!IdentityUnavailableReported)
                    {
                        IdentityUnavailableReported = true;
                        Utils.LogError("[CrossProcessLock] The host gives no file identity, so a removed lock file is not detected.");
                    }

                    return true;
                }

                return GeneralHelper.IO.TryGetUnixFileIdentity(-1, _path, out ulong PathDevice, out ulong PathInode)
                    && PathDevice == Device && PathInode == Inode;
            }

            private CrossProcessLockResult TakeOwnership()
            {
                Span<byte> Marker = stackalloc byte[1];
                try
                {
                    bool Abandoned = RandomAccess.Read(_handle, Marker, 0) == 1 && Marker[0] != 0;
                    Marker[0] = 1;
                    RandomAccess.Write(_handle, Marker, 0);
                    return Abandoned ? CrossProcessLockResult.Abandoned : CrossProcessLockResult.Held;
                }
                catch (IOException Error)
                {
                    Utils.LogError($"[CrossProcessLock] Cannot mark {_path} held: {Error.Message}");
                    Flock(_descriptor, LockRelease);
                    return CrossProcessLockResult.Failed;
                }
            }

            protected override void ReleaseOuter(bool Delete)
            {
                try
                {
                    if (Delete)
                    {
                        try
                        {
                            File.Delete(_path);
                        }
                        catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                        {
                            Utils.LogError($"[CrossProcessLock] Cannot remove {_path}: {Error.Message}");
                        }
                    }

                    try
                    {
                        Span<byte> Released = stackalloc byte[1];
                        Released[0] = 0;
                        RandomAccess.Write(_handle, Released, 0);
                    }
                    catch (IOException Error)
                    {
                        Utils.LogError($"[CrossProcessLock] Cannot mark {_path} released: {Error.Message}");
                    }
                }
                finally
                {
                    Flock(_descriptor, LockRelease);
                }
            }

            // The caller holds TableSync, and no waiter runs.
            internal override void Close() => _handle?.Dispose();
        }
    }
}
