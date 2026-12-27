using System.Collections.Concurrent;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Brovan.Core.Helpers;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// Guest processes of one emulation session, published in a file every member maps.
    /// </summary>
    internal static class GuestSession
    {
        internal const int SlotCount = 64;

        // Does not compile when a mask of slots has no bit for each slot.
        private const uint SpareMaskBits = 64 - SlotCount;

        private const string SpawnTokenVariable = "BROVAN_SPAWN_TOKEN";
        internal const string DirectoryName = "Sessions";
        private const string TableFileName = "processes.bin";

        // Builds that disagree on the session files never share a session.
        private const string ProtocolSuffix = "-m30";

        private const int SlotSize = 256;
        private const int TableSize = SlotCount * SlotSize;

        private const int StateOffset = 0x00;
        private const int HostProcessIdOffset = 0x04;
        private const int GuestProcessIdOffset = 0x08;
        private const int ArchitectureOffset = 0x0C;
        private const int HolderOffset = 0x10;
        private const int ControlOffset = 0x18;
        private const int ControlExitCodeOffset = 0x1C;
        private const int ReadyOffset = 0x20;
        private const int ImageLengthOffset = 0x24;
        private const int PebAddressOffset = 0x28;
        private const int ProcessParametersOffset = 0x30;
        private const int ExitCodeOffset = 0x38;
        private const int SpawnTokenOffset = 0x3C;
        private const int MainThreadIdOffset = 0x40;
        private const int ImageOffset = 0x44;
        private const int MaxImageBytes = WakeOffset - ImageOffset;
        private const int WakeOffset = FormatOffset - 2;
        private const int FormatOffset = SlotSize - 2;

        private const ushort CannotWakeBit = 1;
        private const ushort BackgroundBit = 2;

        private const int MembershipEpochOffset = TableSize;

        // It only grows. A member takes the lowest free slot, so every slot that was ever taken lies before it.
        private const int SlotsEverTakenOffset = MembershipEpochOffset + 8;
        private const int LastCheckOffset = SlotsEverTakenOffset + 8;
        private const int ClaimEpochsOffset = LastCheckOffset + 8;
        private const int CellsOffset = ClaimEpochsOffset + SlotCount * 8;
        private const int CellCount = SlotCount * 4;
        private const int CellSize = 32;
        private const int FileSize = JobMembersOffset + SlotCount * 8;

        private const int CellMemberOffset = 0x00;
        private const int CellHolderOffset = 0x08;
        private const int CellReaderOffset = 0x10;
        private const int CellWordOffset = 0x18;

        private const int FencesOffset = CellsOffset + CellCount * CellSize;
        private const int FenceSize = 32;
        private const int FenceHolderOffset = 0x00;
        private const int FenceEpochOffset = 0x08;
        private const int FenceKindOffset = 0x10;
        private const int FenceValidOffset = 0x14;
        private const int MailboxEpochOffset = 0x18;

        private const int ProcessFactsOffset = FencesOffset + SlotCount * FenceSize;
        private const int CreationTimeOffset = 0x00;
        private const int ParentProcessIdOffset = 0x08;
        private const int ImagePathLengthOffset = 0x0C;
        private const int ImagePathOffset = 0x10;
        private const int MaxImagePathBytes = 1024;
        private const int ProcessFactsSize = ImagePathOffset + MaxImagePathBytes;

        // The processes that opened the session and have no slot yet.
        private const int OpenersOffset = ProcessFactsOffset + SlotCount * ProcessFactsSize;
        private const int OpenerSlots = SlotCount;
        private const int OpenerSize = 8;

        // For each slot, the members in a job that ends them when it closes with the process of the slot.
        private const int JobMembersOffset = OpenersOffset + OpenerSlots * OpenerSize;

        private const uint FenceRetired = 1;
        private const uint FenceDead = 2;

        // A cell word holds the exit code in its high half, and the state and the allocation tag in its low half.
        private const uint CellFree = 0;
        private const uint CellWaiting = 1;
        private const uint CellExited = 2;
        private const uint CellEnded = 3;
        private const uint CellStateMask = 3;
        private const int CellTagShift = 2;
        private const uint CellTagMask = uint.MaxValue >> CellTagShift;

        internal const long NoCell = -1;

        private const uint SlotFree = 0;
        private const uint SlotLive = 1;
        private const uint SlotExited = 2;

        // A slot with this format names its holder at HolderOffset.
        private const ushort HolderFormat = 0x4852;

        private const uint ControlNone = 0;
        private const uint ControlTerminate = 1;

        // The host ran Leave and no longer holds session resources, though its process can still be alive.
        private const uint ControlLeft = 2;

        internal const int LockTimeoutMilliseconds = 2000;
        private const int ControlPollMilliseconds = 150;
        private const int RetryMilliseconds = 50;

        private const int DueCrashCheck = 1;
        private const int DueMembers = 2;
        private const int DuePoll = 4;

        private static readonly object Sync = new();

        private static string _directory;
        private static SessionMapping _table;
        private static CrossProcessLock _lock;
        private static Thread _watcher;
        private static int _ownSlot = -1;
        private static int _openerSlot = -1;
        private static bool _unavailable;
        private static bool _exitPublished;
        private static bool _exitKnown;
        private static uint _exitCode;
        private static bool _terminating;
        private static bool _retirePending;
        private static MemberIncarnation[] _unpublishedJobMembers;
        private static bool _slotLostReported;
        private static bool _unavailableReported;
        private static bool _cellsFullReported;
        private static bool _cellsClosed;
        private static bool _cellCleanupRegistered;
        private static readonly ConcurrentQueue<long> PendingReleases = new();
        private static int _cellPeak;
        private static uint _spawnToken;
        private static Action<uint> _terminateCallback;
        private static bool _cannotWakePublished;
        private static bool _background;
        private static volatile bool _watchOrdinaryMembers;

        // Nothing clears it.
        private static volatile bool _ordinaryMembersGone;

        private static SessionView _observed = new SessionView(0, 0, 0, 0, 0);
        private static int _watcherDue;
        private static long _hostExitGeneration;

        /// <summary>
        /// A spawned emulator inherits this through the environment, which is what puts it in the same table.
        /// </summary>
        internal static string SessionId => SessionIdentity.Id;

        // Names the session's files, lock and wake objects. Children inherit SessionId itself.
        internal static string ScopedId => SessionId + ProtocolSuffix;

        /// <summary>
        /// Kept next to the emulator rather than in the temporary directory so the files are the user's to delete.
        /// </summary>
        internal static string Directory => _directory ??= Path.Combine(AppContext.BaseDirectory, DirectoryName, ScopedId);

        internal static string OpenDirectory
        {
            get
            {
                lock (Sync)
                    return TryOpen() ? Directory : null;
            }
        }

        internal static byte[] TryReadRecord(string Name, int MaxBytes)
        {
            string Folder = OpenDirectory;
            string Location = Folder == null ? null : Path.Combine(Folder, Name);
            if (Location == null || !File.Exists(Location))
                return null;

            try
            {
                using FileStream Stream = new FileStream(Location, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                if (Stream.Length > MaxBytes)
                    return null;

                byte[] Record = new byte[Stream.Length];
                Stream.ReadExactly(Record);
                return Record;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                return null;
            }
        }

        // The first writer of a session wins.
        internal static void KeepRecord(string Name, byte[] Record)
        {
            string Folder = OpenDirectory;
            if (Folder == null)
                return;

            string Final = Path.Combine(Folder, Name);
            string Temporary = Final + "." + Environment.ProcessId.ToString("X") + ".tmp";
            try
            {
                File.WriteAllBytes(Temporary, Record);
                GeneralHelper.IO.MoveToFreeHostName(Temporary, Final);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                if (!File.Exists(Final))
                    Utils.LogError($"[GuestSession] Cannot keep {Name} for the session: {Error.Message}");
                try
                {
                    File.Delete(Temporary);
                }
                catch (Exception DeleteError) when (DeleteError is IOException || DeleteError is UnauthorizedAccessException)
                {
                    Utils.LogError($"[GuestSession] Cannot delete {Temporary}: {DeleteError.Message}");
                }
            }
        }

        internal static void CreatePrivateDirectory(string Location)
        {
            System.IO.Directory.CreateDirectory(Location);

            if (!GeneralHelper.IsWindows)
            {
                try
                {
                    File.SetUnixFileMode(Location, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[GuestSession] Cannot restrict {Location}: {Error.Message}");
                }
            }
        }

        // A creator that hands the launch to the system never learns a process id, so it picks this instead
        // and the child publishes it.
        internal static uint SpawnToken
        {
            get
            {
                lock (Sync)
                {
                    if (_spawnToken == 0)
                        uint.TryParse(Environment.GetEnvironmentVariable(SpawnTokenVariable), out _spawnToken);

                    return _spawnToken;
                }
            }

            set
            {
                lock (Sync)
                    _spawnToken = value;
            }
        }

        // A child that waits for a person during setup holds its startup, so its creator does not stop waiting for it.
        internal static StartupHold HoldStartup()
        {
            uint Token = SpawnToken;
            if (Token == 0)
                return null;

            try
            {
                if (OpenDirectory == null)
                    return null;

                File.WriteAllBytes(StartupHoldPath(Token), Array.Empty<byte>());
                return new StartupHold(Token);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestSession] Cannot mark the startup as held: {Error.Message}");
                return null;
            }
        }

        internal static bool IsStartupHeld(uint SpawnToken) => SpawnToken != 0 && File.Exists(StartupHoldPath(SpawnToken));

        // The child ends its own hold. A creator that gives up on the child ends it too.
        internal static void EndStartupHold(uint SpawnToken)
        {
            if (SpawnToken == 0)
                return;

            try
            {
                File.Delete(StartupHoldPath(SpawnToken));
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestSession] Cannot end the startup hold: {Error.Message}");
            }
        }

        private static string StartupHoldPath(uint SpawnToken) => Path.Combine(Directory, $"hold-{SpawnToken:x8}");

        internal sealed class StartupHold : IDisposable
        {
            private readonly uint SpawnToken;

            internal StartupHold(uint SpawnToken) => this.SpawnToken = SpawnToken;

            public void Dispose() => EndStartupHold(SpawnToken);
        }

        internal static int OwnSlot => _ownSlot;

        internal static bool OrdinaryMembersGone => _ordinaryMembersGone;

        internal static void WatchOrdinaryMembers() => _watchOrdinaryMembers = true;

        internal static void Join(in MemberProcess Process, bool Background, Action<uint> OnTerminateRequested)
        {
            lock (Sync)
            {
                if (_ownSlot >= 0 || !TryOpen())
                    return;

                _background = Background;
                SessionPump.Bind(LockName(ScopedId));
                _terminateCallback = OnTerminateRequested;

                using (SessionLock Lock = Acquire())
                {
                    if (!Lock.Held || !TryRemapTableLocked())
                        return;

                    FinishFencesLocked();
                    for (int Index = 0; Index < SlotCount; Index++)
                    {
                        // An exited member keeps its slot until its host ends, because that host still serves the slot.
                        int Offset = SlotOffset(Index);
                        if (_table.ReadUInt32(Offset + StateOffset) != SlotFree && IsSlotHolderAlive(Offset))
                            continue;

                        if (HasMailboxEpochLocked(Index))
                            FenceLocked(IncarnationAt(Index), FenceDead);

                        // A fence that could not move the lanes keeps the slot from passing on.
                        if (HasFenceIntentLocked(Index))
                            continue;

                        SettleCellsLocked(Index);
                        if (_table.ReadUInt32(Offset + StateOffset) == SlotLive)
                            EndJobMembersLocked(Index);

                        bool CanRing = SessionPump.Reset(Index) && CrossProcessWake.IsSupported;
                        ClaimSlot(Index, Process, CanRing);
                        _ownSlot = Index;
                        ReleaseOpenerLocked();
                        Volatile.Write(ref _ownIncarnation, new OwnMember(IncarnationAt(Index)));
                        if (GuestSessionMailbox.TryOpenForMember())
                            _table.WriteUInt64(FencesOffset + Index * FenceSize + MailboxEpochOffset, _table.ReadUInt64(ClaimEpochsOffset + Index * 8));

                        break;
                    }
                }

                if (_ownSlot < 0)
                {
                    Utils.LogError($"[GuestSession] No free slot for guest process {Process.ProcessId}; the session is full.");
                    return;
                }

                AppDomain.CurrentDomain.ProcessExit += static (_, _) => Leave();

                _watcher = new Thread(WatchControlRequests)
                {
                    IsBackground = true,
                    Name = "BrovanSessionWatcher",
                };

                _watcher.Start();
                SessionPump.StartListener();
            }
        }

        internal static void Leave()
        {
            lock (Sync)
            {
                // Join starts the listener under Sync. Stop it under the same lock.
                bool ListenerStopped = SessionPump.StopListener();
                if (_ownSlot < 0 || _table == null)
                    return;

                bool LastMember = false;
                SessionLock Lock = Acquire();
                try
                {
                    if (Lock.Held)
                    {
                        // The slot outlives the process, since its creator reads the exit code from here.
                        if (OwnsSlotLocked())
                        {
                            // A request still in service keeps the mailbox, and a later Dead fence ends it.
                            if (GuestSessionMailbox.StopAdmission() && HasMailboxEpochLocked(_ownSlot))
                                FenceLocked(IncarnationAt(_ownSlot), FenceRetired);

                            _retirePending = false;
                            int Offset = SlotOffset(_ownSlot);
                            if (!_exitPublished && _exitKnown)
                            {
                                _table.WriteUInt32(Offset + ExitCodeOffset, _exitCode);
                                _exitPublished = true;
                            }

                            // If the listener fails to stop, keep the slot live until the host exits.
                            if (ListenerStopped)
                            {
                                _table.WriteUInt32(Offset + ControlOffset, ControlLeft);
                                _table.WriteUInt32(Offset + StateOffset, _exitPublished ? SlotExited : SlotFree);
                            }
                            else if (_exitPublished)
                            {
                                _table.WriteUInt32(Offset + StateOffset, SlotExited);
                            }

                            AdvanceMembershipLocked();
                            _table.Flush();
                        }

                        LastMember = ListenerStopped && !HasOtherHolderLocked();
                    }

                    _ownSlot = -1;
                    Volatile.Write(ref _ownIncarnation, new OwnMember(new MemberIncarnation(-1, 0, 0)));
                    if (LastMember)
                        Discard();
                }
                finally
                {
                    if (!LastMember)
                        Lock.Dispose();
                }
            }
        }

        /// <summary>
        /// Only published once this process can serve mailbox requests, since a creator acts on these immediately.
        /// </summary>
        /// <returns>False when a creator that waits for this process cannot find it.</returns>
        internal static bool PublishStartup(ulong PebAddress, ulong ProcessParameters, uint MainThreadId)
        {
            lock (Sync)
            {
                // A creator finds the process it launched only in a slot.
                if (_ownSlot < 0 || _table == null)
                    return SpawnToken == 0;

                using SessionLock Lock = Acquire();
                if (!Lock.Held || !OwnsSlotLocked())
                    return false;

                int Offset = SlotOffset(_ownSlot);
                _table.WriteUInt64(Offset + PebAddressOffset, PebAddress);
                _table.WriteUInt64(Offset + ProcessParametersOffset, ProcessParameters);
                _table.WriteUInt32(Offset + MainThreadIdOffset, MainThreadId);
                _table.WriteUInt32(Offset + ReadyOffset, 1u);
                AdvanceMembershipLocked();
                _table.Flush();
                return true;
            }
        }

        /// <summary>
        /// Not at process exit, because the host can kill the emulator before it unwinds.
        /// </summary>
        /// <returns>The exit code that stays, which is the first one given.</returns>
        internal static uint PublishExit(uint ExitCode)
        {
            lock (Sync)
            {
                if (!_exitKnown)
                {
                    _exitCode = ExitCode;
                    _exitKnown = true;
                }

                TryCommitExitLocked();

                if (!_exitPublished && _ownSlot >= 0)
                    SessionPump.WatcherCalls.Pulse();

                return _exitCode;
            }
        }

        // Ends mailbox service while the slot stays held. A miss is retried by the watcher and by Leave.
        internal static void RetireMailbox()
        {
            GuestSessionMailbox.StopAdmission();
            lock (Sync)
            {
                _retirePending = _ownSlot >= 0;
                TryRetireMailboxLocked(RetryMilliseconds);
                if (_retirePending)
                    RequestWatcher(DueMembers);
            }
        }

        // Under Sync.
        private static void TryRetireMailboxLocked(int TimeoutMilliseconds)
        {
            if (!_retirePending || _ownSlot < 0 || _table == null || !GuestSessionMailbox.StopAdmission())
                return;

            using SessionLock Lock = Acquire(TimeoutMilliseconds);
            if (!Lock.Held)
                return;

            if (OwnsSlotLocked() && HasMailboxEpochLocked(_ownSlot))
            {
                FenceLocked(IncarnationAt(_ownSlot), FenceRetired);
                AdvanceMembershipLocked();
            }

            _retirePending = HasFenceIntentLocked(_ownSlot);
        }

        internal static void PublishJobMembers(MemberIncarnation[] Members)
        {
            lock (Sync)
            {
                _unpublishedJobMembers = Members;
                TryPublishJobMembersLocked(RetryMilliseconds);
                if (_unpublishedJobMembers != null)
                    RequestWatcher(DueMembers);
            }
        }

        // Under Sync. A miss is retried by the watcher.
        private static void TryPublishJobMembersLocked(int TimeoutMilliseconds)
        {
            if (_unpublishedJobMembers == null || _ownSlot < 0 || _table == null)
                return;

            using SessionLock Lock = Acquire(TimeoutMilliseconds);
            if (!Lock.Held)
                return;

            ulong Mask = 0;
            foreach (MemberIncarnation Member in _unpublishedJobMembers)
            {
                if (HasIncarnationLocked(Member, true))
                    Mask |= MaskOf(Member.Slot);
            }

            if (OwnsSlotLocked())
                _table.WriteUInt64(JobMembersOffset + _ownSlot * 8, Mask);
            _unpublishedJobMembers = null;
        }

        // NT closes the handles of a process that was killed, and with them its jobs. The mask goes last, so a member that dies here leaves
        // the rest to the next one.
        private static void EndJobMembersLocked(int Holder)
        {
            int Entry = JobMembersOffset + Holder * 8;
            for (ulong Members = _table.ReadUInt64(Entry); Members != 0; Members &= Members - 1)
            {
                int Slot = System.Numerics.BitOperations.TrailingZeroCount(Members);
                int Offset = SlotOffset(Slot);
                if (_table.ReadUInt32(Offset + StateOffset) == SlotLive && _table.ReadUInt32(Offset + ControlOffset) == ControlNone)
                    WriteTerminateLocked(Slot, 0);
            }

            _table.WriteUInt64(Entry, 0UL);
        }

        // Under Sync. A miss is retried by the watcher and by Leave.
        private static void TryCommitExitLocked(int TimeoutMilliseconds = LockTimeoutMilliseconds)
        {
            if (_exitPublished || !_exitKnown || _ownSlot < 0 || _table == null)
                return;

            using SessionLock Lock = Acquire(TimeoutMilliseconds);
            if (!Lock.Held || !OwnsSlotLocked())
                return;

            int Offset = SlotOffset(_ownSlot);
            _table.WriteUInt32(Offset + ExitCodeOffset, _exitCode);
            _table.WriteUInt32(Offset + StateOffset, SlotExited);
            AdvanceMembershipLocked();
            _table.Flush();
            _exitPublished = true;
        }

        /// <summary>
        /// Finds the child that a creator started with <paramref name="SpawnToken"/>, also when it already exited.
        /// </summary>
        /// <param name="OpenCell">Opens an exit cell for the caller, which then owns it.</param>
        internal static SpawnLookup TryResolveSpawn(uint SpawnToken, bool OpenCell, out MemberProcess Process, out uint HostProcessId, out ulong PebAddress,
            out ulong ProcessParameters, out MemberIncarnation Member, out long Cell, out ulong Epoch)
        {
            Process = default;
            HostProcessId = 0;
            PebAddress = 0;
            ProcessParameters = 0;
            Member = default;
            Cell = NoCell;
            Epoch = 0;

            if (SpawnToken == 0)
                return SpawnLookup.Absent;

            lock (Sync)
            {
                if (!TryOpen())
                    return SpawnLookup.Absent;

                DrainReleases();
                using SessionLock Lock = Acquire();
                if (!Lock.Held)
                    return SpawnLookup.Busy;

                Epoch = _table.ReadUInt64(MembershipEpochOffset);
                for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
                {
                    int Offset = SlotOffset(Index);
                    uint State = _table.ReadUInt32(Offset + StateOffset);
                    if ((State != SlotLive && State != SlotExited) || _table.ReadUInt32(Offset + SpawnTokenOffset) != SpawnToken)
                        continue;

                    if (_table.ReadUInt32(Offset + ReadyOffset) == 0 || (State == SlotLive && !IsSlotHolderAlive(Offset)))
                        return SpawnLookup.Absent;

                    PebAddress = _table.ReadUInt64(Offset + PebAddressOffset);
                    if (PebAddress == 0)
                        return SpawnLookup.Absent;

                    Process = ReadProcessLocked(Index, true);
                    HostProcessId = _table.ReadUInt32(Offset + HostProcessIdOffset);
                    ProcessParameters = _table.ReadUInt64(Offset + ProcessParametersOffset);
                    Member = IncarnationAt(Index);
                    if (OpenCell)
                        Cell = TryOpenCellLocked(Member);

                    return SpawnLookup.Found;
                }

                return SpawnLookup.Absent;
            }
        }

        /// <summary>
        /// Everything needed to open a handle to a sibling guest process of the session.
        /// </summary>
        /// <param name="GuestProcessId">Guest process id to resolve.</param>
        /// <param name="HostProcessId">Receives the emulator instance hosting it.</param>
        /// <param name="PebAddress">Receives the guest PEB, zero until the member published startup.</param>
        /// <param name="ProcessParameters">Receives the guest process parameters.</param>
        /// <param name="Cell">Receives an exit cell that the caller owns, once the member published startup.</param>
        internal static bool TryResolveMember(uint GuestProcessId, out uint HostProcessId, out MemberProcess Process, out ulong PebAddress, out ulong ProcessParameters,
            out MemberIncarnation Member, out long Cell)
        {
            HostProcessId = 0;
            Process = default;
            PebAddress = 0;
            ProcessParameters = 0;
            Member = default;
            Cell = NoCell;

            lock (Sync)
            {
                if (!TryOpen())
                    return false;

                DrainReleases();
                using SessionLock Lock = Acquire();
                if (!Lock.Held || !TryFindLiveSlotLocked(GuestProcessId, out int Slot))
                    return false;

                int Offset = SlotOffset(Slot);
                HostProcessId = _table.ReadUInt32(Offset + HostProcessIdOffset);
                if (HostProcessId == 0)
                    return false;

                Process = ReadProcessLocked(Slot, true);
                Member = IncarnationAt(Slot);
                if (_table.ReadUInt32(Offset + ReadyOffset) != 0)
                {
                    PebAddress = _table.ReadUInt64(Offset + PebAddressOffset);
                    ProcessParameters = _table.ReadUInt64(Offset + ProcessParametersOffset);
                    if (PebAddress != 0)
                        Cell = TryOpenCellLocked(Member);
                }

                return true;
            }
        }

        // Runs under KernelLock, so it waits for no lock. A Present member gets NoCell when no cell is free.
        internal static MemberPresence TryOpenDeliveryCell(in MemberIncarnation Member, out long Cell)
        {
            Cell = NoCell;
            if (!Monitor.TryEnter(Sync))
                return MemberPresence.Busy;

            try
            {
                if (_table == null)
                    return MemberPresence.Busy;

                // A release needs no session lock, and a cell this process gave back can be the one that is free.
                DrainReleases();
                using SessionLock Lock = TryAcquire();
                if (!Lock.Held)
                    return MemberPresence.Busy;

                if (!HasIncarnationLocked(Member, false))
                    return MemberPresence.Departed;

                Cell = TryOpenCellLocked(Member);
                return MemberPresence.Present;
            }
            finally
            {
                Monitor.Exit(Sync);
            }
        }

        /// <summary>
        /// The state of a member that a launch record names, read once under the session lock.
        /// </summary>
        /// <param name="DeliveryCell">The cell the creator holds for the member, which keeps its end after its slot passed on.</param>
        /// <param name="GuestProcessId">The guest process id the record gives the member.</param>
        /// <param name="Cell">Receives an exit cell that the caller owns, for a member that still runs.</param>
        internal static DeliveredMember ReceiveMember(in MemberIncarnation Member, long DeliveryCell, uint GuestProcessId, out long Cell, out uint ExitCode)
        {
            Cell = NoCell;
            ExitCode = 0;

            lock (Sync)
            {
                if (!TryOpen())
                    return DeliveredMember.Busy;

                DrainReleases();
                using SessionLock Lock = Acquire();
                if (!Lock.Held)
                    return DeliveredMember.Busy;

                int Index = CellIndex(DeliveryCell);
                if (DeliveryCell != NoCell && (uint)Index < CellCount)
                {
                    int CellOffset = CellsOffset + Index * CellSize;
                    ulong Word = Volatile.Read(ref CellWord(Index));
                    if (TagOf(Word) == CellTag(DeliveryCell) && _table.ReadUInt64(CellOffset + CellMemberOffset) == PackMember(Member)
                        && _table.ReadUInt64(CellOffset + CellHolderOffset) == Member.Holder)
                    {
                        if (StateOf(Word) == CellExited)
                        {
                            ExitCode = (uint)(Word >> 32);
                            return DeliveredMember.Exited;
                        }

                        if (StateOf(Word) == CellEnded)
                            return DeliveredMember.Ended;
                    }
                }

                int Offset = SlotOffset(Member.Slot);
                if (!HasIncarnationLocked(Member, false) || _table.ReadUInt32(Offset + GuestProcessIdOffset) != GuestProcessId)
                    return DeliveredMember.Unknown;

                if (_table.ReadUInt32(Offset + StateOffset) == SlotExited)
                {
                    ExitCode = _table.ReadUInt32(Offset + ExitCodeOffset);
                    return DeliveredMember.Exited;
                }

                Cell = TryOpenCellLocked(Member);
                return DeliveredMember.Running;
            }
        }

        internal static bool IsLiveMemberHost(uint HostProcessId)
        {
            lock (Sync)
            {
                if (!TryOpen())
                    return false;

                using SessionLock Lock = Acquire();
                if (!Lock.Held)
                    return false;

                for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
                {
                    int Offset = SlotOffset(Index);
                    if (_table.ReadUInt32(Offset + StateOffset) == SlotLive && _table.ReadUInt32(Offset + HostProcessIdOffset) == HostProcessId)
                        return IsSlotHolderVerified(Offset);
                }

                return false;
            }
        }

        /// <summary>
        /// Counts the slots a joiner cannot take, in one hold of the session lock.
        /// </summary>
        /// <param name="Wait">False under KernelLock, where the call waits for no lock.</param>
        /// <param name="Started">The spawn tokens of the launches the caller started and still waits for.</param>
        /// <param name="Joined">Receives how many of those launches a slot holds, so that each counts once.</param>
        /// <returns>False when the session lock was not taken, so nothing was counted.</returns>
        internal static bool TryCountTaken(bool Wait, ReadOnlySpan<uint> Started, out int Taken, out int Joined)
        {
            Taken = 0;
            Joined = 0;
            if (Wait)
                Monitor.Enter(Sync);
            else if (!Monitor.TryEnter(Sync))
                return false;

            try
            {
                if (!TryOpen())
                    return true;

                using SessionLock Lock = Wait ? Acquire() : TryAcquire();
                if (!Lock.Held)
                    return false;

                for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
                {
                    int Offset = SlotOffset(Index);
                    uint Token = _table.ReadUInt32(Offset + SpawnTokenOffset);
                    if (Token != 0 && Started.Contains(Token))
                        Joined++;

                    if ((_table.ReadUInt32(Offset + StateOffset) != SlotFree && IsSlotHolderAlive(Offset)) || HasFenceIntentLocked(Index))
                        Taken++;
                }

                return true;
            }
            finally
            {
                Monitor.Exit(Sync);
            }
        }

        /// <summary>
        /// Live guest processes of the session, without their image paths. Each runs in its own emulator instance.
        /// </summary>
        internal static void ListLive(List<SessionMember> Members)
        {
            lock (Sync)
            {
                if (!TryOpen())
                    return;

                using SessionLock Lock = Acquire();
                if (!Lock.Held)
                    return;

                for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
                {
                    int Offset = SlotOffset(Index);
                    if (_table.ReadUInt32(Offset + StateOffset) != SlotLive)
                        continue;

                    if (!IsSlotHolderAlive(Offset))
                    {
                        MarkSlotDeadLocked(Index);
                        continue;
                    }

                    Members.Add(new SessionMember(IncarnationAt(Index), ReadProcessLocked(Index, false)));
                }
            }
        }

        private static MemberProcess ReadProcessLocked(int Slot, bool WithPath)
        {
            int Offset = SlotOffset(Slot);
            int Facts = ProcessFactsOffset + Slot * ProcessFactsSize;
            return new MemberProcess(_table.ReadUInt32(Offset + GuestProcessIdOffset), _table.ReadUInt32(Offset + MainThreadIdOffset),
                _table.ReadUInt32(Facts + ParentProcessIdOffset), (long)_table.ReadUInt64(Facts + CreationTimeOffset), _table.ReadUInt32(Offset + ArchitectureOffset),
                ReadTextLocked(Offset + ImageLengthOffset, Offset + ImageOffset, MaxImageBytes),
                WithPath ? ReadTextLocked(Facts + ImagePathLengthOffset, Facts + ImagePathOffset, MaxImagePathBytes) : string.Empty);
        }

        private static string ReadTextLocked(int LengthOffset, int TextOffset, int Limit)
        {
            int Length = (int)Math.Min(_table.ReadUInt32(LengthOffset), (uint)Limit);
            if (Length == 0)
                return string.Empty;

            byte[] Text = new byte[Length];
            _table.ReadBytes(TextOffset, Text);
            return Encoding.Unicode.GetString(Text);
        }

        /// <summary>
        /// Left in the target's slot for its owner to act on, the only orderly way to stop a guest elsewhere.
        /// </summary>
        internal static bool RequestTerminate(in MemberIncarnation Member, uint ExitCode, out bool AlreadyEnding)
        {
            AlreadyEnding = false;
            lock (Sync)
            {
                if (!TryOpen())
                    return false;

                using SessionLock Lock = Acquire();
                if (!Lock.Held || !HasIncarnationLocked(Member, true) || !IsSlotHolderAlive(SlotOffset(Member.Slot)))
                    return false;

                if (_table.ReadUInt32(SlotOffset(Member.Slot) + ControlOffset) != ControlNone)
                {
                    AlreadyEnding = true;
                    return true;
                }

                WriteTerminateLocked(Member.Slot, ExitCode);
                return true;
            }
        }

        private static void WriteTerminateLocked(int Slot, uint ExitCode)
        {
            int Offset = SlotOffset(Slot);
            _table.WriteUInt32(Offset + ControlExitCodeOffset, ExitCode);
            _table.WriteUInt32(Offset + ControlOffset, ControlTerminate);
            _table.Flush();

            if (Slot == _ownSlot)
                PublishViewLocked();

            SessionPump.Ring(Slot);
        }

        internal static MemberEnd ReadEnd(in MemberIncarnation Member, long Cell, out uint ExitCode)
        {
            ExitCode = 0;

            lock (Sync)
            {
                if (!TryOpen())
                {
                    if (!_unavailableReported)
                    {
                        _unavailableReported = true;
                        Utils.LogError("[GuestSession] The session is unavailable, so the end of another process cannot be read.");
                    }

                    return MemberEnd.Busy;
                }

                DrainReleases();
                using SessionLock Lock = Acquire();
                if (!Lock.Held)
                    return MemberEnd.Busy;

                int Index = Cell != NoCell && TagOf(Volatile.Read(ref CellWord(CellIndex(Cell)))) == CellTag(Cell) ? CellIndex(Cell) : -1;
                MemberEnd End = ReadEndLocked(Member, Index, out ExitCode);
                if (End != MemberEnd.Running || IsSlotHolderAlive(SlotOffset(Member.Slot)))
                    return End;

                // Only the watcher frees the slot. The wait scan just requests a check.
                RequestWatcher(DueCrashCheck);
                return MemberEnd.Ended;
            }
        }

        // The caller holds the session lock. Do not probe the host under KernelLock.
        internal static MemberEnd ReadEndLocked(in MemberIncarnation Member, int Cell, out uint ExitCode)
        {
            ExitCode = 0;
            SessionMapping Table = Volatile.Read(ref _table);
            if (Table == null)
                return MemberEnd.Busy;

            // A released cell can now belong to another process.
            if ((uint)Cell < CellCount)
            {
                int CellOffset = CellsOffset + Cell * CellSize;
                if (Table.ReadUInt64(CellOffset + CellMemberOffset) == PackMember(Member) && Table.ReadUInt64(CellOffset + CellHolderOffset) == Member.Holder)
                {
                    ulong Word = Volatile.Read(ref Table.UInt64At(CellOffset + CellWordOffset));
                    if (StateOf(Word) == CellExited)
                    {
                        ExitCode = (uint)(Word >> 32);
                        return MemberEnd.Exited;
                    }

                    if (StateOf(Word) == CellEnded)
                        return MemberEnd.Ended;
                }
            }

            if (!HasIncarnationLocked(Member, false))
                return MemberEnd.Ended;

            int Offset = SlotOffset(Member.Slot);
            if (Table.ReadUInt32(Offset + StateOffset) != SlotExited)
                return MemberEnd.Running;

            ExitCode = Table.ReadUInt32(Offset + ExitCodeOffset);
            return MemberEnd.Exited;
        }

        // A host that was killed leaves its slot live until somebody fences it.
        internal static bool HasEndedLocked(in MemberIncarnation Member)
            => ReadEndLocked(Member, -1, out _) is MemberEnd.Exited or MemberEnd.Ended || !HasMailboxLocked(Member) || !MayHolderBeAlive(Member.Holder);

        // The caller holds the session lock, and _table changes only under it.
        internal static bool HasIncarnationLocked(in MemberIncarnation Member, bool LiveOnly)
        {
            SessionMapping Table = Volatile.Read(ref _table);
            if (Table == null || (uint)Member.Slot >= SlotCount)
                return false;

            int Offset = SlotOffset(Member.Slot);
            uint State = Table.ReadUInt32(Offset + StateOffset);
            return (State == SlotLive || (!LiveOnly && State == SlotExited)) && Table.ReadUInt64(Offset + HolderOffset) == Member.Holder
                && Table.ReadUInt64(ClaimEpochsOffset + Member.Slot * 8) == Member.Epoch;
        }

        // Takes Sync, which keeps the mapping alive, so a caller that cannot block queues the cell instead.
        internal static void ReleaseCell(long Cell)
        {
            if (Cell == NoCell)
                return;

            lock (Sync)
                ReleaseCellUnderSync(Cell);
        }

        internal static void QueueCellRelease(long Cell)
        {
            if (Cell == NoCell)
                return;

            PendingReleases.Enqueue(Cell);
            SessionPump.WatcherCalls.Pulse();
        }

        // Opens no more cells, and the tokens still held elsewhere match nothing afterwards.
        internal static void CloseCells()
        {
            lock (Sync)
            {
                _cellsClosed = true;
                DrainReleases();

                SessionMapping Table = _table;
                if (Table == null)
                    return;

                for (int Index = 0; Index < CellCount; Index++)
                {
                    int Cell = CellsOffset + Index * CellSize;
                    ref ulong Word = ref Table.UInt64At(Cell + CellWordOffset);
                    while (true)
                    {
                        ulong Current = Volatile.Read(ref Word);
                        if (StateOf(Current) == CellFree || Table.ReadUInt64(Cell + CellReaderOffset) != OwnHolder)
                            break;

                        if (Interlocked.CompareExchange(ref Word, MakeCellWord(CellFree, TagOf(Current), 0), Current) == Current)
                            break;
                    }
                }
            }
        }

        // Frees the cells whose release is queued, for a caller that holds no lock and may wait.
        internal static void DrainQueuedReleases()
        {
            lock (Sync)
                DrainReleases();
        }

        private static void DrainReleases()
        {
            while (PendingReleases.TryDequeue(out long Cell))
                ReleaseCellUnderSync(Cell);
        }

        // A release that lost to a fill frees the filled cell. One whose tag moved on belongs to an older allocation.
        private static void ReleaseCellUnderSync(long Cell)
        {
            if (_table == null)
                return;

            ref ulong Word = ref CellWord(CellIndex(Cell));
            uint Tag = CellTag(Cell);
            while (true)
            {
                ulong Current = Volatile.Read(ref Word);
                if (StateOf(Current) == CellFree || TagOf(Current) != Tag)
                    return;

                if (Interlocked.CompareExchange(ref Word, MakeCellWord(CellFree, Tag, 0), Current) == Current)
                    return;
            }
        }

        // Under the session lock. A cell whose reader is confirmed dead is taken again.
        private static long TryOpenCellLocked(in MemberIncarnation Member)
        {
            if (_cellsClosed)
                return NoCell;

            int Offset = SlotOffset(Member.Slot);
            bool Exited = _table.ReadUInt32(Offset + StateOffset) == SlotExited;
            uint Code = _table.ReadUInt32(Offset + ExitCodeOffset);

            for (int Index = 0; Index < CellCount; Index++)
            {
                int Cell = CellsOffset + Index * CellSize;
                ref ulong Word = ref CellWord(Index);
                ulong Current = Volatile.Read(ref Word);
                if (StateOf(Current) != CellFree)
                {
                    ulong Reader = _table.ReadUInt64(Cell + CellReaderOffset);
                    if (IsSlotHolderAlive(HolderFormat, (uint)Reader, Reader))
                        continue;
                }

                uint Tag = (TagOf(Current) + 1) & CellTagMask;
                _table.WriteUInt64(Cell + CellMemberOffset, PackMember(Member));
                _table.WriteUInt64(Cell + CellHolderOffset, Member.Holder);
                _table.WriteUInt64(Cell + CellReaderOffset, OwnHolder);

                ulong Opened = Exited ? MakeCellWord(CellExited, Tag, Code) : MakeCellWord(CellWaiting, Tag, 0);
                if (Interlocked.CompareExchange(ref Word, Opened, Current) != Current)
                    continue;

                if (!_cellCleanupRegistered)
                {
                    _cellCleanupRegistered = true;
                    AppDomain.CurrentDomain.ProcessExit += static (_, _) => CloseCells();
                }

                NoteCellPeakLocked();
                return ((long)Index << 32) | Tag;
            }

            NoteCellPeakLocked();
            if (!_cellsFullReported)
            {
                _cellsFullReported = true;
                Utils.LogError("[GuestSession] Every exit cell is in use, so an exit code can be lost once its slot passes on.");
            }

            return NoCell;
        }

        // Counts the cells of the session that no reader can take. The note is written off the session lock.
        private static void NoteCellPeakLocked()
        {
            int InUse = 0;
            for (int Index = 0; Index < CellCount; Index++)
            {
                if (StateOf(Volatile.Read(ref CellWord(Index))) == CellFree)
                    continue;

                ulong Reader = _table.ReadUInt64(CellsOffset + Index * CellSize + CellReaderOffset);
                if (IsSlotHolderAlive(HolderFormat, (uint)Reader, Reader))
                    InUse++;
            }

            if (InUse <= _cellPeak)
                return;

            _cellPeak = InUse;
            ThreadPool.UnsafeQueueUserWorkItem(static Count => DiagnosticLog.NotePeak("cell-peak", Count), InUse, false);
        }

        private static void SettleCellsLocked(int Slot)
        {
            int Offset = SlotOffset(Slot);
            MemberIncarnation Member = IncarnationAt(Slot);
            ulong Packed = PackMember(Member);
            bool Exited = _table.ReadUInt32(Offset + StateOffset) == SlotExited;
            uint Code = Exited ? _table.ReadUInt32(Offset + ExitCodeOffset) : 0;

            for (int Index = 0; Index < CellCount; Index++)
            {
                int Cell = CellsOffset + Index * CellSize;
                ref ulong Word = ref CellWord(Index);
                ulong Current = Volatile.Read(ref Word);
                if (StateOf(Current) != CellWaiting || _table.ReadUInt64(Cell + CellMemberOffset) != Packed || _table.ReadUInt64(Cell + CellHolderOffset) != Member.Holder)
                    continue;

                Interlocked.CompareExchange(ref Word, MakeCellWord(Exited ? CellExited : CellEnded, TagOf(Current), Code), Current);
            }
        }

        private static void AdvanceMembershipLocked()
        {
            _table.WriteUInt64(MembershipEpochOffset, _table.ReadUInt64(MembershipEpochOffset) + 1);
            PublishViewLocked();
            SessionPump.RingAll();
        }

        // Only for a walk that runs again after each new view, as a pass of SessionPump.Run does. The walks under the session lock
        // read the table, and every other one takes all slots.
        internal static SessionView Observed => Volatile.Read(ref _observed);

        // The caller holds the session lock.
        internal static int SlotsEverTakenLocked => ReadSlotsEverTaken(_table);

        private static int ReadSlotsEverTaken(SessionMapping Table) => (int)Math.Min(Table.ReadUInt32(SlotsEverTakenOffset), SlotCount);

        internal static long HostExitGeneration => Interlocked.Read(ref _hostExitGeneration);

        // Moves when a member joins, leaves or ends, and when its mailbox closes.
        internal static long MemberChanges => unchecked((long)Volatile.Read(ref _observed).Epoch) + HostExitGeneration;

        internal static bool CanWake(int Ringer)
        {
            ulong CannotWake = Volatile.Read(ref _observed).CannotWake;
            if (Ringer == SessionPump.AnySlot)
                return CannotWake == 0;

            return (uint)Ringer < SlotCount && (CannotWake & MaskOf(Ringer)) == 0;
        }

        internal static ulong MaskOf(int Slot) => 1UL << Slot;

        // The member published exit or left. Its host can still be alive.
        internal static bool IsSlotEnding(int Slot) => (uint)Slot < SlotCount && (Volatile.Read(ref _observed).Ending & MaskOf(Slot)) != 0;

        // Only the listener and its startup read here without the session lock. Join before Discard.
        internal static bool Observe()
        {
            SessionMapping Table = Volatile.Read(ref _table);
            return Table != null && PublishView(Table);
        }

        private static void PublishViewLocked(bool ClearsControl = false) => PublishView(_table, ClearsControl);

        // Control writes leave the epoch intact. Within one epoch, only the watcher can clear a request.
        private static bool PublishView(SessionMapping Table, bool ClearsControl = false)
        {
            // The epoch comes first, so a view with a new epoch has the count that belongs to it.
            ulong Epoch = Table.ReadUInt64(MembershipEpochOffset);
            int Used = ReadSlotsEverTaken(Table);
            int Own = _ownSlot;
            uint Control = Own >= 0 ? Table.ReadUInt32(SlotOffset(Own) + ControlOffset) : ControlNone;
            ulong CannotWake = 0;
            ulong Ending = 0;
            for (int Index = 0; Index < Used; Index++)
            {
                int Offset = SlotOffset(Index);
                uint State = Table.ReadUInt32(Offset + StateOffset);
                bool Left = Table.ReadUInt32(Offset + ControlOffset) == ControlLeft;
                if (Left || State == SlotExited)
                    Ending |= MaskOf(Index);
                if (State != SlotFree && !Left && (Table.ReadUInt16(Offset + WakeOffset) & CannotWakeBit) != 0)
                    CannotWake |= MaskOf(Index);
            }

            while (true)
            {
                SessionView Current = Volatile.Read(ref _observed);
                if (Epoch < Current.Epoch)
                    return false;

                uint Published = Epoch == Current.Epoch && !ClearsControl && Control == ControlNone ? Current.Control : Control;
                if (Epoch == Current.Epoch && Published == Current.Control && CannotWake == Current.CannotWake && Ending == Current.Ending && Used == Current.SlotsEverTaken)
                    return false;

                SessionView Next = new SessionView(Epoch, Published, CannotWake, Ending, Used);
                if (ReferenceEquals(Interlocked.CompareExchange(ref _observed, Next, Current), Current))
                {
                    SessionPump.WatcherCalls.Pulse();
                    return true;
                }
            }
        }

        private static void RequestWatcher(int Due)
        {
            Interlocked.Or(ref _watcherDue, Due);
            SessionPump.WatcherCalls.Pulse();
        }

        internal static void WatchMembersAgain() => RequestWatcher(DueMembers);

        // A terminate request that the watcher takes from now on leaves the exit status of this process.
        internal static void MarkExitStarted()
        {
            lock (Sync)
                _terminating = true;
        }

        internal static void PollMembersNow() => RequestWatcher(DuePoll);

        internal static void WatchHostExit(System.Diagnostics.Process Host)
        {
            if (Host == null)
                return;

            try
            {
                if (Host.EnableRaisingEvents)
                    return;

                Host.Exited += OnHostExited;
                Host.EnableRaisingEvents = true;
            }
            catch (Exception Error) when (Error is InvalidOperationException || Error is System.ComponentModel.Win32Exception || Error is NotSupportedException)
            {
                Utils.LogError($"[GuestSession] Cannot watch a host process for its exit, so its end is seen at the next probe: {Error.Message}");
            }
        }

        // HasExited can invoke this under its caller's lock. Take only leaf locks.
        private static void OnHostExited(object Sender, EventArgs Arguments)
        {
            Interlocked.Increment(ref _hostExitGeneration);
            SessionPump.WatcherCalls.Pulse();
            SessionPump.Deliver();
        }

        // A Windows process handle pins the PID. Other hosts cannot pin the PID this way.
        internal static System.Diagnostics.Process PinVerifiedHost(System.Diagnostics.Process Host, uint HostProcessId, ulong Holder)
        {
            bool Bound = GeneralHelper.IsWindows;
            if (Bound)
            {
                try
                {
                    _ = Host.Handle;
                }
                catch (Exception Error) when (Error is InvalidOperationException || Error is System.ComponentModel.Win32Exception)
                {
                    Bound = false;
                }
            }

            if (Bound && IsVerifiedHolder(HostProcessId, Holder))
                return Host;

            Host.Dispose();
            return null;
        }

        internal static System.Diagnostics.Process OpenWatchedHolder(ulong Holder)
        {
            if (!GeneralHelper.IsWindows || Holder == 0 || Holder == OwnHolder)
                return null;

            System.Diagnostics.Process Host;
            try
            {
                Host = System.Diagnostics.Process.GetProcessById((int)(uint)Holder);
            }
            catch (Exception Error) when (Error is ArgumentException || Error is InvalidOperationException)
            {
                return null;
            }

            Host = PinVerifiedHost(Host, (uint)Holder, Holder);
            WatchHostExit(Host);
            return Host;
        }

        private static MemberIncarnation IncarnationAt(int Slot)
            => new MemberIncarnation(Slot, _table.ReadUInt64(SlotOffset(Slot) + HolderOffset), _table.ReadUInt64(ClaimEpochsOffset + Slot * 8));

        private static ulong PackMember(in MemberIncarnation Member) => ((ulong)(uint)Member.Slot << MemberSlotShift) | Member.Epoch;

        private const int MemberSlotShift = 56;

        private static ref ulong CellWord(int Index) => ref _table.UInt64At(CellsOffset + Index * CellSize + CellWordOffset);

        internal static int CellIndex(long Cell) => (int)(Cell >> 32);

        private static uint CellTag(long Cell) => (uint)Cell;

        private static uint StateOf(ulong Word) => (uint)Word & CellStateMask;

        private static uint TagOf(ulong Word) => (uint)Word >> CellTagShift;

        private static ulong MakeCellWord(uint State, uint Tag, uint Code) => ((ulong)Code << 32) | ((ulong)Tag << CellTagShift) | State;

        internal static SessionLock Acquire() => Acquire(LockTimeoutMilliseconds);

        // Never waits, so a caller under KernelLock can use it.
        internal static SessionLock TryAcquire() => Acquire(0);

        internal static SessionLock Acquire(int TimeoutMilliseconds)
        {
            CrossProcessLock Lock = Volatile.Read(ref _lock);
            if (Lock == null || !Lock.Enter(TimeoutMilliseconds).IsAcquired())
                return default;

            // The last member discarded the session while this thread waited.
            if (Volatile.Read(ref _lock) != Lock)
            {
                Lock.Exit();
                return default;
            }

            FinishFencesLocked();
            return new SessionLock(Lock);
        }

        // The caller holds the session lock.
        internal static bool IsLaunchedLocked(in MemberIncarnation Member, uint SpawnToken)
            => SpawnToken != 0 && HasIncarnationLocked(Member, true) && _table.ReadUInt32(SlotOffset(Member.Slot) + SpawnTokenOffset) == SpawnToken;

        // False when another process holds the session lock.
        internal static bool TryRemoveLiving(HashSet<MemberIncarnation> Members)
        {
            using SessionLock Lock = TryAcquire();
            if (!Lock.Held)
                return false;

            Members.RemoveWhere(static Member => HasMailboxLocked(Member));
            return true;
        }

        // The caller holds the session lock. True while the member can receive mailbox requests.
        internal static bool HasMailboxLocked(in MemberIncarnation Member)
            => HasIncarnationLocked(Member, false) && _table.ReadUInt64(FencesOffset + Member.Slot * FenceSize + MailboxEpochOffset) == Member.Epoch;

        // Read without Sync, which the watcher can hold for a whole lock timeout.
        internal static MemberIncarnation OwnIncarnation => Volatile.Read(ref _ownIncarnation).Member;

        private sealed record OwnMember(MemberIncarnation Member);

        private static OwnMember _ownIncarnation = new OwnMember(new MemberIncarnation(-1, 0, 0));

        // The intent is written first, so any later lock holder finishes a fence whose publisher died.
        private static void FenceLocked(in MemberIncarnation Member, uint Kind)
        {
            int Offset = FencesOffset + Member.Slot * FenceSize;
            _table.WriteUInt64(Offset + FenceHolderOffset, Member.Holder);
            _table.WriteUInt64(Offset + FenceEpochOffset, Member.Epoch);
            _table.WriteUInt32(Offset + FenceKindOffset, Kind);
            _table.WriteUInt32(Offset + FenceValidOffset, 1u);
            FinishFenceLocked(Member.Slot);
        }

        private static void FinishFenceLocked(int Slot)
        {
            int Offset = FencesOffset + Slot * FenceSize;
            ulong Epoch = _table.ReadUInt64(Offset + FenceEpochOffset);
            if (_table.ReadUInt64(Offset + MailboxEpochOffset) == Epoch)
                _table.WriteUInt64(Offset + MailboxEpochOffset, 0UL);

            MemberIncarnation Member = new MemberIncarnation(Slot, _table.ReadUInt64(Offset + FenceHolderOffset), Epoch);
            if (GuestSessionMailbox.ApplyFence(Member, _table.ReadUInt32(Offset + FenceKindOffset) == FenceDead))
                _table.WriteUInt32(Offset + FenceValidOffset, 0u);
        }

        private static void FinishFencesLocked()
        {
            SessionMapping Table = Volatile.Read(ref _table);
            if (Table == null || Table.Length < FileSize)
                return;

            try
            {
                for (int Slot = 0; Slot < ReadSlotsEverTaken(Table); Slot++)
                {
                    if (HasFenceIntentLocked(Slot))
                        FinishFenceLocked(Slot);
                }
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestSession] Finishing a mailbox fence failed, so it stays for the next lock holder: {Error.Message}");
            }
        }

        private static bool HasFenceIntentLocked(int Slot) => _table.ReadUInt32(FencesOffset + Slot * FenceSize + FenceValidOffset) != 0;

        private static bool HasMailboxEpochLocked(int Slot)
            => _table.ReadUInt64(FencesOffset + Slot * FenceSize + MailboxEpochOffset) == _table.ReadUInt64(ClaimEpochsOffset + Slot * 8);

        private static string LockName(string Session) => "BrovanSession_" + Session;

        private static string RootDirectory => Path.Combine(AppContext.BaseDirectory, DirectoryName);

        private static bool TryOpen()
        {
            if (_table != null)
                return true;

            if (_unavailable)
                return false;

            // The table is mapped before the lock is published, so a holder of the lock always finds it mapped.
            CrossProcessLock Opened = null;
            try
            {
                System.IO.Directory.CreateDirectory(Directory);

                // Beside the session's directory, which the last member deletes while it holds this lock.
                Opened = CrossProcessLock.Open(LockName(ScopedId), RootDirectory);
                if (Opened == null || !TryMapTableAsOpener(Opened))
                {
                    _unavailable = true;
                    Opened?.Dispose();
                    return false;
                }
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[GuestSession] Unavailable: {Ex.Message}");
                _unavailable = true;
                DisposeTable();
                Opened?.Dispose();
                return false;
            }

            Volatile.Write(ref _lock, Opened);
            return true;
        }

        // It grows with the pipes and ports of the session, so no start and no request to end this process waits for it.
        private static void StartPurge() => new Thread(PurgeAbandoned) { IsBackground = true, Priority = ThreadPriority.Lowest, Name = "Brovan session purge" }.Start();

        private static void PurgeAbandoned()
        {
            try
            {
                PurgeAbandonedSessions();
                SessionNames.PurgeAbandoned(SessionNames.Pipes, GuestPipeChannel.PipeExtension, GuestPipeChannel.RemoveIfAbandoned);
                SessionNames.PurgeAbandoned(SessionNames.AlpcPorts, AlpcSessionPort.Extension, AlpcSessionPort.RemoveIfAbandoned);
                SessionNames.PurgeAbandoned(SessionNames.AlpcChannels, AlpcChannel.Extension, AlpcChannel.RemoveIfAbandoned);
                RemoveStrayLocks();
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[GuestSession] Purging abandoned session files failed: {Ex.Message}");
            }
        }

        // Older versions leave lock files beside the program.
        private static void RemoveStrayLocks()
        {
            if (GeneralHelper.IsWindows)
                return;

            foreach (string LockFile in System.IO.Directory.GetFiles(AppContext.BaseDirectory, "Brovan*.lock"))
            {
                using CrossProcessLock Lock = CrossProcessLock.Open(Path.GetFileNameWithoutExtension(LockFile), AppContext.BaseDirectory);
                if (Lock != null && Lock.Enter(0).IsAcquired())
                    Lock.ExitAndDelete();
            }
        }

        // A purge decides under the lock, so it either finds the opener or is done before the table is mapped.
        private static bool TryMapTableAsOpener(CrossProcessLock Lock)
        {
            if (!Lock.Enter(LockTimeoutMilliseconds).IsAcquired())
            {
                Utils.LogError($"[GuestSession] The lock of {ScopedId} stayed taken, so the session cannot be opened.");
                return false;
            }

            try
            {
                if (!TryMapTable())
                    return false;

                if (TryRegisterOpenerLocked())
                    return true;

                Utils.LogError($"[GuestSession] {OpenerSlots} processes are starting in {ScopedId}, so another one cannot open it.");
                DisposeTable();
                return false;
            }
            finally
            {
                Lock.Exit();
            }
        }

        private static int OpenerOffset(int Slot) => OpenersOffset + Slot * OpenerSize;

        private static bool TryRegisterOpenerLocked()
        {
            for (int Slot = 0; Slot < OpenerSlots; Slot++)
            {
                if (MayHolderBeAlive(_table.ReadUInt64(OpenerOffset(Slot))))
                    continue;

                _table.WriteUInt64(OpenerOffset(Slot), OwnHolder);
                _table.Flush();
                _openerSlot = Slot;
                return true;
            }

            return false;
        }

        private static void ReleaseOpenerLocked()
        {
            _table.WriteUInt64(OpenerOffset(_openerSlot), 0UL);
            _openerSlot = -1;
        }

        private static bool TryMapTable()
        {
            System.IO.Directory.CreateDirectory(Directory);
            _table = SessionMapping.OpenFile(Path.Combine(Directory, TableFileName), FileMode.OpenOrCreate, FileSize);
            return _table != null;
        }

        private static void DisposeTable()
        {
            _table?.Dispose();
            _table = null;
        }

        // The last member deletes the table under the lock, so a table mapped before the lock was held can be gone.
        private static bool TryRemapTableLocked()
        {
            DisposeTable();
            try
            {
                if (TryMapTable())
                    return true;
            }
            catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSession] Cannot create {Directory}: {Ex.Message}");
            }

            _unavailable = true;
            return false;
        }

        private static void Discard()
        {
            try
            {
                GuestSessionMailbox.Close();
                SessionPump.Close();
                SessionIds.Close();
                DisposeTable();

                try
                {
                    System.IO.Directory.Delete(Directory, true);
                }
                catch (Exception)
                {
                }
            }
            finally
            {
                using CrossProcessLock Lock = _lock;
                Volatile.Write(ref _lock, null);
                Lock.ExitAndDelete();
            }
        }

        /// <summary>
        /// Drops the files of sessions whose members all died. Only ones with no live host process are removed.
        /// </summary>
        private static void PurgeAbandonedSessions()
        {
            string Root = RootDirectory;

            try
            {
                foreach (string Candidate in System.IO.Directory.GetDirectories(Root))
                {
                    string Session = Path.GetFileName(Candidate);
                    if (!string.Equals(Session, ScopedId, StringComparison.Ordinal))
                        PurgeIfAbandoned(Root, Session, Candidate);
                }

                // A last member that ended between its directory delete and its lock file delete leaves the file alone.
                foreach (string LockFile in System.IO.Directory.GetFiles(Root, LockName("*") + ".lock"))
                {
                    string Session = Path.GetFileNameWithoutExtension(LockFile).Substring(LockName(string.Empty).Length);
                    string Candidate = Path.Combine(Root, Session);
                    if (!string.Equals(Session, ScopedId, StringComparison.Ordinal) && !System.IO.Directory.Exists(Candidate))
                        PurgeIfAbandoned(Root, Session, Candidate);
                }
            }
            catch (Exception)
            {
            }
        }

        // A session that a member holds right now is left for a later purge.
        private static void PurgeIfAbandoned(string Root, string Session, string Candidate)
        {
            using CrossProcessLock Lock = CrossProcessLock.Open(LockName(Session), Root);
            if (Lock == null)
                return;

            if (!Lock.Enter(0).IsAcquired())
                return;

            if (System.IO.Directory.Exists(Candidate) && HasLiveMember(Candidate))
            {
                Lock.Exit();
                return;
            }

            try
            {
                System.IO.Directory.Delete(Candidate, true);
            }
            catch (DirectoryNotFoundException)
            {
            }
            catch (Exception)
            {
                Lock.Exit();
                return;
            }

            Lock.ExitAndDelete();
        }

        internal static bool HasLiveGuests(string BaseDirectory, out string Session)
        {
            Session = string.Empty;
            string[] Candidates;

            try
            {
                Candidates = System.IO.Directory.GetDirectories(Path.Combine(BaseDirectory, DirectoryName));
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                return false;
            }

            foreach (string Candidate in Candidates)
            {
                if (!File.Exists(Path.Combine(Candidate, TableFileName)) || !HasLiveMember(Candidate))
                    continue;

                Session = Path.GetFileName(Candidate);
                return true;
            }

            return false;
        }

        private static bool HasLiveMember(string SessionDirectory)
        {
            try
            {
                using FileStream Table = new FileStream(
                    Path.Combine(SessionDirectory, TableFileName),
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);

                if (Table.Length < TableSize)
                    return false;

                byte[] Slots = new byte[Math.Min(Table.Length, FileSize)];
                if (Table.ReadAtLeast(Slots, Slots.Length, false) < Slots.Length)
                    return false;

                for (int Index = 0; Index < SlotCount; Index++)
                {
                    int Offset = Index * SlotSize;
                    if (BitConverter.ToUInt32(Slots, Offset + StateOffset) != SlotFree && BitConverter.ToUInt32(Slots, Offset + ControlOffset) != ControlLeft &&
                        IsSlotHolderAlive(BitConverter.ToUInt16(Slots, Offset + FormatOffset), BitConverter.ToUInt32(Slots, Offset + HostProcessIdOffset),
                            BitConverter.ToUInt64(Slots, Offset + HolderOffset)))
                        return true;
                }

                // A table of another build can be shorter.
                for (int Slot = 0; Slot < OpenerSlots && OpenerOffset(Slot) + OpenerSize <= Slots.Length; Slot++)
                {
                    if (MayHolderBeAlive(BitConverter.ToUInt64(Slots, OpenerOffset(Slot))))
                        return true;
                }

                return false;
            }
            catch (Exception)
            {
                // Unreadable is not proof of abandonment, and deleting a running session is worse than keeping it.
                return true;
            }
        }

        private static void WatchControlRequests()
        {
            ulong SeenEpoch = Observed.Epoch;
            long SeenGeneration = HostExitGeneration;
            long NextFull = 0;
            long NextCrashCheck = 0;
            DeliveryWait Woke = DeliveryWait.Expired;
            StartPurge();

            while (true)
            {
                if (_ownSlot < 0)
                    return;

                long Seen = SessionPump.WatcherCalls.Current;
                long Now = Environment.TickCount64;
                SessionView View = Observed;
                long Generation = HostExitGeneration;
                int Due = Interlocked.Exchange(ref _watcherDue, 0);
                bool Everything = Woke != DeliveryWait.Delivered || Now >= NextFull;
                bool HostExit = Generation != SeenGeneration;
                bool Retry = false;
                if (Everything)
                    NextFull = Now + SessionPump.BackstopMilliseconds;

                bool CheckAsked = HostExit || (Due & DueCrashCheck) != 0;
                bool CrashCheck = CheckAsked || Now >= NextCrashCheck;
                bool OwnSlotDue = Everything || CrashCheck || View.Control != ControlNone || !PendingReleases.IsEmpty
                    || (_exitKnown && !_exitPublished) || (SessionPump.RingFailed && !_cannotWakePublished);
                uint Request = ControlNone;
                uint ExitCode = 0;
                bool Ending = false;
                if (OwnSlotDue)
                {
                    if (!TryWatchOwnSlot(View, Due, Everything, CrashCheck, CheckAsked, ref NextCrashCheck, ref Retry, out Request, out ExitCode, out Ending))
                        return;

                    NextFull = WakeForCheck(NextFull, NextCrashCheck, Now);
                }

                // NT: termination leaves the exit status intact once exit starts.
                if (Request == ControlTerminate && !Ending)
                {
                    _terminating = true;
                    try
                    {
                        _terminateCallback?.Invoke(ExitCode);
                    }
                    catch (Exception Ex)
                    {
                        Utils.LogError($"[GuestSession] Terminate request failed: {Ex.Message}");
                    }
                }

                bool Poll = (Due & DuePoll) != 0;
                if (Everything || HostExit || Poll || View.Epoch != SeenEpoch || (Due & DueMembers) != 0)
                {
                    SeenEpoch = View.Epoch;
                    SeenGeneration = Generation;
                    Retry |= !RemoteGuestProcess.TryPollLive(Everything || HostExit || Poll);
                    Retry |= AlpcMessaging.PollRemotePeers();
                    if (_watchOrdinaryMembers && !_ordinaryMembersGone)
                        Retry |= !TryCheckOrdinaryMembers();
                }

                if (Retry)
                    NextFull = Math.Min(NextFull, Environment.TickCount64 + RetryMilliseconds);

                long Left = Math.Max(NextFull - Environment.TickCount64, 0);
                Woke = SessionPump.WaitFor(SessionPump.WatcherCalls, Seen, SessionPump.AnySlot, false, NextFull, SessionPump.BackstopMilliseconds,
                    (int)Math.Min(Left, ControlPollMilliseconds), CancellationToken.None);
            }
        }

        // The watcher holds Sync and takes the session lock inside it.
        private static bool TryWatchOwnSlot(SessionView View, int Due, bool Everything, bool CrashDue, bool CheckAsked, ref long NextCrashCheck, ref bool Retry,
            out uint Request, out uint ExitCode, out bool Ending)
        {
            Request = ControlNone;
            ExitCode = 0;
            Ending = false;
            int Missed = Due | (CheckAsked ? DueCrashCheck : 0);

            if (!Monitor.TryEnter(Sync, RetryMilliseconds))
            {
                Interlocked.Or(ref _watcherDue, Missed);
                Retry = true;
                return true;
            }

            try
            {
                if (_ownSlot < 0 || _table == null)
                    return false;

                DrainReleases();
                TryCommitExitLocked(RetryMilliseconds);
                TryRetireMailboxLocked(RetryMilliseconds);
                TryPublishJobMembersLocked(RetryMilliseconds);
                Ending = _exitKnown || _terminating;
                Retry |= (_exitKnown && !_exitPublished) || _retirePending || _unpublishedJobMembers != null;

                bool PublishCannotWake = SessionPump.RingFailed && !_cannotWakePublished;
                if (!Everything && !CrashDue && !PublishCannotWake && View.Control == ControlNone)
                    return true;

                using SessionLock Lock = Acquire(RetryMilliseconds);
                if (!Lock.Held)
                {
                    Interlocked.Or(ref _watcherDue, Missed);
                    Retry = true;
                    return true;
                }

                if (!OwnsSlotLocked())
                    return true;

                if (CrashDue)
                    NextCrashCheck = CheckMembersLocked(CheckAsked);

                int Offset = SlotOffset(_ownSlot);
                if (PublishCannotWake)
                {
                    _table.WriteUInt16(Offset + WakeOffset, (ushort)(_table.ReadUInt16(Offset + WakeOffset) | CannotWakeBit));
                    _cannotWakePublished = true;
                    AdvanceMembershipLocked();
                }

                Request = _table.ReadUInt32(Offset + ControlOffset);
                ExitCode = _table.ReadUInt32(Offset + ControlExitCodeOffset);
                if (Request != ControlNone)
                    _table.WriteUInt32(Offset + ControlOffset, ControlNone);

                PublishViewLocked(ClearsControl: true);

                _table.Flush();
                return true;
            }
            finally
            {
                Monitor.Exit(Sync);
            }
        }

        private static bool TryFindLiveSlotLocked(uint GuestProcessId, out int Slot)
        {
            Slot = -1;

            for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
            {
                int Offset = SlotOffset(Index);
                if (_table.ReadUInt32(Offset + StateOffset) != SlotLive || _table.ReadUInt32(Offset + GuestProcessIdOffset) != GuestProcessId)
                    continue;

                if (!IsSlotHolderAlive(Offset))
                {
                    MarkSlotDeadLocked(Index);
                    return false;
                }

                Slot = Index;
                return true;
            }

            return false;
        }

        // A check that is due already waits for the lock, and the retry wakes for it.
        internal static long WakeForCheck(long Full, long Check, long Now) => Check > Now ? Math.Min(Full, Check) : Full;

        // The time goes in after the whole check, so a member that dies on the way leaves the old one.
        private static long CheckMembersLocked(bool Asked)
        {
            long Now = Environment.TickCount64;
            if (!IsCheckDue(Now, (long)_table.ReadUInt64(LastCheckOffset), Asked, out long Next))
                return Next;

            CountLiveLocked();
            _table.WriteUInt64(LastCheckOffset, (ulong)Now);
            return Next;
        }

        // Every process of the host has the same tick count. A time after now is of no check.
        internal static bool IsCheckDue(long Now, long Last, bool Asked, out long Next)
        {
            bool Fresh = !Asked && Last > 0 && Last <= Now && Now - Last < SessionPump.BackstopMilliseconds;
            Next = (Fresh ? Last : Now) + SessionPump.BackstopMilliseconds;
            return !Fresh;
        }

        private static int CountLiveLocked()
        {
            int Count = 0;

            for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
            {
                int Offset = SlotOffset(Index);
                uint State = _table.ReadUInt32(Offset + StateOffset);

                // An exited row keeps its exit code, so only its mailbox is fenced.
                if (State == SlotExited && HasMailboxEpochLocked(Index) && !IsSlotHolderAlive(Offset))
                {
                    FenceLocked(IncarnationAt(Index), FenceDead);
                    AdvanceMembershipLocked();
                }

                if (State != SlotLive)
                    continue;

                if (IsSlotHolderAlive(Offset))
                    Count++;
                else
                    MarkSlotDeadLocked(Index);
            }

            return Count;
        }

        private static bool TryCheckOrdinaryMembers()
        {
            if (!Monitor.TryEnter(Sync, RetryMilliseconds))
                return false;

            try
            {
                if (_ownSlot < 0 || _table == null)
                    return true;

                using SessionLock Lock = Acquire(RetryMilliseconds);
                if (!Lock.Held)
                    return false;

                for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
                {
                    int Offset = SlotOffset(Index);
                    if (_table.ReadUInt32(Offset + StateOffset) == SlotLive && (_table.ReadUInt16(Offset + WakeOffset) & BackgroundBit) == 0
                        && IsSlotHolderAlive(Offset))
                        return true;
                }

                _ordinaryMembersGone = true;
                return true;
            }
            finally
            {
                Monitor.Exit(Sync);
            }
        }

        private static void MarkSlotDeadLocked(int Slot)
        {
            FenceLocked(IncarnationAt(Slot), FenceDead);
            SettleCellsLocked(Slot);
            EndJobMembersLocked(Slot);
            _table.WriteUInt32(SlotOffset(Slot) + StateOffset, SlotFree);
            SessionPump.ForgetSlot(Slot);
            AdvanceMembershipLocked();
        }

        private static void ClaimSlot(int Slot, in MemberProcess Process, bool CanRing)
        {
            int Offset = SlotOffset(Slot);
            for (int Cursor = 0; Cursor < SlotSize; Cursor += 8)
                _table.WriteUInt64(Offset + Cursor, 0UL);

            byte[] Name = Encoding.Unicode.GetBytes(Process.ImageName ?? string.Empty);
            int NameLength = Math.Min(Name.Length, MaxImageBytes);

            _table.WriteUInt32(Offset + HostProcessIdOffset, (uint)Environment.ProcessId);
            _table.WriteUInt32(Offset + GuestProcessIdOffset, Process.ProcessId);
            _table.WriteUInt32(Offset + SpawnTokenOffset, SpawnToken);
            _table.WriteUInt32(Offset + ArchitectureOffset, Process.Architecture);
            _table.WriteUInt64(Offset + HolderOffset, OwnHolder);
            _table.WriteUInt16(Offset + FormatOffset, HolderFormat);
            _table.WriteUInt32(Offset + ImageLengthOffset, (uint)NameLength);

            if (NameLength > 0)
                _table.WriteBytes(Offset + ImageOffset, Name.AsSpan(0, NameLength));

            int Facts = ProcessFactsOffset + Slot * ProcessFactsSize;
            byte[] ImagePath = Encoding.Unicode.GetBytes(Process.ImagePath ?? string.Empty);
            bool PathFits = ImagePath.Length <= MaxImagePathBytes;
            _table.WriteUInt64(Facts + CreationTimeOffset, (ulong)Process.CreationTime);
            _table.WriteUInt32(Facts + ParentProcessIdOffset, Process.ParentProcessId);
            _table.WriteUInt32(Facts + ImagePathLengthOffset, PathFits ? (uint)ImagePath.Length : 0u);
            if (PathFits && ImagePath.Length > 0)
                _table.WriteBytes(Facts + ImagePathOffset, ImagePath);

            _table.WriteUInt16(Offset + WakeOffset, (ushort)((CanRing ? 0 : CannotWakeBit) | (_background ? BackgroundBit : 0)));
            _cannotWakePublished = !CanRing;

            // The jobs of the last process in the slot do not have this one.
            _table.WriteUInt64(JobMembersOffset + Slot * 8, 0UL);
            for (int Holder = 0; Holder < SlotCount; Holder++)
            {
                int Entry = JobMembersOffset + Holder * 8;
                _table.WriteUInt64(Entry, _table.ReadUInt64(Entry) & ~MaskOf(Slot));
            }

            _table.WriteUInt64(ClaimEpochsOffset + Slot * 8, _table.ReadUInt64(MembershipEpochOffset) + 1);
            _table.WriteUInt32(SlotsEverTakenOffset, (uint)Math.Max(SlotsEverTakenLocked, Slot + 1));
            _table.WriteUInt32(Offset + StateOffset, SlotLive);
            AdvanceMembershipLocked();
            _table.Flush();
        }

        private static int SlotOffset(int Slot) => Slot * SlotSize;

        private static bool IsSlotHolderAlive(int Offset) => IsSlotHolderAlive(_table.ReadUInt16(Offset + FormatOffset),
            _table.ReadUInt32(Offset + HostProcessIdOffset), _table.ReadUInt64(Offset + HolderOffset));

        // A host resource is opened by process id only when the holder's start stamp proves that id is the member.
        private static bool IsSlotHolderVerified(int Offset)
            => _table.ReadUInt16(Offset + FormatOffset) == HolderFormat
                && IsVerifiedHolder(_table.ReadUInt32(Offset + HostProcessIdOffset), _table.ReadUInt64(Offset + HolderOffset));

        private static bool IsVerifiedHolder(uint HostProcessId, ulong Holder)
            => (uint)Holder == HostProcessId && (uint)(Holder >> 32) != 0 && IsHolderAlive(Holder);

        // A slot whose holder was judged dead belongs to the next joiner, so the owner checks the slot before it writes.
        private static bool OwnsSlotLocked()
        {
            if (_table.ReadUInt64(SlotOffset(_ownSlot) + HolderOffset) == OwnHolder)
                return true;

            if (!_slotLostReported)
            {
                _slotLostReported = true;
                Utils.LogError($"[GuestSession] Slot {_ownSlot} now belongs to another process.");
            }

            return false;
        }

        // A member that published its exit keeps its slot until its host ends, and the session ends with the last of them.
        private static bool HasOtherHolderLocked()
        {
            for (int Index = 0; Index < SlotsEverTakenLocked; Index++)
            {
                int Offset = SlotOffset(Index);
                if (_table.ReadUInt32(Offset + StateOffset) != SlotFree && _table.ReadUInt32(Offset + ControlOffset) != ControlLeft
                    && _table.ReadUInt64(Offset + HolderOffset) != OwnHolder && IsSlotHolderAlive(Offset))
                    return true;
            }

            for (int Slot = 0; Slot < OpenerSlots; Slot++)
            {
                if (MayHolderBeAlive(_table.ReadUInt64(OpenerOffset(Slot))))
                    return true;
            }

            return false;
        }

        internal static bool IsHostAlive(uint HostProcessId)
        {
            if (HostProcessId == 0)
                return false;

            if (HostProcessId == (uint)Environment.ProcessId)
                return true;

            try
            {
                using System.Diagnostics.Process Existing = System.Diagnostics.Process.GetProcessById((int)HostProcessId);
                return !Existing.HasExited;
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // The process exists, but this user cannot query it.
                return true;
            }
        }

        private const int LivenessCacheMilliseconds = 100;
        private const int LivenessCacheLimit = SlotCount + OpenerSlots;

        // A liveness result is valid only for the host-exit generation in which its probe started.
        private static readonly Dictionary<ulong, (long CheckedAt, long Generation)> AliveCheckedAt = new();

        // A holder is a host process id and, in the high half, its start time, so a reused process id is another holder.
        internal static readonly ulong OwnHolder = CurrentHolder();

        private static ulong CurrentHolder()
        {
            uint Self = (uint)Environment.ProcessId;
            ReadStartStamp(Self, out uint Stamp);
            return ((ulong)Stamp << 32) | Self;
        }

        private enum HostState
        {
            Gone,
            Running,
            Unknown,
        }

        // On Linux Process.StartTime uses each process's own wall clock, so two processes disagree by milliseconds.
        private static HostState ReadStartStamp(uint HostProcessId, out uint Stamp)
        {
            Stamp = 0;

            try
            {
                if (GeneralHelper.IsLinux)
                {
                    string Stat;
                    try
                    {
                        Stat = File.ReadAllText($"/proc/{HostProcessId}/stat");
                    }
                    catch (Exception Error) when (Error is FileNotFoundException || Error is DirectoryNotFoundException)
                    {
                        return ProbeHiddenProcess(HostProcessId);
                    }

                    // proc(5). The command name is in parentheses and may hold spaces, so fields count from the last ')'.
                    int NameEnd = Stat.LastIndexOf(')');
                    if (NameEnd < 0 || NameEnd + 2 >= Stat.Length)
                        return HostState.Unknown;

                    string[] Fields = Stat.Substring(NameEnd + 2).Split(' ');
                    if (Fields.Length > 0 && (Fields[0] == "Z" || Fields[0] == "X"))
                        return HostState.Gone;

                    if (Fields.Length < 20 ||
                        !ulong.TryParse(Fields[19], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ulong StartTicks))
                        return HostState.Unknown;

                    Stamp = (uint)StartTicks;
                    return HostState.Running;
                }

                using System.Diagnostics.Process Existing = System.Diagnostics.Process.GetProcessById((int)HostProcessId);
                if (Existing.HasExited)
                    return HostState.Gone;

                Stamp = (uint)(Existing.StartTime.ToUniversalTime().Ticks / TimeSpan.TicksPerMillisecond);
                return HostState.Running;
            }
            catch (Exception Error) when (Error is FileNotFoundException || Error is DirectoryNotFoundException || Error is ArgumentException ||
                                          Error is InvalidOperationException)
            {
                return HostState.Gone;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException ||
                                          Error is System.ComponentModel.Win32Exception || Error is NotSupportedException)
            {
                return HostState.Unknown;
            }
        }

        // proc(5): hidepid also hides a non-dumpable process of the same user. kill(2) with signal 0 is not hidden. ESRCH
        // means no process, and EPERM another user's process, which is never a member. A security module can deny the
        // probe with another error, which proves nothing.
        private static HostState ProbeHiddenProcess(uint HostProcessId)
        {
            const int NoPermission = 1;
            const int NoSuchProcess = 3;

            if (HostProcessId == 0 || HostProcessId > int.MaxValue)
                return HostState.Gone;

            if (NativeUnixImports.Kill((int)HostProcessId, 0) == 0)
                return HostState.Unknown;

            int Error = Marshal.GetLastPInvokeError();
            return Error == NoSuchProcess || Error == NoPermission ? HostState.Gone : HostState.Unknown;
        }

        private static bool IsHolderAlive(ulong Holder)
            => ReadStartStamp((uint)Holder, out uint Stamp) == HostState.Running && (((ulong)Stamp << 32) | (uint)Holder) == Holder;

        // A slot is held only while its holder is confirmed alive or cannot be confirmed dead. A slot written without a
        // holder, or a holder whose own start stamp was unreadable, is judged by its host process id.
        private static bool IsSlotHolderAlive(ushort Format, uint HostProcessId, ulong Holder)
        {
            if (Format != HolderFormat)
                return IsHostAlive(HostProcessId);

            return IsHolderAliveCached(Holder) || !IsHolderGone(Holder);
        }

        // Asks the host each time, so a holder that ended a moment ago is seen. One that cannot be read is not gone.
        internal static bool IsHolderGone(ulong Holder) => ReadStartStamp((uint)Holder, out uint Stamp) switch
        {
            HostState.Running => (uint)(Holder >> 32) != 0 && Stamp != (uint)(Holder >> 32),
            HostState.Gone => true,
            _ => false,
        };

        // True unless the holder is proven gone, as for a slot holder.
        internal static bool MayHolderBeAlive(ulong Holder) => Holder != 0 && IsSlotHolderAlive(HolderFormat, (uint)Holder, Holder);

        internal static bool IsHolderAliveCached(ulong Holder)
        {
            if (Holder == 0)
                return false;

            if (Holder == OwnHolder)
                return true;

            if ((uint)Holder == (uint)Environment.ProcessId)
                return false;

            long Now = Environment.TickCount64;
            long Generation = HostExitGeneration;
            lock (AliveCheckedAt)
            {
                if (AliveCheckedAt.TryGetValue(Holder, out (long CheckedAt, long Generation) Entry) && Now - Entry.CheckedAt < LivenessCacheMilliseconds
                    && Entry.Generation == Generation)
                    return true;
            }

            bool Alive = IsHolderAlive(Holder);

            lock (AliveCheckedAt)
            {
                if (!Alive)
                {
                    AliveCheckedAt.Remove(Holder);
                    return false;
                }

                if (AliveCheckedAt.Count >= LivenessCacheLimit)
                {
                    List<ulong> Stale = new List<ulong>();
                    foreach (KeyValuePair<ulong, (long CheckedAt, long Generation)> Item in AliveCheckedAt)
                    {
                        if (Now - Item.Value.CheckedAt >= LivenessCacheMilliseconds || Item.Value.Generation != Generation)
                            Stale.Add(Item.Key);
                    }

                    foreach (ulong Key in Stale)
                        AliveCheckedAt.Remove(Key);
                }

                if (AliveCheckedAt.Count < LivenessCacheLimit)
                    AliveCheckedAt[Holder] = (Now, Generation);
            }

            return true;
        }
    }

    /// <summary>
    /// One member of the session. It stops matching its slot once the slot passes to another host process.
    /// </summary>
    internal readonly record struct MemberIncarnation(int Slot, ulong Holder, ulong Epoch);

    /// <param name="MainThreadId">Zero until the member published its startup.</param>
    /// <param name="ImagePath">Empty when the path does not fit the table or was not asked for.</param>
    internal readonly record struct MemberProcess(uint ProcessId, uint MainThreadId, uint ParentProcessId, long CreationTime, uint Architecture, string ImageName,
        string ImagePath);

    internal readonly record struct SessionMember(MemberIncarnation Incarnation, MemberProcess Process)
    {
        // It serves requests from then on.
        internal bool Started => Process.MainThreadId != 0;
    }

    internal enum MemberPresence
    {
        Busy,
        Present,
        Departed,
    }

    internal enum DeliveredMember
    {
        Busy,
        Running,
        Exited,

        // The host ended and published no exit code.
        Ended,

        // The slot passed on and no cell kept the end, or the record names another process.
        Unknown,
    }

    internal enum MemberEnd
    {
        Running,
        Exited,

        // The host ended without a published exit code.
        Ended,

        // The session lock was not taken, or the session is unavailable. Ask again later.
        Busy,
    }

    internal enum SpawnLookup
    {
        Found,
        Absent,
        Busy,
    }

    internal sealed record SessionView(ulong Epoch, uint Control, ulong CannotWake, ulong Ending, int SlotsEverTaken);

    internal static unsafe class SessionHolders
    {
        internal const int EntryBytes = 8;

        private static ref ulong Entry(byte* Table, int Slot) => ref *(ulong*)(Table + Slot * EntryBytes);

        // -1 when every slot has a live holder.
        internal static int Register(byte* Table, int Slots)
        {
            for (int i = 0; i < Slots; i++)
            {
                ref ulong Holder = ref Entry(Table, i);
                ulong Current = Volatile.Read(ref Holder);
                if (Current != 0 && !GuestSession.MayHolderBeAlive(Current))
                    Interlocked.CompareExchange(ref Holder, 0, Current);

                if (Interlocked.CompareExchange(ref Holder, GuestSession.OwnHolder, 0) == 0)
                    return i;
            }

            return -1;
        }

        internal static void Release(byte* Table, int Slot)
        {
            if (Slot >= 0)
                Interlocked.CompareExchange(ref Entry(Table, Slot), 0, GuestSession.OwnHolder);
        }

        internal static void Claim(byte* Table, int Slot) => Volatile.Write(ref Entry(Table, Slot), GuestSession.OwnHolder);

        internal static void Clear(byte* Table, int Slots)
        {
            for (int i = 0; i < Slots; i++)
                Volatile.Write(ref Entry(Table, i), 0);
        }

        internal static bool HasLive(byte* Table, int Slots, bool ClearDead)
        {
            for (int i = 0; i < Slots; i++)
            {
                ref ulong Holder = ref Entry(Table, i);
                ulong Current = Volatile.Read(ref Holder);
                if (Current == 0)
                    continue;

                if (GuestSession.MayHolderBeAlive(Current))
                    return true;

                if (ClearDead)
                    Interlocked.CompareExchange(ref Holder, 0, Current);
            }

            return false;
        }

        // Asks the host for every holder, for a decision that cannot be taken back.
        internal static bool AllGone(byte* Table, int Slots)
        {
            for (int i = 0; i < Slots; i++)
            {
                ulong Current = Volatile.Read(ref Entry(Table, i));
                if (Current != 0 && (Current == GuestSession.OwnHolder || !GuestSession.IsHolderGone(Current)))
                    return false;
            }

            return true;
        }

        internal static bool HasLiveProcess(byte* Table, int Slots, uint HostProcessId)
        {
            for (int i = 0; i < Slots; i++)
            {
                ulong Current = Volatile.Read(ref Entry(Table, i));
                if ((uint)Current == HostProcessId && GuestSession.MayHolderBeAlive(Current))
                    return true;
            }

            return false;
        }
    }

    internal sealed unsafe class GuestSharedMemory : IDisposable
    {
        private const uint Magic = 0x4D535642;
        private const int MagicOffset = 0x00;
        private const int RecordOffset = 0x04;
        private const int SizeOffset = 0x08;
        private const int HoldersOffset = 0x10;
        private const int HolderSlots = 64;
        private const string SectionDirectoryName = "sections";
        private const string SectionExtension = ".section";
        private const uint MfdCloexec = 0x1;

        private static readonly long HeaderBytes = Math.Max(Environment.SystemPageSize, 0x1000);

        private SessionMapping Mapping;
        private byte* Base;
        private int Slot = -1;
        private readonly bool InSessionFile;

        // Windows uses a mapping name, Android a session file, Linux a /proc fd path or a session file for lasting memory.
        internal string Location { get; }

        internal IntPtr Pointer => (IntPtr)(Base + HeaderBytes);

        internal Microsoft.Win32.SafeHandles.SafeFileHandle BackingFile => Mapping?.BackingFile;

        internal ulong FileOffset => (ulong)HeaderBytes;

        private GuestSharedMemory(string Location, SessionMapping Mapping, bool InSessionFile)
        {
            this.Location = Location;
            this.Mapping = Mapping;
            Base = Mapping.Base;
            this.InSessionFile = InSessionFile;
        }

        private static string SectionDirectory => Path.Combine(GuestSession.Directory, SectionDirectoryName);

        private static string MappingNamePrefix => $"Local\\brovan-{GuestSession.ScopedId}-";

        private static bool IsValidSize(ulong Size) => Size != 0 && Size <= (ulong)(long.MaxValue - HeaderBytes);

        // Lasting memory opens by its location for as long as any process maps it, also after its maker ended.
        internal static GuestSharedMemory Create(ulong Size, bool Lasting = false)
        {
            if (!IsValidSize(Size))
                return null;

            long Length = HeaderBytes + (long)Size;
            GuestSharedMemory Memory;
            if (GeneralHelper.IsWindows)
                Memory = CreateNamedMapping(Length);
            else if (Lasting || Brovan.Android.AndroidHost.IsActive)
                Memory = CreateSessionFile(Length);
            else
                Memory = CreateAnonymousFile(Length);

            if (Memory == null)
                return null;

            *(ulong*)(Memory.Base + SizeOffset) = Size;
            Volatile.Write(ref *(uint*)(Memory.Base + MagicOffset), Magic);
            if (!Memory.InSessionFile || Memory.TryRegister())
                return Memory;

            Memory.Dispose();
            return null;
        }

        // The location comes from another process, so it may only name memory of this session.
        internal static GuestSharedMemory Open(string Location, ulong Size)
        {
            if (string.IsNullOrEmpty(Location) || !IsValidSize(Size))
                return null;

            long Length = HeaderBytes + (long)Size;
            GuestSharedMemory Memory;
            if (GeneralHelper.IsWindows)
                Memory = OpenNamedMapping(Location, Length);
            else if (Brovan.Android.AndroidHost.IsActive || IsSessionFile(Location))
                Memory = OpenSessionFile(Location, Length);
            else
                Memory = OpenAnonymousFile(Location, Length);

            if (Memory == null)
                return null;

            if (Volatile.Read(ref *(uint*)(Memory.Base + MagicOffset)) != Magic || *(ulong*)(Memory.Base + SizeOffset) != Size
                || (Memory.InSessionFile && !Memory.TryRegister()))
            {
                Memory.Dispose();
                return null;
            }

            return Memory;
        }

        internal static string NewMappingName() => MappingNamePrefix + Guid.NewGuid().ToString("N");

        [SupportedOSPlatform("windows")]
        private static GuestSharedMemory CreateNamedMapping(long Length)
        {
            string Name = NewMappingName();
            try
            {
                return Wrap(Name, null, MemoryMappedFile.CreateNew(Name, Length, MemoryMappedFileAccess.ReadWrite), Length, false);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot create mapping {Name}: {Error.Message}");
                return null;
            }
        }

        [SupportedOSPlatform("windows")]
        private static GuestSharedMemory OpenNamedMapping(string Name, long Length)
        {
            MemoryMappedFile Mapping = OpenNamedMappingHandle(Name);
            return Mapping == null ? null : Wrap(Name, null, Mapping, Length, false);
        }

        [SupportedOSPlatform("windows")]
        internal static MemoryMappedFile OpenNamedMappingHandle(string Name)
        {
            string Prefix = MappingNamePrefix;
            if (!Name.StartsWith(Prefix, StringComparison.Ordinal) || Name.Length != Prefix.Length + 32 || !Guid.TryParseExact(Name.AsSpan(Prefix.Length), "N", out _))
                return null;

            try
            {
                return MemoryMappedFile.OpenExisting(Name, MemoryMappedFileRights.ReadWrite);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot open mapping {Name}: {Error.Message}");
                return null;
            }
        }

        private static GuestSharedMemory CreateAnonymousFile(long Length)
        {
            int Descriptor;
            try
            {
                Descriptor = NativeUnixImports.MemfdCreate("brovan-section", MfdCloexec);
            }
            catch (EntryPointNotFoundException Error)
            {
                Utils.LogError($"[GuestSharedMemory] The host C library has no memfd_create: {Error.Message}");
                return null;
            }

            if (Descriptor < 0)
            {
                Utils.LogError($"[GuestSharedMemory] memfd_create failed with errno {Marshal.GetLastWin32Error()}.");
                return null;
            }

            SafeFileHandle Handle = new SafeFileHandle((IntPtr)Descriptor, true);
            FileStream FileStream = null;
            try
            {
                FileStream = new FileStream(Handle, FileAccess.ReadWrite);
                FileStream.SetLength(Length);
                MemoryMappedFile Mapping = MemoryMappedFile.CreateFromFile(FileStream, null, Length, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, true);
                return Wrap(ProcDescriptorPath(Descriptor), FileStream, Mapping, Length, false);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot map an anonymous file: {Error.Message}");
                FileStream?.Dispose();
                Handle.Dispose();
                return null;
            }
        }

        private static bool IsDescriptorOfMember(string Location)
        {
            string[] Parts = Location.Split('/');
            return Parts.Length == 5 && Parts[0].Length == 0 && Parts[1] == "proc" && Parts[3] == "fd"
                && uint.TryParse(Parts[2], out uint HostProcessId) && uint.TryParse(Parts[4], out _)
                && GuestSession.IsLiveMemberHost(HostProcessId);
        }

        // The caller checks which file it is.
        internal static SafeFileHandle OpenDescriptor(string Location, FileAccess Access)
            => IsDescriptorOfMember(Location) ? File.OpenHandle(Location, FileMode.Open, Access, FileShare.ReadWrite | FileShare.Delete) : null;

        private static GuestSharedMemory OpenAnonymousFile(string Location, long Length)
        {
            if (!IsDescriptorOfMember(Location))
                return null;

            FileStream FileStream = null;
            try
            {
                FileStream = new FileStream(Location, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                if (FileStream.Length != Length)
                {
                    FileStream.Dispose();
                    return null;
                }

                MemoryMappedFile Mapping = MemoryMappedFile.CreateFromFile(FileStream, null, Length, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, true);
                return Wrap(ProcDescriptorPath((int)FileStream.SafeFileHandle.DangerousGetHandle()), FileStream, Mapping, Length, false);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot open {Location}: {Error.Message}");
                FileStream?.Dispose();
                return null;
            }
        }

        internal static string ProcDescriptorPath(int Descriptor) => $"/proc/{Environment.ProcessId}/fd/{Descriptor}";

        private static GuestSharedMemory CreateSessionFile(long Length)
        {
            string Location = null;
            try
            {
                GuestSession.CreatePrivateDirectory(SectionDirectory);
                Location = Path.Combine(SectionDirectory, Guid.NewGuid().ToString("N") + SectionExtension);

                using (FileStream Initial = new FileStream(Location, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                    Initial.SetLength(Length);

                GuestSharedMemory Memory = MapSessionFile(Location, Length);
                if (Memory != null)
                    return Memory;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot create section memory: {Error.Message}");
            }

            if (Location != null)
                Remove(Location);

            return null;
        }

        internal static bool IsSessionFile(string Location) => Location.EndsWith(SectionExtension, StringComparison.Ordinal);

        // The record keeps the file across a handover, even when no member has a view.
        internal static bool SetRecordHold(string Location, bool Held)
        {
            using GuestSharedMemory Header = OpenSessionFile(Location, HeaderBytes);
            if (Header == null || Header.Mapping.ReadUInt32(MagicOffset) != Magic)
                return false;

            Header.Mapping.WriteUInt32(RecordOffset, Held ? 1u : 0u);
            return true;
        }

        private static GuestSharedMemory OpenSessionFile(string Location, long Length)
        {
            string Root = Path.GetFullPath(SectionDirectory) + Path.DirectorySeparatorChar;
            if (!Location.StartsWith(Root, StringComparison.Ordinal) || Location.Length != Root.Length + 32 + SectionExtension.Length
                || !IsSessionFile(Location) || !Guid.TryParseExact(Location.AsSpan(Root.Length, 32), "N", out _))
                return null;

            return MapSessionFile(Location, Length);
        }

        private static GuestSharedMemory MapSessionFile(string Location, long Length)
        {
            FileStream FileStream = null;
            try
            {
                FileStream = new FileStream(Location, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                if (Length == HeaderBytes ? FileStream.Length <= HeaderBytes : FileStream.Length != Length)
                {
                    FileStream.Dispose();
                    return null;
                }
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot map {Location}: {Error.Message}");
                FileStream?.Dispose();
                return null;
            }

            SessionMapping Mapping = SessionMapping.MapFile(FileStream, Length, Location);
            return Mapping == null ? null : new GuestSharedMemory(Location, Mapping, true);
        }

        // Owns Stream and Mapping, even when it fails.
        private static GuestSharedMemory Wrap(string Location, FileStream Stream, MemoryMappedFile Mapping, long Length, bool InSessionFile)
        {
            SessionMapping View = SessionMapping.Wrap(Stream, Mapping, Length, Location);
            return View == null ? null : new GuestSharedMemory(Location, View, InSessionFile);
        }

        private static void Remove(string Location)
        {
            try
            {
                File.Delete(Location);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[GuestSharedMemory] Cannot remove {Location}: {Error.Message}");
            }
        }

        private bool TryRegister()
        {
            Slot = SessionHolders.Register(Base + HoldersOffset, HolderSlots);
            return Slot >= 0;
        }

        public void Dispose()
        {
            if (Base == null)
                return;

            bool Last = false;
            if (InSessionFile)
            {
                SessionHolders.Release(Base + HoldersOffset, Slot);
                Last = Mapping.ReadUInt32(RecordOffset) == 0 && !SessionHolders.HasLive(Base + HoldersOffset, HolderSlots, false);
            }

            Mapping.Dispose();
            Mapping = null;
            Base = null;

            if (Last)
                Remove(Location);
        }
    }

    internal readonly struct SessionLock : IDisposable
    {
        private readonly CrossProcessLock Owner;

        internal SessionLock(CrossProcessLock Owner) => this.Owner = Owner;

        internal bool Held => Owner != null;

        public void Dispose() => Owner?.Exit();
    }
}
