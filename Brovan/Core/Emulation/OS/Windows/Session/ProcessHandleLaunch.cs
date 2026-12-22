using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The handles and the exit cells a launch record names, kept until the new process applied the record.
    internal sealed class LaunchHolds
    {
        internal readonly List<HeldHandle> Handles = new List<HeldHandle>();
        internal readonly List<(MemberIncarnation Member, long Cell)> Cells = new List<(MemberIncarnation Member, long Cell)>();
        internal ThreadTicket InitialThread;

        internal bool TryFindCell(in MemberIncarnation Member, out long Cell)
        {
            foreach ((MemberIncarnation Held, long Opened) in Cells)
            {
                if (Held == Member)
                {
                    Cell = Opened;
                    return true;
                }
            }

            Cell = GuestSession.NoCell;
            return false;
        }

        // Can run under SchedulerLock, so the cells wait in the session queue.
        internal void Release(WinSysHelper Owner)
        {
            foreach (HeldHandle Held in Handles)
                Owner.Release(Held);
            Handles.Clear();

            foreach ((_, long Cell) in Cells)
                GuestSession.QueueCellRelease(Cell);
            Cells.Clear();

            Owner.RemoteThreads.Cancel(InitialThread);
            InitialThread = default;
        }
    }

    /// <summary>
    /// A process of the session as a launch record names it: its exact incarnation, the data a handle answers from
    /// and its end, when the creator had latched it.
    /// </summary>
    /// <param name="ImagePath">The path the creator answers for the process, or empty when it knows none.</param>
    /// <param name="CreationTime">The creation time the creator answers for the process.</param>
    /// <param name="DeliveryCell">The exit cell the creator holds for the launch, or <see cref="GuestSession.NoCell"/>.</param>
    internal readonly record struct ProcessHandleSubject(MemberIncarnation Member, uint ProcessId, uint ParentProcessId, string ImageName, string ImagePath,
        long CreationTime, uint Architecture, uint MainThreadId, ulong PebAddress, ulong ProcessParameters, long DeliveryCell, bool Ended, uint ExitCode)
    {
        private const int MaxImageNameChars = 260;

        // The longest path a UNICODE_STRING holds.
        private const int MaxImagePathChars = 32767;

        internal void Write(BinaryWriter Writer)
        {
            Writer.Write(Member.Slot);
            Writer.Write(Member.Holder);
            Writer.Write(Member.Epoch);
            Writer.Write(ProcessId);
            Writer.Write(ParentProcessId);
            Writer.Write(ImageName.Length <= MaxImageNameChars ? ImageName : ImageName.Substring(0, MaxImageNameChars));
            Writer.Write(ImagePath.Length <= MaxImagePathChars ? ImagePath : string.Empty);
            Writer.Write(CreationTime);
            Writer.Write(Architecture);
            Writer.Write(MainThreadId);
            Writer.Write(PebAddress);
            Writer.Write(ProcessParameters);
            Writer.Write(DeliveryCell);
            Writer.Write(Ended);
            Writer.Write(ExitCode);
        }

        internal static ProcessHandleSubject Read(BinaryReader Reader)
        {
            MemberIncarnation Member = new MemberIncarnation(Reader.ReadInt32(), Reader.ReadUInt64(), Reader.ReadUInt64());
            uint ProcessId = Reader.ReadUInt32();
            uint ParentProcessId = Reader.ReadUInt32();
            string ImageName = Reader.ReadString();
            string ImagePath = Reader.ReadString();
            long CreationTime = Reader.ReadInt64();
            uint Architecture = Reader.ReadUInt32();
            uint MainThreadId = Reader.ReadUInt32();
            ulong PebAddress = Reader.ReadUInt64();
            ulong ProcessParameters = Reader.ReadUInt64();
            long DeliveryCell = Reader.ReadInt64();
            bool Ended = Reader.ReadBoolean();
            uint ExitCode = Reader.ReadUInt32();

            if ((uint)Member.Slot >= GuestSession.SlotCount || Member.Holder == 0 || ProcessId == 0 || ImageName.Length > MaxImageNameChars
                || ImagePath.Length > MaxImagePathChars || (Architecture != (uint)BinaryArchitecture.x86 && Architecture != (uint)BinaryArchitecture.x64))
                throw new FormatException($"a process handle that names no member of the session (slot {Member.Slot}, process {ProcessId})");

            return new ProcessHandleSubject(Member, ProcessId, ParentProcessId, ImageName, ImagePath, CreationTime, Architecture, MainThreadId, PebAddress,
                ProcessParameters, DeliveryCell, Ended, ExitCode);
        }
    }

    internal static class ProcessHandleLaunch
    {
        // False for a process that is no member of the session, so another member cannot check which process it is.
        internal static bool TryDescribe(WinProcess Subject, WinProcess Own, in MemberIncarnation OwnMember, ulong OwnPeb, ulong OwnParameters,
            out ProcessHandleSubject Described)
        {
            Described = default;
            if (Subject == null)
                return false;

            if (ReferenceEquals(Subject, Own))
            {
                if (OwnMember.Slot < 0)
                    return false;

                Described = new ProcessHandleSubject(OwnMember, Own.PID, Own.PPID, Own.Name ?? string.Empty, Own.Path ?? string.Empty, Own.CreationTime,
                    (uint)Own.Arch, Own.MainThreadId, OwnPeb, OwnParameters, GuestSession.NoCell, false, 0);
                return true;
            }

            RemoteGuestProcess Remote = Subject.Remote;
            if (Remote == null)
                return false;

            // Only the latch is read, because the caller holds KernelLock.
            bool Ended = Remote.EndLatched;
            Described = new ProcessHandleSubject(Remote.Incarnation, Subject.PID, Subject.PPID, Subject.Name ?? string.Empty, Subject.Path ?? string.Empty,
                Subject.CreationTime, (uint)Subject.Arch, Subject.MainThreadId, Remote.PebAddress, Remote.ProcessParameters, GuestSession.NoCell, Ended,
                Ended ? Remote.ExitCode : 0);
            return true;
        }

        // Runs under KernelLock. False leaves the value reserved in the new process.
        internal static bool TryWrite(BinaryEmulator Instance, BinaryWriter Writer, ulong Handle, HandleEntry Entry, WinProcess Subject, LaunchHolds Holds)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong OwnParameters = Helper.ReadPointer(Instance.PEB + (Helper.PointerSize == 8 ? 0x20UL : 0x10UL));

            // A creation time is set at its first query, and the record carries what that query answers.
            Helper.UpdateProcessTimes(Subject);
            if (!TryDescribe(Subject, Helper.OwnProcess, GuestSession.OwnIncarnation, Instance.PEB, OwnParameters, out ProcessHandleSubject Described))
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] Process handle 0x{Handle:X} ({Subject.Name}) names no process of the session, so the new process gets a reserved value for it.", LogFlags.Issues);
                return false;
            }

            long Cell = GuestSession.NoCell;
            if (!Described.Ended && !Holds.TryFindCell(Described.Member, out Cell))
            {
                if (GuestSession.TryOpenDeliveryCell(Described.Member, out Cell) == MemberPresence.Departed)
                {
                    Utils.LogError($"[ProcessHandleLaunch] Process {Described.ProcessId} ended and its exit is not read here yet, so handle 0x{Handle:X} stays reserved in the new process.");
                    return false;
                }

                if (Cell != GuestSession.NoCell)
                    Holds.Cells.Add((Described.Member, Cell));
            }

            HandleTransfer.WriteProcess(Writer, Handle, Entry, Described with { DeliveryCell = Cell });
            return true;
        }

        private sealed class Inherited
        {
            internal ulong Handle;
            internal WinUncarriedHandle Reserved;
            internal ProcessHandleSubject Subject;
        }

        private static readonly List<Inherited> Arrived = new List<Inherited>();

        // The record is applied before this process has a slot, so the value stays reserved until BindInherited.
        internal static IHandleObject Adopt(in ProcessHandleSubject Subject, ulong Handle)
        {
            Inherited Added = new Inherited { Handle = Handle, Reserved = new WinUncarriedHandle(), Subject = Subject };
            Arrived.Add(Added);
            return Added.Reserved;
        }

        // Runs after the join, because an exit cell names its reader, and before this process publishes its startup,
        // because the creator frees its cells after that.
        internal static void BindInherited(BinaryEmulator Instance)
        {
            if (Arrived.Count == 0)
                return;

            WinSysHelper Helper = Instance.WinHelper;
            long Deadline = Environment.TickCount64 + GuestSessionMailbox.ResponseTimeoutMilliseconds;
            foreach (Inherited Each in Arrived)
            {
                WinProcess Process;
                using (Instance.KernelLock.EnterScope())
                {
                    if (!IsReserved(Helper.HandleManager, Each))
                        continue;

                    Process = FindProxy(Helper.OwnProcess, Helper.WinProcesses, Each.Subject.Member, GuestSession.OwnIncarnation);
                }

                RemoteGuestProcess Remote = Process == null ? Receive(Instance, Each.Subject, Deadline) : null;

                using (Instance.KernelLock.EnterScope())
                {
                    if (Remote != null)
                    {
                        Process = Helper.AddSessionProcess(Each.Subject.ProcessId, Each.Subject.ParentProcessId, Each.Subject.ImageName, Each.Subject.ImagePath,
                            Each.Subject.CreationTime, (BinaryArchitecture)Each.Subject.Architecture, Each.Subject.MainThreadId, Remote);
                    }

                    if (Process == null)
                    {
                        Utils.LogError($"[ProcessHandleLaunch] Process {Each.Subject.ProcessId} of the inherited handle 0x{Each.Handle:X} cannot be named here, so the value stays reserved.");
                        continue;
                    }

                    Place(Helper.HandleManager, Each, Process);
                }
            }

            Arrived.Clear();
        }

        // One proxy stands for one incarnation, and the own incarnation is the own process.
        internal static WinProcess FindProxy(WinProcess Own, List<WinProcess> Processes, in MemberIncarnation Member, in MemberIncarnation OwnMember)
            => Member == OwnMember ? Own : WinSysHelper.FindSessionProcess(Processes, Member);

        private static bool IsReserved(HandleManager Handles, Inherited Each)
            => Handles.TryGetHandle(Each.Handle, out HandleEntry Entry) && ReferenceEquals(Entry.Object, Each.Reserved);

        private static void Place(HandleManager Handles, Inherited Each, WinProcess Process)
        {
            if (!IsReserved(Handles, Each) || !Handles.TryRemoveHandle(Each.Handle, out HandleEntry Entry))
                return;

            if (Handles.AddHandleAt(Each.Handle, Process, Entry.Permissions, Entry.Flags) == null)
                Handles.AddHandleAt(Each.Handle, Each.Reserved, Entry.Permissions, Entry.Flags);
        }

        /// <summary>
        /// Waits for the session lock and opens the host, so the caller holds no guest lock.
        /// </summary>
        /// <param name="Deadline">One deadline for every entry of the record. No entry reads the session after it.</param>
        private static RemoteGuestProcess Receive(BinaryEmulator Instance, in ProcessHandleSubject Subject, long Deadline)
        {
            if (GuestSession.OwnSlot < 0)
                return null;

            if (Subject.Ended)
                return RemoteGuestProcess.AdoptEnded(Subject.ProcessId, Subject.Member, Subject.ExitCode, Instance, Subject.PebAddress, Subject.ProcessParameters);

            while (Environment.TickCount64 < Deadline)
            {
                DeliveredMember State = GuestSession.ReceiveMember(Subject.Member, Subject.DeliveryCell, Subject.ProcessId, out long Cell, out uint ExitCode);
                if (State != DeliveredMember.Busy)
                    return Build(Instance, Subject, State, Cell, ExitCode);

                Thread.Sleep(GuestProcessLauncher.StartupPollMilliseconds);
            }

            return null;
        }

        internal static RemoteGuestProcess Build(BinaryEmulator Instance, in ProcessHandleSubject Subject, DeliveredMember State, long Cell, uint ExitCode)
        {
            switch (State)
            {
                case DeliveredMember.Running:
                    return RemoteGuestProcess.Adopt(Subject.ProcessId, Subject.Member, Cell, GuestSession.OpenWatchedHolder(Subject.Member.Holder), Instance,
                        Subject.PebAddress, Subject.ProcessParameters);

                case DeliveredMember.Exited:
                    return RemoteGuestProcess.AdoptEnded(Subject.ProcessId, Subject.Member, ExitCode, Instance, Subject.PebAddress, Subject.ProcessParameters);

                case DeliveredMember.Ended:
                    return RemoteGuestProcess.AdoptEnded(Subject.ProcessId, Subject.Member, RemoteGuestProcess.AbnormalExitCode, Instance, Subject.PebAddress,
                        Subject.ProcessParameters);

                default:
                    return null;
            }
        }
    }
}
