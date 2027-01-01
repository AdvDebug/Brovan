using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: d2d1 and dcomp accept only a device from Windows' own d3d11.
    internal static class Direct3DRuntimeChoice
    {
        private const string Direct2D = "d2d1.dll";
        private const string Composition = "dcomp.dll";
        private static readonly string[] Markers = { Composition, Direct2D };
        private const int ConfirmingLaunches = 2;
        private const long RecordJobBytes = 4096;

        private const uint UmdVersionDirect3D12 = 3;

        // d3d12.dll loads it for the first device, so a program that only imports Direct3D 12 does not map it.
        private const string Direct3D12Core = "d3d12core.dll";

        private const string RunFact = "direct3d12";
        private const string UsedFact = "on";

        private enum Source
        {
            None,
            Setting,
            Incomplete,
            Learned,
            Packaged,
            Imports,
            ImportsComposition,
            FirstLoad,
            OwnVulkanLoader,
        }

        private enum Conflict : byte
        {
            None,
            DxvkWrong,
            WindowsWrong,
        }

        private enum MarkerFault
        {
            None,
            Earlier,
            Last,
        }

        private enum Pick : byte
        {
            None,
            Dxvk,
            Windows,
        }

        private enum Direct3D12Need : byte
        {
            Unknown,
            Needed,
            Useless,
        }

        private struct PickRecord
        {
            public string Path;
            public ushort Machine;
            public uint Stamp;
            public uint ImageSize;
            public Pick Pick;
            public Pick Candidate;
            public int Count;
            public bool DxvkWrong;
            public bool WindowsWrong;
            public Conflict Pending;
            public int Owner;
            public long OwnerStart;
            public Direct3D12Need Direct3D12;
            public int Direct3D12Count;

            public readonly bool Mixed => DxvkWrong && WindowsWrong;
        }

        private sealed class Launch
        {
            internal readonly PickRecord Program;
            internal readonly bool Recordable;
            internal readonly int OwnerId;
            internal readonly long OwnerStart;
            internal int MarkerMapped;
            internal string MarkerName;
            internal int DecidedBy;
            internal int Raised;
            internal int RaisedWritten;
            internal int HardwareAsked;
            internal int WarpDevice;
            internal int PendingWritten;
            internal int MarkerFault;
            internal int MarkerFaultPassed;
            internal uint ExitStatus;
            internal int Ended;
            internal bool HadCandidate;
            internal readonly FrameStats Frames;
            internal GeneralHelper.IO.SystemCopyChoice Dxvk;
            internal GeneralHelper.IO.SystemCopyChoice Vkd3d;
            internal int Asked12;
            internal int Used12;
            internal int EndedItself;
            internal bool Counts12;
            internal string Lacks12;

            internal Launch(PickRecord Program, bool Recordable, FrameStats Frames)
            {
                this.Program = Program;
                this.Recordable = Recordable;
                this.Frames = Frames;
                using Process Self = Process.GetCurrentProcess();
                OwnerId = Self.Id;
                OwnerStart = StartTicks(Self);
            }

            internal bool Counted
            {
                get
                {
                    Source By = (Source)Volatile.Read(ref DecidedBy);
                    return Recordable && (By == Source.Learned || By == Source.Imports || By == Source.FirstLoad);
                }
            }

            internal bool Owns(PickRecord Record) => Record.Owner == OwnerId && Record.OwnerStart == OwnerStart;

            internal bool Drew => Frames.MillisecondsSinceFrame != long.MaxValue;

            internal bool Has12 => Vkd3d?.UsesSystemCopies == false;

            internal bool FailedWithout12 => !Has12 && Volatile.Read(ref Asked12) != 0 && Volatile.Read(ref EndedItself) != 0 && !Drew;
        }

        private static readonly ProgramRecordStore<PickRecord> Records = new ProgramRecordStore<PickRecord>(
            "d3d-picks.json", "BrovanDirect3DPicks", MemoryBudget.Direct3DPicks, "Direct3D",
            ReadRecord, WriteRecord, SameProgram, Item => Item.Path, Item => $"the Direct3D record of {Item.Path}");

        internal static Direct3DRuntime Requested;

        internal static Direct3D12Use Requested12;

        private static Launch Current;

        internal static void Begin(BinaryEmulator Instance, bool Packaged)
        {
            Volatile.Write(ref Current, null);

            HashSet<string> Names = ReadNames(RuntimeSet.Dxvk);
            HashSet<string> Names12 = ReadNames(RuntimeSet.Vkd3d);

            PickRecord Program = new PickRecord
            {
                Path = Instance._binary.Location,
                Machine = Instance._binary.PE.FileHeader.Machine,
                Stamp = Instance._binary.PE.FileHeader.TimeDateStamp,
                ImageSize = (uint)Instance._binary.PE.SizeOfImage,
            };
            Launch Run = new Launch(Program, !IsSystemImage(Instance.GuestImagePath), Instance.Frames);
            Volatile.Write(ref Current, Run);

            string Missing = Names != null ? FindMissingFile(RuntimeSet.Dxvk, Names, Instance.IsX86Guest) : null;
            bool OwnLoader = Names != null && HasOwnVulkanLoader(Instance.GuestImagePath);
            string Problem = Names == null ? "DXVK is not installed" : Missing != null ? $"DXVK incomplete: {Missing} missing"
                : Requested == Direct3DRuntime.Windows ? "graphics.d3d is windows" : Requested == Direct3DRuntime.Auto && OwnLoader ? "the program has a vulkan-1.dll of its own" : null;
            bool TurnedOn12 = false;
            if (Names12 != null)
                TurnedOn12 = MakeDirect3D12Choice(Run, Names12, Problem, Instance.IsX86Guest);
            else if (Requested12 == Direct3D12Use.On)
                Report12(false, "VKD3D is not installed");
            if (Names != null)
                MakeDxvkChoice(Instance, Run, Names, Missing, Packaged, OwnLoader, TurnedOn12);
            if ((Names == null || Names12 == null && Problem == null) && Requested != Direct3DRuntime.Windows && Requested12 != Direct3D12Use.Off)
                Run.Lacks12 = "missing";

            WindowsFileStream.InvalidateGuestPathCache();
            GeneralHelper.IO.SystemCopies = Array.FindAll(new[] { Run.Dxvk, Run.Vkd3d }, Choice => Choice != null);
        }

        private static HashSet<string> ReadNames(RuntimeSet Set)
        {
            HashSet<string> Names = RuntimeSetImporter.ReadInstalledNames(AppContext.BaseDirectory, Set);
            if (Names == null && RuntimeSetImporter.HasVersion(AppContext.BaseDirectory, Set))
                Utils.LogError($"[-] {Set.Title} is installed without {Set.NamesFile}, so its DLLs in VirtualFS System32 load in every process. Run --install-graphics={Set.Key} to write the list.");
            return Names;
        }

        private static bool MakeDirect3D12Choice(Launch Run, HashSet<string> Names, string Problem, bool X86)
        {
            Run.Vkd3d = new GeneralHelper.IO.SystemCopyChoice(Names, () => Run.Dxvk.Freeze(), UseSystem => Report12(!UseSystem, UseSystem ? "Direct3D comes from Windows" : "learned"));
            if (Problem == null && FindMissingFile(RuntimeSet.Vkd3d, Names, X86) is string Missing)
                Problem = $"VKD3D incomplete: {Missing} missing";

            Run.Lacks12 = Problem == null ? "needed" : null;
            Run.Counts12 = Problem == null && Requested12 == Direct3D12Use.Auto && Run.Recordable;
            string Off = Problem ?? (Requested12 == Direct3D12Use.Off ? "graphics.d3d12" : null);
            if (Off == null && Requested12 == Direct3D12Use.Auto)
            {
                Direct3D12Need Need = Run.Recordable && Records.TryGet(Run.Program, out PickRecord Stored) && SameImage(Run, Stored) ? Stored.Direct3D12 : Direct3D12Need.Unknown;
                if (Need != Direct3D12Need.Needed)
                    Off = Need == Direct3D12Need.Useless ? "this program failed with it too" : "this program did not need it so far";
            }

            if (Off != null)
            {
                Run.Vkd3d.TryDecide(true);
                Report12(false, Off);
                return false;
            }

            if (Requested12 != Direct3D12Use.On)
                return false;

            Run.Vkd3d.TryDecide(false);
            Report12(true, "graphics.d3d12");
            return true;
        }

        private static void MakeDxvkChoice(BinaryEmulator Instance, Launch Run, HashSet<string> Names, string Missing, bool Packaged, bool OwnLoader, bool TurnedOn12)
        {
            GeneralHelper.IO.SystemCopyChoice Choice = new GeneralHelper.IO.SystemCopyChoice(Names, () => DecideAtFirstLoad(Run), UseSystem =>
                Report(UseSystem, Run.MarkerName != null ? $"first load, {Run.MarkerName} mapped" : "first load"));

            Run.Dxvk = Choice;
            if (Missing != null && Requested == Direct3DRuntime.Dxvk)
                Utils.PrintHighlight($"[*] Direct3D: DXVK incomplete: {Missing} missing; DXVK as graphics.d3d asks.");

            if (Requested != Direct3DRuntime.Auto)
                Decide(Run, Choice, Requested == Direct3DRuntime.Windows, Source.Setting, "graphics.d3d");
            else if (TurnedOn12)
                Decide(Run, Choice, false, Source.Setting, "graphics.d3d12 needs it");
            else if (Missing != null)
                Decide(Run, Choice, true, Source.Incomplete, $"DXVK incomplete: {Missing} missing");
            else if (OwnLoader)
                Decide(Run, Choice, true, Source.OwnVulkanLoader, "vulkan-1.dll next to the image");
            else if (TryFindImportedMarker(Instance._binary.Location, Instance.GuestImagePath, out string Marker) && Marker == Composition)
                Decide(Run, Choice, true, Source.ImportsComposition, $"imports {Marker}");
            else if (TryGetLearned(Run, out bool LearnedWindows))
                Decide(Run, Choice, LearnedWindows, Source.Learned, "learned");
            else if (Packaged)
                Decide(Run, Choice, true, Source.Packaged, "packaged");
            else if (Marker != null)
                Decide(Run, Choice, true, Source.Imports, $"imports {Marker}");
        }

        internal static void NoteImageMapped(WinSysHelper WinHelper, string GuestPath)
        {
            Launch Run = Volatile.Read(ref Current);
            GeneralHelper.IO.SystemCopyChoice Choice = Run?.Dxvk;
            if (Choice == null || string.IsNullOrEmpty(GuestPath))
                return;

            string Name = GeneralHelper.IO.GetWindowsFileName(GuestPath);
            if (Run.Has12 && string.Equals(Name, Direct3D12Core, StringComparison.OrdinalIgnoreCase) && Interlocked.Exchange(ref Run.Used12, 1) == 0)
                WinHelper.HostJobs.TryStart(new UsedJob(), RecordJobBytes);

            foreach (string Marker in Markers)
            {
                if (!string.Equals(Name, Marker, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (Interlocked.CompareExchange(ref Run.MarkerMapped, 1, 0) == 0)
                    Run.MarkerName = Marker;

                if (Marker == Direct2D && Choice.UsesSystemCopies == false)
                    Raise(Run, WinHelper, Conflict.DxvkWrong, "d2d1.dll mapped on DXVK");
                return;
            }
        }

        // A launch on the wrong runtime is often killed, so the first hardware ask is stored at once as pending.
        internal static void NoteHardwareAsked(WinSysHelper WinHelper, uint UmdVersion)
        {
            Launch Run = Volatile.Read(ref Current);
            if (Run == null)
                return;

            if (UmdVersion == UmdVersionDirect3D12)
            {
                Volatile.Write(ref Run.Asked12, 1);
                return;
            }

            if (Volatile.Read(ref Run.MarkerMapped) != 0)
                return;

            Volatile.Write(ref Run.HardwareAsked, 1);
            if (Run.Dxvk?.UsesSystemCopies != true || !Run.Counted || Volatile.Read(ref Run.WarpDevice) != 0 ||
                Interlocked.CompareExchange(ref Run.PendingWritten, 1, 0) != 0)
                return;

            if (!WinHelper.HostJobs.TryStart(new PendingJob(Run, Conflict.WindowsWrong), RecordJobBytes))
                Volatile.Write(ref Run.PendingWritten, 0);
        }

        // One crash inside a marker on DXVK settles the pick. Only the last fault of a process can be its crash, and the guest end takes
        // back one that the program handled.
        internal static void NoteAccessViolation(WinSysHelper WinHelper, ulong Address)
        {
            Launch Run = Volatile.Read(ref Current);
            if (Run == null || Volatile.Read(ref Run.MarkerMapped) == 0 || Run.Dxvk?.UsesSystemCopies != false || !Run.Counted)
                return;

            WinModule Module = BinaryEmulator.FindModuleContaining(WinHelper, Address);
            if (Module == null || !IsMarker(Module.Name))
            {
                if (Interlocked.CompareExchange(ref Run.MarkerFault, (int)MarkerFault.Earlier, (int)MarkerFault.Last) == (int)MarkerFault.Last &&
                    Interlocked.Exchange(ref Run.MarkerFaultPassed, 1) == 0)
                    WinHelper.HostJobs.TryStart(new PendingJob(Run, Conflict.None), RecordJobBytes);
                return;
            }

            if (Interlocked.Exchange(ref Run.MarkerFault, (int)MarkerFault.Last) != (int)MarkerFault.None)
                return;

            Utils.PrintHighlight($"[*] Direct3D: an access violation inside {Module.Name} on DXVK.");
            WinHelper.HostJobs.TryStart(new PendingJob(Run, Conflict.DxvkWrong), RecordJobBytes);
        }

        internal static void NoteWarpDevice(WinSysHelper WinHelper)
        {
            Launch Run = Volatile.Read(ref Current);
            if (Run == null || Interlocked.Exchange(ref Run.WarpDevice, 1) != 0)
                return;

            // A refused job leaves the pending to the guest end.
            if (Volatile.Read(ref Run.PendingWritten) != 0)
                WinHelper.HostJobs.TryStart(new PendingJob(Run, Conflict.None), RecordJobBytes);
        }

        internal static void NoteExit(uint Status)
        {
            if (Volatile.Read(ref Current) is Launch Run)
                Volatile.Write(ref Run.ExitStatus, Status);
        }

        // Not for a program that another process or the user ends.
        internal static void NoteOwnExit()
        {
            if (Volatile.Read(ref Current) is Launch Run)
                Volatile.Write(ref Run.EndedItself, 1);
        }

        // With no lock held, after the guest ended.
        internal static void OnGuestEnded()
        {
            Launch Run = Volatile.Read(ref Current);
            if (Run == null)
                return;

            LearnDirect3D12(Run);
            DiagnosticLog.Note(RunFact, Volatile.Read(ref Run.Used12) != 0 ? UsedFact : Run.FailedWithout12 ? Run.Lacks12 : null);
            if (Run.Dxvk?.UsesSystemCopies is not bool UsesSystem)
                return;

            Volatile.Write(ref Run.Ended, 1);
            if (UsesSystem && Volatile.Read(ref Run.HardwareAsked) != 0 && Volatile.Read(ref Run.WarpDevice) == 0)
                Raise(Run, null, Conflict.WindowsWrong, "Windows' runtime found no hardware and made no WARP device");

            if (!Run.Counted)
                return;

            MarkerFault Fault = (MarkerFault)Volatile.Read(ref Run.MarkerFault);
            if (Fault == MarkerFault.Last && Volatile.Read(ref Run.ExitStatus) == (uint)NTSTATUS.STATUS_ACCESS_VIOLATION)
            {
                Records.Change(Run.Program, Stored => Apply(Run, Stored, Conflict.DxvkWrong, false, true));
                return;
            }

            Conflict Kind = (Conflict)Volatile.Read(ref Run.Raised);
            if (Kind != Conflict.None)
            {
                if (Interlocked.Exchange(ref Run.RaisedWritten, 1) == 0)
                    Records.Change(Run.Program, Stored => Apply(Run, Stored, Kind, false, false));
                else if (Fault != MarkerFault.None)
                    Records.Change(Run.Program, Stored => ClearPending(Run, Stored));
            }
            else if (Run.HadCandidate || Fault != MarkerFault.None || Volatile.Read(ref Run.PendingWritten) != 0)
            {
                Records.Change(Run.Program, Stored => Clear(Run, Stored));
            }
        }

        // A program that can do without Direct3D 12 asks for it too, but then it shows something.
        private static void LearnDirect3D12(Launch Run)
        {
            if (!Run.Counts12 || Volatile.Read(ref Run.EndedItself) == 0 || Run.Dxvk.UsesSystemCopies != false)
                return;

            if (!Run.Has12 && Volatile.Read(ref Run.Asked12) == 0)
                return;

            Direct3D12Need Says = Run.FailedWithout12 ? Direct3D12Need.Needed
                : Run.Has12 && !Run.Drew && Volatile.Read(ref Run.ExitStatus) != 0 ? Direct3D12Need.Useless : Direct3D12Need.Unknown;
            Records.Change(Run.Program, Stored =>
            {
                bool Known = Stored is PickRecord Found && SameImage(Run, Found);
                PickRecord Record = Known ? Stored.Value : Run.Program;
                if (Record.Direct3D12 == Direct3D12Need.Useless || Says == Direct3D12Need.Unknown && Record.Direct3D12Count == 0)
                    return null;

                Record.Direct3D12Count = Says == Direct3D12Need.Unknown ? 0 : Record.Direct3D12Count + 1;
                if (Record.Direct3D12Count >= ConfirmingLaunches)
                {
                    Record.Direct3D12 = Says;
                    Record.Direct3D12Count = 0;
                    Utils.PrintHighlight(Says == Direct3D12Need.Needed ? "[*] Direct3D 12: this program needs it, so the next launch has it."
                        : "[*] Direct3D 12: this program fails with it too, so the next launch goes without.");
                }
                return Record;
            });
        }

        private static void Raise(Launch Run, WinSysHelper WinHelper, Conflict Kind, string Why)
        {
            if (!Run.Counted)
            {
                if (Interlocked.CompareExchange(ref Run.Raised, (int)Kind, (int)Conflict.None) == (int)Conflict.None)
                {
                    Utils.PrintHighlight($"[*] Direct3D: {Why}; the pick is not learned for this process.");
                    Volatile.Write(ref Run.RaisedWritten, 1);
                }
                return;
            }

            if (Interlocked.CompareExchange(ref Run.Raised, (int)Kind, (int)Conflict.None) != (int)Conflict.None)
                return;

            Utils.PrintHighlight($"[*] Direct3D: {Why}.");
            if (WinHelper == null)
                return;

            Volatile.Write(ref Run.RaisedWritten, 1);
            if (!WinHelper.HostJobs.TryStart(new RecordJob(Run, Kind), RecordJobBytes))
                Volatile.Write(ref Run.RaisedWritten, 0);
        }

        // A fault in the host's graphics driver ends Brovan without an end of the guest.
        private sealed class UsedJob : HostJob
        {
            internal override Task RunAsync(CancellationToken Token)
            {
                DiagnosticLog.Note(RunFact, UsedFact);
                return Task.CompletedTask;
            }
        }

        private sealed class RecordJob : HostJob
        {
            private readonly Launch Run;
            private readonly Conflict Kind;

            internal RecordJob(Launch Run, Conflict Kind)
            {
                this.Run = Run;
                this.Kind = Kind;
            }

            internal override Task RunAsync(CancellationToken Token)
            {
                Records.Change(Run.Program, Stored => Apply(Run, Stored, Kind, false, false));
                return Task.CompletedTask;
            }
        }

        private sealed class PendingJob : HostJob
        {
            private readonly Launch Run;
            private readonly Conflict Kind;

            internal PendingJob(Launch Run, Conflict Kind)
            {
                this.Run = Run;
                this.Kind = Kind;
            }

            internal override Task RunAsync(CancellationToken Token)
            {
                Records.Change(Run.Program, Stored => Kind != Conflict.None ? MarkPending(Run, Stored, Kind) : ClearPending(Run, Stored));
                return Task.CompletedTask;
            }
        }

        private static PickRecord? MarkPending(Launch Run, PickRecord? Stored, Conflict Kind)
        {
            if (Volatile.Read(ref Run.Ended) != 0 || (Kind == Conflict.WindowsWrong && Volatile.Read(ref Run.WarpDevice) != 0) ||
                (Kind == Conflict.DxvkWrong && Volatile.Read(ref Run.MarkerFaultPassed) != 0))
                return null;

            PickRecord Record = Stored is PickRecord Found && SameImage(Run, Found) ? Found : Run.Program;
            Record.Pending = Kind;
            Record.Owner = Run.OwnerId;
            Record.OwnerStart = Run.OwnerStart;
            return Record;
        }

        private static PickRecord? ClearPending(Launch Run, PickRecord? Stored)
        {
            if (Stored is not PickRecord Found || !SameImage(Run, Found) || Found.Pending == Conflict.None || !Run.Owns(Found))
                return null;

            return WithoutPending(Found);
        }

        private static PickRecord WithoutPending(PickRecord Record)
        {
            Record.Pending = Conflict.None;
            Record.Owner = 0;
            Record.OwnerStart = 0;
            return Record;
        }

        private static PickRecord? Apply(Launch Run, PickRecord? Stored, Conflict Kind, bool LeftBehind, bool Proven)
        {
            PickRecord Record = Stored is PickRecord Found && SameImage(Run, Found) ? Found : Run.Program;
            bool DropsPending = Record.Pending != Conflict.None && (LeftBehind || Run.Owns(Record));
            if (DropsPending)
                Record = WithoutPending(Record);

            if (Record.Mixed)
            {
                Utils.PrintHighlight("[*] Direct3D: this program needs both runtimes, so the next launch picks as if nothing were learned.");
                return DropsPending ? Record : null;
            }

            Pick Target = Kind == Conflict.DxvkWrong ? Pick.Windows : Pick.Dxvk;
            Record.Count = Record.Candidate == Target ? Record.Count + 1 : 1;
            Record.Candidate = Target;
            if (Proven || Record.Count >= ConfirmingLaunches)
            {
                Record.Pick = Target;
                Record.Candidate = Pick.None;
                Record.Count = 0;
                if (Kind == Conflict.DxvkWrong)
                    Record.DxvkWrong = true;
                else
                    Record.WindowsWrong = true;
            }

            string Next = Target == Pick.Windows ? "Windows" : "DXVK";
            Utils.PrintHighlight(Record.Mixed
                ? "[*] Direct3D: this program needs both runtimes; nothing more is learned for it."
                : Record.Candidate == Pick.None
                    ? $"[*] Direct3D: the next launch picks {Next}."
                    : $"[*] Direct3D: {Next} is a candidate for the next launch ({Record.Count} of {ConfirmingLaunches}).");
            return Record;
        }

        private static PickRecord? Clear(Launch Run, PickRecord? Stored)
        {
            if (Stored is not PickRecord Found || !SameImage(Run, Found))
                return null;

            bool OwnPending = Found.Pending != Conflict.None && Run.Owns(Found);
            if (Found.Candidate == Pick.None && !OwnPending)
                return null;

            Found.Candidate = Pick.None;
            Found.Count = 0;
            return OwnPending ? WithoutPending(Found) : Found;
        }

        private static bool TryGetLearned(Launch Run, out bool UseWindows)
        {
            UseWindows = false;
            if (!Run.Recordable || !Records.TryGet(Run.Program, out PickRecord Stored) || !SameImage(Run, Stored))
                return false;

            if (Stored.Pending != Conflict.None && !OwnerAlive(Stored))
            {
                PickRecord? After = Stored;
                Records.Change(Run.Program, Now =>
                {
                    After = Now;
                    if (Now is not PickRecord Found || !SameImage(Run, Found) || Found.Pending == Conflict.None || OwnerAlive(Found))
                        return null;

                    PickRecord? Promoted = Apply(Run, Found, Found.Pending, true, Found.Pending == Conflict.DxvkWrong);
                    if (Promoted != null)
                        After = Promoted;
                    return Promoted;
                });

                if (After is not PickRecord Final || !SameImage(Run, Final))
                    return false;
                Stored = Final;
            }

            Run.HadCandidate = Stored.Candidate != Pick.None;
            if (Stored.Mixed || Stored.Pick == Pick.None)
                return false;

            UseWindows = Stored.Pick == Pick.Windows;
            return true;
        }

        private static bool OwnerAlive(PickRecord Record)
        {
            if (Record.Owner <= 0)
                return false;

            try
            {
                using Process Owner = Process.GetProcessById(Record.Owner);
                return StartTicks(Owner) == Record.OwnerStart;
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            catch (Exception Error) when (Error is Win32Exception or NotSupportedException)
            {
                Utils.LogError($"[-] Direct3D: cannot tell whether process {Record.Owner} still runs, so its pending conflict waits: {Error.Message}");
                return true;
            }
        }

        private static long StartTicks(Process Target) => Target.StartTime.ToUniversalTime().Ticks;

        private static bool SameImage(Launch Run, PickRecord Stored) =>
            Stored.Machine == Run.Program.Machine && Stored.Stamp == Run.Program.Stamp && Stored.ImageSize == Run.Program.ImageSize;

        private static bool SameProgram(PickRecord Left, PickRecord Right) =>
            string.Equals(Left.Path, Right.Path, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

        private static bool IsMarker(string Name)
        {
            foreach (string Marker in Markers)
            {
                if (string.Equals(Name, Marker, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        // One path hosts unrelated programs there, such as dllhost and rundll32.
        private static bool IsSystemImage(string GuestPath) =>
            GeneralHelper.IO.IsSystemDirectory(GeneralHelper.IO.GetWindowsDirectoryName(GuestPath ?? string.Empty));

        private static bool ReadRecord(JsonElement Item, out PickRecord Record)
        {
            Record = default;
            if (!Item.TryGetProperty("path", out JsonElement Path) || Path.ValueKind != JsonValueKind.String ||
                !TryGetNumber(Item, "machine", out uint Machine) || Machine > ushort.MaxValue ||
                !TryGetNumber(Item, "stamp", out uint Stamp) || !TryGetNumber(Item, "size", out uint ImageSize) ||
                !TryGetNumber(Item, "pick", out uint PickValue) || PickValue > (uint)Pick.Windows ||
                !TryGetNumber(Item, "candidate", out uint Candidate) || Candidate > (uint)Pick.Windows ||
                !TryGetNumber(Item, "count", out uint Count) || Count > ConfirmingLaunches ||
                !TryGetBool(Item, "dxvkWrong", out bool DxvkWrong) || !TryGetBool(Item, "windowsWrong", out bool WindowsWrong) ||
                !TryGetNumber(Item, "pending", out uint Pending) || Pending > (uint)Conflict.WindowsWrong ||
                !TryGetNumber(Item, "owner", out uint Owner) || Owner > int.MaxValue ||
                !Item.TryGetProperty("ownerStart", out JsonElement Start) || Start.ValueKind != JsonValueKind.Number || !Start.TryGetInt64(out long OwnerStart))
                return false;

            Record = new PickRecord
            {
                Path = Path.GetString(),
                Machine = (ushort)Machine,
                Stamp = Stamp,
                ImageSize = ImageSize,
                Pick = (Pick)PickValue,
                Candidate = (Pick)Candidate,
                Count = (int)Count,
                DxvkWrong = DxvkWrong,
                WindowsWrong = WindowsWrong,
                Pending = (Conflict)Pending,
                Owner = (int)Owner,
                OwnerStart = OwnerStart,
            };

            // A file of an older build has no such fields.
            if (TryGetNumber(Item, "direct3D12", out uint Need) && Need <= (uint)Direct3D12Need.Useless && TryGetNumber(Item, "direct3D12Count", out uint Launches) && Launches < ConfirmingLaunches)
                (Record.Direct3D12, Record.Direct3D12Count) = ((Direct3D12Need)Need, (int)Launches);
            return true;
        }

        private static bool TryGetNumber(JsonElement Item, string Name, out uint Value)
        {
            Value = 0;
            return Item.TryGetProperty(Name, out JsonElement Element) && Element.ValueKind == JsonValueKind.Number && Element.TryGetUInt32(out Value);
        }

        private static bool TryGetBool(JsonElement Item, string Name, out bool Value)
        {
            Value = false;
            if (!Item.TryGetProperty(Name, out JsonElement Element) || (Element.ValueKind != JsonValueKind.True && Element.ValueKind != JsonValueKind.False))
                return false;

            Value = Element.GetBoolean();
            return true;
        }

        private static void WriteRecord(Utf8JsonWriter Writer, PickRecord Item)
        {
            Writer.WriteString("path", Item.Path);
            Writer.WriteNumber("machine", Item.Machine);
            Writer.WriteNumber("stamp", Item.Stamp);
            Writer.WriteNumber("size", Item.ImageSize);
            Writer.WriteNumber("pick", (byte)Item.Pick);
            Writer.WriteNumber("candidate", (byte)Item.Candidate);
            Writer.WriteNumber("count", Item.Count);
            Writer.WriteBoolean("dxvkWrong", Item.DxvkWrong);
            Writer.WriteBoolean("windowsWrong", Item.WindowsWrong);
            Writer.WriteNumber("pending", (byte)Item.Pending);
            Writer.WriteNumber("owner", Item.Owner);
            Writer.WriteNumber("ownerStart", Item.OwnerStart);
            Writer.WriteNumber("direct3D12", (byte)Item.Direct3D12);
            Writer.WriteNumber("direct3D12Count", Item.Direct3D12Count);
        }

        private static bool DecideAtFirstLoad(Launch Run)
        {
            Volatile.Write(ref Run.DecidedBy, (int)Source.FirstLoad);
            return Volatile.Read(ref Run.MarkerMapped) != 0;
        }

        private static void Decide(Launch Run, GeneralHelper.IO.SystemCopyChoice Choice, bool UseSystem, Source By, string Reason)
        {
            Volatile.Write(ref Run.DecidedBy, (int)By);
            if (Choice.TryDecide(UseSystem))
                Report(UseSystem, Reason);
        }

        private static void Report(bool UseSystem, string Reason) =>
            Utils.PrintHighlight($"[*] Direct3D: {(UseSystem ? "Windows" : "DXVK")} ({Reason})");

        private static void Report12(bool On, string Reason) => Utils.PrintHighlight($"[*] Direct3D 12: {(On ? "VKD3D" : "off")} ({Reason})");

        // A name with a Windows copy and no copy of the set would mix the two runtimes in one process.
        private static string FindMissingFile(RuntimeSet Set, HashSet<string> Names, bool Wow64)
        {
            if (!RuntimeSetImporter.HasVersion(AppContext.BaseDirectory, Set))
                return Set.VersionFile;

            string Folder = Wow64 ? @"C:\Windows\SysWOW64\" : @"C:\Windows\System32\";
            foreach (string Name in Names)
            {
                string WinPath = Folder + Name;
                if (GeneralHelper.IO.VirtualCopyExists(WinPath))
                    continue;

                if (GeneralHelper.IO.SystemCopyExists(WinPath))
                    return Name;
            }

            return null;
        }

        // DXVK's dxgi loads vulkan-1.dll by name, and a Khronos loader found there calls back into dxgi under its lock.
        private static bool HasOwnVulkanLoader(string ImageGuestPath)
        {
            string Folder = GeneralHelper.IO.GetWindowsDirectoryName(ImageGuestPath ?? string.Empty);
            if (string.IsNullOrEmpty(Folder) || GeneralHelper.IO.IsSystemDirectory(Folder))
                return false;

            string HostPath = GeneralHelper.IO.ResolveHostPath(Folder.TrimEnd('\\') + "\\vulkan-1.dll", BinaryHelpers.BinaryFormat.PE);
            return HostPath != null && GeneralHelper.IO.HostPathExists(HostPath);
        }

        // System DLLs are not walked: several delay-load d2d1 or dcomp for work that is not drawing.
        private static bool TryFindImportedMarker(string ImageHostPath, string ImageGuestPath, out string Marker)
        {
            Marker = null;
            string Folder = GeneralHelper.IO.GetWindowsDirectoryName(ImageGuestPath);
            if (string.IsNullOrEmpty(Folder))
                return false;

            List<string> Roots = new();
            if (!BinaryFile.TryReadImportNames(ImageHostPath, Roots))
                return false;
            BinaryFile.TryReadDelayImportNames(ImageHostPath, Roots);

            bool WalkFolder = !GeneralHelper.IO.IsSystemDirectory(Folder);
            HashSet<string> Seen = new(StringComparer.OrdinalIgnoreCase);
            BinaryFile.WalkImportClosure(Roots,
                (string Name, out string HostPath) =>
                {
                    HostPath = null;
                    if (!WalkFolder || Name.AsSpan().IndexOfAny("\\/:\0") >= 0)
                        return false;
                    HostPath = GeneralHelper.IO.ResolveHostPath(Folder.TrimEnd('\\') + "\\" + Name, BinaryHelpers.BinaryFormat.PE);
                    return HostPath != null && GeneralHelper.IO.HostPathExists(HostPath);
                },
                null, Seen, new List<string>(), MemoryBudget.ImportWalkImages);

            foreach (string Name in Markers)
            {
                if (Seen.Contains(Name))
                {
                    Marker = Name;
                    return true;
                }
            }

            return false;
        }
    }
}
