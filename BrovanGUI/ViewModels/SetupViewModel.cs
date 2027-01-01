using System.Text.Json;
using BrovanGUI.Models;

namespace BrovanGUI.ViewModels
{
    public sealed class SetupViewModel : ObservableObject
    {
        private readonly MainViewModel Owner;
        private SetupState State = new SetupState();
        private string? HypervisorProblemValue;
        private bool Busy;
        private string? CopyProblem;
        private string? FilesProblem;
        private bool Copying;
        private string? AskedExecutable;
        private Direct3DState? Direct3D;

        public SetupViewModel(MainViewModel Owner)
        {
            this.Owner = Owner;
            HypervisorProblemValue = BrovanHost.HypervisorProblem();

            BrowseBrovanCommand = new AsyncCommand(BrowseBrovan, Owner.ReportError);
            RefreshCommand = new RelayCommand(Reprobe);
            InstallFromIsoCommand = new AsyncCommand(InstallSystemFilesAsync, Owner.ReportError, () => CanInstallWindows);
            InstallRuntimesCommand = new AsyncCommand(() => Run("Installing the Visual C++ runtimes", "--install-runtimes"), Owner.ReportError, () => CanInstallWindows);
            Dxvk = new RuntimeSetRow(Owner, this, "dxvk", "DXVK", () => State.DxvkVersion, () => null,
                () => "Not installed. Most Windows games draw with Direct3D and need it.", StatusKind.Warn);
            Vkd3d = new RuntimeSetRow(Owner, this, "vkd3d", "VKD3D", () => State.Vkd3dVersion, () => Direct3D?.Problem,
                () => Dxvk.Installed ? "Need VKD3D, about 6 MB from its releases on GitHub" : "Need VKD3D and DXVK, about 24 MB from their releases on GitHub", StatusKind.None);
            CopyRegistryCommand = new AsyncCommand(CopyRegistry, Owner.ReportError, () => CanRunTool && HostIsWindows);
            OpenFolderCommand = new RelayCommand(() =>
            {
                if (State.Directory != null)
                    BrovanHost.OpenExternal(State.Directory);
            });
            OpenLogCommand = new RelayCommand(() =>
            {
                if (State.Directory != null)
                    BrovanHost.OpenExternal(Path.Combine(State.Directory, "logs"));
            });
        }

        public AsyncCommand BrowseBrovanCommand { get; }
        public RelayCommand RefreshCommand { get; }
        public AsyncCommand InstallFromIsoCommand { get; }
        public AsyncCommand InstallRuntimesCommand { get; }
        public RuntimeSetRow Dxvk { get; }
        public RuntimeSetRow Vkd3d { get; }
        public AsyncCommand CopyRegistryCommand { get; }
        public RelayCommand OpenFolderCommand { get; }
        public RelayCommand OpenLogCommand { get; }

        public bool HostIsWindows => State.HostIsWindows;
        public bool HostIsLinux => !State.HostIsWindows;
        public bool BrovanFound => State.Executable != null;
        public string BrovanPath => State.Executable ?? "Not found. Put BrovanGUI next to " + BrovanHost.ExecutableName + " or locate it here.";
        public StatusKind BrovanStatus => BrovanFound ? StatusKind.Good : StatusKind.Bad;
        public string BrovanShortPath => State.Executable != null ? BrovanHost.ShortPath(State.Executable) : BrovanPath;

        public bool NeedsSystemFiles => HostIsLinux && !State.SystemFiles;
        public bool SystemFilesReady => State.SystemFiles;
        public bool RuntimesReady => State.Runtimes;
        public bool RegistryReady => State.Registry;
        public bool IsInitialized => BrovanFound && (HostIsWindows ? State.Registry : State.SystemFiles);

        public StatusKind SystemFilesStatus => State.SystemFiles ? StatusKind.Good : StatusKind.Bad;
        public string SystemFilesDescription => FilesProblem ?? (State.SystemFiles
            ? "Installed."
            : "Not installed. Windows programs need the real Windows libraries, NLS tables and registry hives.");

        public StatusKind RuntimesStatus => State.Runtimes ? StatusKind.Good : StatusKind.Warn;
        public string RuntimesDescription => State.Runtimes
            ? "Installed."
            : "Not installed. Most Windows programs are built against them.";

        public StatusKind RegistryStatus => State.Registry ? StatusKind.Good : StatusKind.Warn;
        public string RegistryDescription => State.Registry
            ? "Copied from this PC"
            : "Programs read settings from a private copy of this PC's registry. Windows asks for administrator approval once.";

        public bool HypervisorAvailable => HypervisorProblemValue == null;
        public string HypervisorName => BrovanHost.HypervisorName;
        public StatusKind HypervisorStatus => HypervisorAvailable ? StatusKind.Good : StatusKind.Warn;
        public string HypervisorDescription => HypervisorAvailable
            ? HypervisorName + " is on \u00b7 Programs run at near native speed"
            : "Not available, so programs run on Unicorn, the slower software backend. " + HypervisorProblemValue;

        public string HypervisorProblem => HypervisorProblemValue ?? string.Empty;

        public bool LogExists => State.Directory != null && Directory.Exists(Path.Combine(State.Directory, "logs"));

        public bool LicenseAccepted
        {
            get => Owner.Library.LicenseAccepted;
            set
            {
                if (Owner.Library.LicenseAccepted == value)
                    return;

                Owner.Library.LicenseAccepted = value;
                Owner.Save();
                Raise();
                RefreshCommands();
            }
        }

        public bool IsBusy
        {
            get => Busy;
            set
            {
                if (Set(ref Busy, value))
                    RefreshCommands();
            }
        }

        public string? CopyRegistryProblem
        {
            get => CopyProblem;
            private set => Set(ref CopyProblem, value);
        }

        public string? SystemFilesProblem
        {
            get => FilesProblem;
            private set
            {
                if (Set(ref FilesProblem, value))
                    Raise(nameof(SystemFilesDescription));
            }
        }

        public bool CopyingRegistry
        {
            get => Copying;
            private set => Set(ref Copying, value);
        }

        private WorkProgress? WorkValue;

        public WorkProgress? Work
        {
            get => WorkValue;
            private set => Set(ref WorkValue, value);
        }

        public bool CanRunTool => BrovanFound && !Busy && !Owner.ToolRunning;
        public bool CanInstallWindows => CanRunTool && LicenseAccepted;

        private void Reprobe()
        {
            bool Available = HypervisorAvailable;
            HypervisorProblemValue = BrovanHost.HypervisorProblem();
            Raise(nameof(HypervisorAvailable));
            Raise(nameof(HypervisorStatus));
            Raise(nameof(HypervisorDescription));
            Raise(nameof(HypervisorProblem));
            _ = Owner.FindBrovan();
            Refresh();

            // A choice row keeps the availability it was built with.
            if (HypervisorAvailable != Available)
                Owner.Rebuild();
        }

        public void Refresh()
        {
            State = BrovanHost.Inspect(Owner.BrovanExecutable);
            Raise(nameof(HostIsWindows));
            Raise(nameof(HostIsLinux));
            Raise(nameof(BrovanFound));
            Raise(nameof(BrovanPath));
            Raise(nameof(BrovanShortPath));
            Raise(nameof(BrovanStatus));
            Raise(nameof(SystemFilesStatus));
            Raise(nameof(SystemFilesDescription));
            Raise(nameof(RuntimesStatus));
            Raise(nameof(RuntimesDescription));
            Raise(nameof(RegistryStatus));
            Raise(nameof(RegistryDescription));
            Dxvk.Refresh();
            Vkd3d.Refresh();
            Raise(nameof(LogExists));
            Raise(nameof(SystemFilesReady));
            Raise(nameof(RuntimesReady));
            Raise(nameof(RegistryReady));
            Raise(nameof(IsInitialized));
            RefreshCommands();
        }

        public void RefreshCommands()
        {
            Raise(nameof(CanRunTool));
            Raise(nameof(CanInstallWindows));
            InstallFromIsoCommand.Refresh();
            InstallRuntimesCommand.Refresh();
            Dxvk.InstallCommand.Refresh();
            Vkd3d.InstallCommand.Refresh();
            CopyRegistryCommand.Refresh();
        }

        private async Task BrowseBrovan()
        {
            string? Picked = await Owner.Dialogs.PickFileAsync("Locate the Brovan emulator", "Brovan", BrovanHost.ExecutableName);
            if (Picked != null)
                await Owner.SetBrovanPath(Picked);
        }

        public async Task<bool> InstallSystemFilesAsync()
        {
            if (!CanInstallWindows)
                return false;

            string? Picked;
            IsBusy = true;
            try
            {
                Picked = await Owner.Dialogs.PickFileAsync("Choose a Windows 11 ISO", "Windows images", "*.iso", "*.wim", "*.esd");
            }
            finally
            {
                IsBusy = false;
            }

            if (Picked == null)
                return false;

            SystemFilesProblem = null;
            int Code = await Run("Installing the Windows system files from " + Path.GetFileName(Picked), "--install-windows", "--windows-iso", Picked);
            if (Code != 0)
                SystemFilesProblem = LastError() is string Reason ? "The import failed. " + Reason : "The import stopped before it was finished. Choose the ISO again.";

            return Code == 0 && State.SystemFiles;
        }

        private string? LastError()
        {
            const string ImportFailed = "Windows system file import failed: ";
            Owner.Output.Flush();
            for (int i = Owner.Output.Lines.Count - 1; i >= 0; i--)
            {
                string Line = Owner.Output.Lines[i];
                if (Line.StartsWith("> ", StringComparison.Ordinal))
                    return null;

                if (!Line.StartsWith("[-] ", StringComparison.Ordinal) || Line.StartsWith("[-] Failed with code ", StringComparison.Ordinal))
                    continue;

                string Reason = Line.Substring(4);
                return Reason.StartsWith(ImportFailed, StringComparison.Ordinal) ? Reason.Substring(ImportFailed.Length) : Reason;
            }

            return null;
        }

        private async Task CopyRegistry()
        {
            if (State.Executable == null || State.Directory == null)
                return;

            string Folder = Path.Combine(State.Directory, "WinReg");
            Owner.Output.WriteLine("[*] Copying the registry hives of this Windows installation into " + Folder + ".");
            CopyRegistryProblem = null;
            CopyingRegistry = true;
            IsBusy = true;
            int? Code;
            try
            {
                Code = await BrovanHost.RunElevatedAsync(State.Executable, new[] { "--dump-reg", "--regdir", Folder });
            }
            finally
            {
                IsBusy = false;
                CopyingRegistry = false;
                Refresh();
            }

            if (Code == null)
                CopyRegistryProblem = "Administrator approval was declined, so nothing was copied. Choose Yes when Windows asks.";
            else if (Code != 0 || !State.Registry)
                CopyRegistryProblem = "The registry could not be copied (code " + Code + ").";

            Owner.Output.WriteLine(CopyRegistryProblem == null ? "[+] Done." : "[-] " + CopyRegistryProblem);
        }

        // The answer needs a Vulkan device, so it is asked for once and only when the page shows.
        public async Task AskGraphicsCard()
        {
            if (State.Executable is not string Executable || Executable == AskedExecutable)
                return;

            AskedExecutable = Executable;
            Direct3DState? Answer = null;
            try
            {
                Answer = JsonSerializer.Deserialize(await BrovanHost.QueryAsync(Executable, "--direct3d-state"), LibraryJsonContext.Default.Direct3DState);
            }
            catch (Exception Error)
            {
                Owner.Output.WriteLine("[-] Brovan could not ask the graphics card. " + Error.Message);
            }

            if (Executable != AskedExecutable)
                return;

            Direct3D = Answer;
            Vkd3d.Refresh();
        }

        internal async Task<string?> InstallSet(string Title, string Key)
        {
            IsBusy = true;
            try
            {
                int Code = await Owner.RunTool("Installing " + Title, new[] { "--install-graphics=" + Key }, ShowOutput: false);
                if (Code == 0)
                    Dxvk.ForgetFailure();
                return Code == 0 ? null : LastError() ?? "The download stopped before it was finished.";
            }
            finally
            {
                IsBusy = false;
                Refresh();
            }
        }

        private async Task<int> Run(string Title, params string[] Arguments)
        {
            IsBusy = true;
            WorkProgress Current = new WorkProgress(Title);
            void Follow()
            {
                if (Owner.Output.Lines.Count != 0)
                    Current.Read(Owner.Output.Lines[Owner.Output.Lines.Count - 1]);
            }

            Work = Current;
            Owner.Output.Lines.Changed += Follow;
            try
            {
                return await Owner.RunTool(Title, Arguments);
            }
            finally
            {
                Owner.Output.Lines.Changed -= Follow;
                Work = null;
                IsBusy = false;
                Refresh();
            }
        }
    }

    public sealed class RuntimeSetRow : ObservableObject
    {
        private const string Downloading = "[*] Downloading ";
        private readonly MainViewModel Owner;
        private readonly SetupViewModel Setup;
        private readonly string Key;
        private readonly string Title;
        private readonly Func<string?> Read;
        private readonly Func<string?> ReadWeakness;
        private readonly Func<string> MissingText;
        private readonly StatusKind MissingStatus;
        private string? Failure;
        private string? Step;

        public RuntimeSetRow(MainViewModel Owner, SetupViewModel Setup, string Key, string Title, Func<string?> Read, Func<string?> ReadWeakness, Func<string> MissingText, StatusKind MissingStatus)
        {
            this.Owner = Owner;
            this.Setup = Setup;
            this.Key = Key;
            this.Title = Title;
            this.Read = Read;
            this.ReadWeakness = ReadWeakness;
            this.MissingText = MissingText;
            this.MissingStatus = MissingStatus;
            InstallCommand = new AsyncCommand(Install, Owner.ReportError, () => Setup.CanRunTool);
        }

        public AsyncCommand InstallCommand { get; }
        public bool Installed => Read() != null;
        public bool Installing => Step != null;
        public string? InstalledText => Read() is string Version ? Title + " " + Version + " installed" : null;
        public string InstallText => "Install " + Title;
        public bool OffersInstall => !Installed && ReadWeakness() == null;
        public string QuietText => Installed ? "Reinstall latest" : "Install anyway";
        public string QuietTip => "Download the newest " + Title + " release from GitHub";

        public StatusKind Status => Installing ? StatusKind.None
            : Failure != null || ReadWeakness() != null ? StatusKind.Warn
            : Installed ? StatusKind.Good : MissingStatus;

        public string? Message => Step ?? Failure;

        public string Description => Message ?? (InstalledText, ReadWeakness()) switch
        {
            (string Now, string Weakness) => Now + " \u00b7 " + Weakness,
            (string Now, null) => Now,
            (null, string Weakness) => Weakness + " \u00b7 Many can use Direct3D 11 instead",
            _ => MissingText(),
        };

        public void Refresh() => Raise(null);

        public void ForgetFailure()
        {
            Failure = null;
            Refresh();
        }

        private async Task Install()
        {
            void Follow()
            {
                if (Owner.Output.Lines.Count == 0)
                    return;

                string Line = Owner.Output.Lines[Owner.Output.Lines.Count - 1];
                if (!Line.StartsWith(Downloading, StringComparison.Ordinal))
                    return;

                Step = "Downloading " + Line.Substring(Downloading.Length).Replace(": ", " \u00b7 ");
                Refresh();
            }

            Failure = null;
            Step = "Asking GitHub for the newest " + Title;
            Refresh();
            Owner.Output.Lines.Changed += Follow;
            try
            {
                Failure = await Setup.InstallSet(Title, Key);
            }
            finally
            {
                Owner.Output.Lines.Changed -= Follow;
                Step = null;
                Refresh();
            }
        }
    }

    public sealed class WorkProgress : ObservableObject
    {
        private const string Marker = "[*] ";
        private string DetailValue = "This can take a few minutes. You can keep using your computer.";
        private double PartValue;

        public WorkProgress(string Title)
        {
            this.Title = Title;
        }

        public string Title { get; }

        public string Detail
        {
            get => DetailValue;
            private set => Set(ref DetailValue, value);
        }

        public double Part
        {
            get => PartValue;
            private set
            {
                if (Set(ref PartValue, value))
                    Raise(nameof(PartUnknown));
            }
        }

        public bool PartUnknown => PartValue == 0;

        // The importer writes "[*] 250 of 3421 files, 96 MB."
        public void Read(string Line)
        {
            if (!Line.StartsWith(Marker, StringComparison.Ordinal))
                return;

            string[] Words = Line.Substring(Marker.Length).Split(' ', 5);
            if (Words.Length < 4 || Words[1] != "of" || !Words[3].StartsWith("files", StringComparison.Ordinal)
                || !int.TryParse(Words[0], out int Done) || !int.TryParse(Words[2], out int Total) || Done <= 0 || Total < Done)
                return;

            Part = (double)Done / Total;
            Detail = Line.Substring(Marker.Length);
        }
    }

    public sealed class OnboardingViewModel : ObservableObject
    {
        private const int RequiredSteps = 2;

        public OnboardingViewModel(MainViewModel Owner)
        {
            Setup = Owner.Setup;
            FinishCommand = new RelayCommand(() => Owner.CurrentPageKind = Owner.BrovanExecutable == null ? PageKind.Setup : PageKind.Library);
            AddProgramCommand = new RelayCommand(() =>
            {
                FinishCommand.Execute(null);
                Owner.AddProfileCommand.Execute(null);
            }, () => Setup.BrovanFound);
            Setup.PropertyChanged += (_, _) =>
            {
                Raise(null);
                AddProgramCommand.Refresh();
            };
            Setup.Dxvk.PropertyChanged += (_, _) => Raise(null);
        }

        public SetupViewModel Setup { get; }
        public RelayCommand FinishCommand { get; }
        public RelayCommand AddProgramCommand { get; }

        public bool FilesReady => Setup.HostIsWindows ? Setup.RegistryReady : Setup.SystemFilesReady;

        public int RequiredDone => (Setup.BrovanFound ? 1 : 0) + (FilesReady ? 1 : 0);
        public bool EmulatorCurrent => !Setup.BrovanFound;
        public bool FilesCurrent => Setup.BrovanFound && !FilesReady;
        public bool DxvkActionable => Setup.BrovanFound && !Setup.Dxvk.Installed && !Setup.Dxvk.Installing;
        public bool CopyActionable => FilesCurrent && !Setup.CopyingRegistry;
        public bool RuntimesActionable => Setup.BrovanFound && Setup.LicenseAccepted && !Setup.RuntimesReady;
        public bool RuntimesWaiting => !Setup.RuntimesReady && !RuntimesActionable;
        public string RuntimesWaitText => Setup.BrovanFound ? "Needs the license in step 2" : "After step 1";
        public string? BusyTip => Setup.IsBusy ? "Available when the current task finishes." : null;

        public string Title => Setup.IsInitialized ? "You're all set" : "Welcome to Brovan";

        public string Lead => Setup.IsInitialized
            ? "Add a program to start. You can revisit these steps any time under Setup."
            : "Brovan runs Windows and Linux programs on this computer. Finish the steps below, then add your first program.";

        public bool RegistryFailed => Setup.CopyRegistryProblem != null && !Setup.RegistryReady;

        private bool ExtrasDone => Setup.HypervisorAvailable && Setup.Dxvk.Installed && (Setup.HostIsWindows || Setup.RuntimesReady);

        public string ReadySummary => RequiredDone == RequiredSteps
            ? "Ready to go"
            : RequiredSteps - RequiredDone == 1 ? "1 step left" : (RequiredSteps - RequiredDone) + " steps left";

        public string ReadyHint
        {
            get
            {
                if (!Setup.BrovanFound)
                    return "Next: find " + BrovanHost.ExecutableName + ".";

                if (Setup.CopyingRegistry)
                    return "Working on the Windows registry\u2026";

                if (RegistryFailed)
                    return "Next: approve the registry copy.";

                if (!FilesReady)
                    return Setup.HostIsWindows ? "Next: copy the Windows registry." : "Next: install the Windows system files.";

                return ExtrasDone ? string.Empty : "What is left below is optional.";
            }
        }

        public string EmulatorText => Setup.BrovanFound
            ? FoundText(Setup.BrovanPath)
            : BrovanHost.ExecutableName + " isn't next to this app. Browse to it.";

        public string RegistryText => Setup.RegistryReady
            ? "Copied"
            : Setup.CopyingRegistry ? "Approve the Windows prompt to start. Copying takes a few seconds after you approve it."
            : Setup.CopyRegistryProblem ?? "Programs read settings from a private copy of this PC's registry. Windows asks for administrator approval once.";

        public bool SystemFilesFailed => Setup.SystemFilesProblem != null && !Setup.SystemFilesReady;

        public string SystemFilesText => Setup.SystemFilesReady
            ? "Installed"
            : Setup.SystemFilesProblem ?? "Windows programs need the real Windows libraries. Brovan takes only the files it needs from a Windows 11 ISO you supply.";

        public string RuntimesText => Setup.RuntimesReady
            ? "Installed"
            : "Many Windows programs need these to start.";

        public string SpeedText => Setup.HypervisorAvailable
            ? Setup.HypervisorName + " is on"
            : Setup.HypervisorProblem + " Programs still run, only slower.";

        public string DxvkText => Setup.Dxvk.Message ?? Setup.Dxvk.InstalledText ?? "Runs most Direct3D games through Vulkan. Downloads from the DXVK releases on GitHub.";

        private static string FoundText(string Executable)
        {
            string Folder = Path.GetDirectoryName(Executable) ?? Executable;
            if (Path.TrimEndingDirectorySeparator(Folder) == Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory))
                return "Found next to this app.";

            return "Found in " + BrovanHost.ShortPath(Folder);
        }
    }
}
