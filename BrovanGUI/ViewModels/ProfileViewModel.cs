using System.Globalization;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using BrovanGUI.Models;
using Brovan.Core.Helpers;

namespace BrovanGUI.ViewModels
{
    public sealed class ProfileViewModel : ObservableObject
    {
        private static readonly ArtShelf Covers = new ArtShelf(160, 384, true);
        private static readonly ArtShelf Heroes = new ArtShelf(3, 1400, false);

        private readonly MainViewModel Owner;
        private readonly LazyArt HeroArtwork;
        private bool FileMissing;
        private int FileCheck;
        private Bitmap? IconValue;
        private Color TintValue = NoTint;
        private bool Current;
        private bool SettingsShown;
        private bool Running;
        private int? LastExit;
        private bool LinuxProgram;
        private List<CategoryViewModel> CategoryList = new List<CategoryViewModel>();
        private string BackendWarningValue = string.Empty;

        public ProfileViewModel(Profile Model, MainViewModel Owner)
        {
            this.Model = Model;
            this.Owner = Owner;
            FileMissing = Model.Executable.Length == 0;
            Cover = new LazyArt(Covers);
            HeroArtwork = new LazyArt(Heroes);
            HeroArtwork.Changed += RaiseHero;

            OpenCommand = new RelayCommand(() =>
            {
                Owner.Home.Opened = this;
                Owner.SelectedProfile = this;
            });
            ShowOverviewCommand = new RelayCommand(() => ShowingSettings = false);
            ShowSettingsCommand = new RelayCommand(() => ShowingSettings = true);
            ChooseCoverCommand = new AsyncCommand(ChooseCover, Owner.ReportError);
            ClearCoverCommand = new RelayCommand(() => SetOwnCover(null));
            LaunchCommand = new AsyncCommand(() => Owner.Launch(this), Owner.ReportError, () => !ExecutableMissing && StoreBlock == null);
            UpdateCommand = new AsyncCommand(() => Owner.Downloads.Update(this), Owner.ReportError);
            RepairCommand = new AsyncCommand(() => Owner.Downloads.Repair(this), Owner.ReportError);
            StopCommand = new RelayCommand(() => Owner.Stop(this));
            ShowOutputCommand = new RelayCommand(() => Owner.Output.IsOpen = true);
            ToggleRunsCommand = new RelayCommand(() =>
            {
                ShowingAllRuns = !ShowingAllRuns;
                Raise(nameof(RunsToggleText));
                Raise(nameof(RecentRuns));
            });
            Owner.Output.PropertyChanged += OutputChanged;
            RemoveCommand = new RelayCommand(() => Owner.Remove(this));
            UninstallCommand = new RelayCommand(() =>
            {
                if (IsStoreGame)
                    _ = Owner.UninstallStoreGame(this);
                else
                    Owner.Uninstall(this);
            });
            BrowseExecutableCommand = new AsyncCommand(BrowseExecutable, Owner.ReportError);
            BrowseWorkingDirectoryCommand = new AsyncCommand(BrowseWorkingDirectory, Owner.ReportError);
            OpenFolderCommand = new RelayCommand(() =>
            {
                string? Directory = Path.GetDirectoryName(Executable);
                if (Directory != null && System.IO.Directory.Exists(Directory))
                    BrovanHost.OpenExternal(Directory);
            });

            LoadIcon();
        }

        private static readonly Color NoTint = Color.FromRgb(0x7C, 0x7C, 0x80);

        public Profile Model { get; }
        public RelayCommand OpenCommand { get; }
        public RelayCommand ShowOverviewCommand { get; }
        public RelayCommand ShowSettingsCommand { get; }
        public AsyncCommand ChooseCoverCommand { get; }
        public RelayCommand ClearCoverCommand { get; }
        public RelayCommand BackCommand => Owner.ShowLibraryCommand;
        public AsyncCommand LaunchCommand { get; }
        public RelayCommand StopCommand { get; }
        public RelayCommand RemoveCommand { get; }
        public RelayCommand UninstallCommand { get; }
        public bool IsInstalled => Model.Source == ProfileSource.Installed;
        public bool CanUninstall => IsInstalled && (Model.MsiUninstall || Model.UninstallExecutable != null);
        public bool CanLeave => IsStoreGame ? !Running && !IsStarting && !WillChange && (Download == null || Download.CanResume) : !IsInstalled || CanUninstall;
        public RelayCommand LeaveCommand => IsInstalled || IsStoreGame ? UninstallCommand : RemoveCommand;
        public string LeaveText => IsInstalled || IsStoreGame ? "Uninstall" : "Remove from library";
        public string LeaveVerb => IsInstalled || IsStoreGame ? "Uninstall" : Running ? "Stop and remove" : "Remove";
        public string LeaveQuestion => IsStoreGame ? "Uninstall " + Name + "? This deletes " + Model.Store!.Root + " with everything in it. It stays in your " + StoreTitle + " library."
            : IsInstalled ? "Uninstall " + Name + "? Its own uninstaller does it, inside Brovan."
            : Running ? "Stop " + Name + " and remove it from the library? What it has not saved is lost. Its files stay where they are."
            : "Remove " + Name + " from the library? Its files stay where they are.";
        public RelayCommand ShowOutputCommand { get; }
        public RelayCommand ToggleRunsCommand { get; }
        public AsyncCommand UpdateCommand { get; }
        public AsyncCommand RepairCommand { get; }

        private DownloadViewModel? DownloadValue;

        public DownloadViewModel? Download
        {
            get => DownloadValue;
            set
            {
                if (value == null && DownloadValue == null)
                    return;

                DownloadValue = value;
                WillChange = false;
                RaiseStore();
            }
        }

        public bool IsStarting { get; set; }

        private bool WillChange;

        public bool FilesChange
        {
            set
            {
                WillChange = value;
                RaiseStore();
            }
        }

        public bool IsStoreGame => Model.Store != null;
        public bool CanRepair => IsStoreGame && !Running && Download == null;
        public bool HasUpdate => Download == null && Model.Store is { Latest.Length: > 0 } Kept && !string.Equals(Kept.Latest, Kept.Build, StringComparison.OrdinalIgnoreCase);
        public bool HasStoreNotice => HasUpdate || Download != null;
        public bool HasDownload => Download != null;
        public string? SteamNote => Model.Store is { MayNeedSteam: true } ? StoreGameViewModel.NeedsSteam : null;
        public string StoreNotice => Download?.Detail ?? "A new version is ready. You can play until it is downloaded.";
        public string StoreTitle => Array.Find(StoreKind.All, Kind => Kind.Id == Model.Store?.Id)?.Title ?? string.Empty;
        public string? StoreBlock => WillChange ? Name + " cannot start now. Its files are about to change."
            : Download is { ChangesFiles: true } ? Name + " cannot start now. " + Download.Detail : null;

        public void StoreChanged()
        {
            RaiseStore();
            LoadArt();
        }

        private void RaiseStore()
        {
            foreach (string Changed in new[] { nameof(Download), nameof(HasDownload), nameof(HasUpdate), nameof(HasStoreNotice), nameof(StoreNotice), nameof(SteamNote), nameof(CanRepair), nameof(CanLeave) })
                Raise(Changed);
            RaiseStatus();
            LaunchCommand.Refresh();
        }
        public AsyncCommand BrowseExecutableCommand { get; }
        public AsyncCommand BrowseWorkingDirectoryCommand { get; }
        public RelayCommand OpenFolderCommand { get; }

        public string Id => Model.Id;

        public string Name
        {
            get => Model.Name;
            set
            {
                if (Model.Name == value)
                    return;

                Model.Name = value;
                Raise();
                Raise(nameof(Initial));
                Raise(nameof(LeaveQuestion));
                Owner.Save();
            }
        }

        public string Executable
        {
            get => Model.Executable;
            set
            {
                if (Model.Executable == value)
                    return;

                Model.Executable = value;
                Raise();
                Raise(nameof(LocationText));
                Raise(nameof(MissingText));
                Owner.Save();
                LoadIcon();
            }
        }

        public string Arguments
        {
            get => Model.Arguments;
            set
            {
                if (Model.Arguments == value)
                    return;

                Model.Arguments = value;
                Raise();
                Raise(nameof(ArgumentsText));
                Owner.Save();
            }
        }

        public string WorkingDirectory
        {
            get => Model.WorkingDirectory;
            set
            {
                if (Model.WorkingDirectory == value)
                    return;

                Model.WorkingDirectory = value;
                Raise();
                Owner.Save();
            }
        }

        public string Initial => InitialsOf(Name);

        internal static string InitialsOf(string Name)
        {
            string[] Words = Name.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            return Words.Length == 0 ? "?" : string.Concat(Words.Take(2).Select(Word => StringInfo.GetNextTextElement(Word).ToUpperInvariant()));
        }

        public bool ExecutableMissing => FileMissing;

        internal static bool IsMissing(string Path) => Path.Length == 0 || !File.Exists(Path);

        public void CheckFile() => FileSeen(BeginFileCheck(), IsMissing(Executable));

        // Checks run in the background, and only the newest one counts.
        internal int BeginFileCheck() => ++FileCheck;

        internal void FileSeen(int Check, bool Missing)
        {
            if (IsDiscarded || Check != FileCheck)
                return;

            if (FileMissing == Missing)
            {
                RaiseLast();
                return;
            }

            FileMissing = Missing;
            Raise(nameof(ExecutableMissing));
            RaiseStatus();
            LaunchCommand.Refresh();
            if (!Missing)
                LoadIcon();
        }

        // Avalonia render data keeps its own reference to every bitmap it draws.
        public Bitmap? Icon
        {
            get => IconValue;
            private set
            {
                Bitmap? Old = IconValue;
                if (!Set(ref IconValue, value))
                    return;

                Old?.Dispose();
            }
        }

        public Color Tint
        {
            get => TintValue;
            private set => Set(ref TintValue, value);
        }

        public LazyArt Cover { get; }
        public Bitmap? Hero => HeroArtwork.Value;
        public bool HasHero => HeroArtwork.Exists;

        private void RaiseHero()
        {
            Raise(nameof(Hero));
            Raise(nameof(HasHero));
        }

        public bool HasOwnCover => Model.Cover != null;

        public bool IsCurrent
        {
            get => Current;
            set => Set(ref Current, value);
        }

        public bool ShowingSettings
        {
            get => SettingsShown;
            set
            {
                if (Set(ref SettingsShown, value))
                    Raise(nameof(ShowingOverview));
            }
        }

        public bool ShowingOverview => !SettingsShown;

        public bool IsRunning
        {
            get => Running;
            set
            {
                if (!Set(ref Running, value))
                    return;

                RaiseStatus();
                if (value)
                {
                    Crash = null;
                    RunClock ??= new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => RunLengthPassed());
                    RunClock.Start();
                }
                else
                {
                    RunClock?.Stop();
                }
            }
        }

        private DispatcherTimer? RunClock;
        private string RunLength = string.Empty;

        // After a minute the shown length changes only once a minute, and a new list builds all its rows again.
        private void RunLengthPassed()
        {
            string Now = Model.LastLaunched is DateTime Started ? RunRow.Rough(DateTime.Now - Started) : string.Empty;
            if (Now == RunLength)
                return;

            RunLength = Now;
            Raise(nameof(RecentRuns));
        }

        public int? LastExitCode
        {
            get => LastExit;
            set
            {
                if (Set(ref LastExit, value))
                    RaiseStatus();
            }
        }

        private RunRecord? LastRun => Model.Runs.Count == 0 ? null : Model.Runs[0];
        public bool HasMark => Running || CanLocate || EndedBadly;
        public bool EndedBadly => !Running && !ExecutableMissing && LastRun is { Stopped: false } Run && Run.ExitCode != 0 && Run.Started == Model.LastLaunched;

        public string TileText
        {
            get
            {
                if (Running)
                    return "Running";

                if (Download is { ShortDetail.Length: > 0 })
                    return Download.ShortDetail;

                if (ExecutableMissing)
                    return IsInstalled && Executable.Length == 0 ? "No launch shortcut" : "File missing";

                return EndedBadly ? "Last run failed" : LastText;
            }
        }

        private string LastText => Model.LastLaunched is not DateTime Last ? "Never launched"
            : LastRun is RunRecord Run && Run.Started == Last ? RunRow.Day(Last) + ", " + RunRow.Rough(TimeSpan.FromSeconds(Run.Seconds)) : RunRow.Day(Last);

        public string LastSentence
        {
            get
            {
                if (Model.LastLaunched is not DateTime Last)
                    return IsInstalled && Executable.Length == 0 ? "Installed, but it has no shortcut to launch" : "Never launched";

                if (Running)
                    return "Running since " + Last.ToString("HH:mm");

                string Day = Last.Date == DateTime.Today || Last.Date == DateTime.Today.AddDays(-1) ? RunRow.Day(Last).ToLowerInvariant() : "on " + RunRow.Day(Last);
                if (EndedBadly)
                    return "The last run failed " + Day;

                return LastRun is RunRecord Run && Run.Started == Last ? "Ran for " + RunRow.Rough(TimeSpan.FromSeconds(Run.Seconds)) + " " + Day : "Last launched " + Day;
            }
        }

        public string RunningText => Running && Model.LastLaunched is DateTime Started ? "Since " + Started.ToString("HH:mm") : string.Empty;
        public string KindText => LinuxProgram ? "Linux program" : "Windows program";
        public string BackendText => Owner.BackendLabel(Model);
        public string LocationText => Executable.Length == 0 ? "None" : Path.GetDirectoryName(Executable) ?? Executable;
        public string ArgumentsText => Arguments.Length == 0 ? "None" : Arguments;

        public string ChangedText
        {
            get
            {
                int Changed = Categories.Sum(Category => Category.Rows.Count(Row => Row.IsOverridden));
                return Changed == 0 ? "Your defaults" : Changed + " changed";
            }
        }
        public bool LastRunFailed => !Running && !ExecutableMissing && LastExit is int Code && Code != 0;

        private const int KeptRuns = 20;
        private const int ShownRuns = 3;
        private const int AllRuns = 10;
        private bool ShowingAllRuns;

        public bool HasMoreRuns => Model.Runs.Count > ShownRuns;
        public string RunsToggleText => ShowingAllRuns ? "Show less" : "Show " + (Math.Min(Model.Runs.Count, AllRuns) - ShownRuns) + " more";

        public string? SidebarTip
        {
            get
            {
                if (Running && Model.LastLaunched is DateTime Started)
                    return "Running since " + Started.ToString("HH:mm");

                if (CanLocate)
                    return "The program file is missing";

                return EndedBadly
                    ? RunRow.Capital(ExitText.Of(Model.Runs[0].ExitCode)) + " at " + Model.Runs[0].Started.AddSeconds(Model.Runs[0].Seconds).ToString("HH:mm")
                    : null;
            }
        }

        public bool HasRuns => Model.Runs.Count != 0 || Running;

        public List<RunRow> RecentRuns
        {
            get
            {
                List<RunRow> Rows = new List<RunRow>();
                RelayCommand? Output = Owner.Output.IsOpen ? null : ShowOutputCommand;
                if (Running && Model.LastLaunched is DateTime Started)
                    Rows.Add(RunRow.Current(Started, Output));

                int Limit = ShowingAllRuns ? AllRuns : ShownRuns;
                for (int i = 0; i < Model.Runs.Count && i < Limit; i++)
                    Rows.Add(new RunRow(Model.Runs[i], i == 0 && LastRunFailed ? Output : null, Owner));

                return Rows;
            }
        }

        public RunRecord RecordRun(int Code, bool Stopped, string? Session)
        {
            DateTime Started = Model.LastLaunched ?? DateTime.Now;
            RunRecord Run = new RunRecord { Started = Started, Seconds = (DateTime.Now - Started).TotalSeconds, ExitCode = Code, Stopped = Stopped, Session = Session };
            Model.Runs.Insert(0, Run);
            if (Model.Runs.Count > KeptRuns)
                Model.Runs.RemoveRange(KeptRuns, Model.Runs.Count - KeptRuns);

            Raise(nameof(HasRuns));
            Raise(nameof(HasMoreRuns));
            Raise(nameof(RunsToggleText));
            Raise(nameof(RecentRuns));
            RaiseLast();
            return Run;
        }

        public void RunDescribed() => Raise(nameof(RecentRuns));

        private CrashNotice? CrashValue;

        public CrashNotice? Crash
        {
            get => CrashValue;
            private set => Set(ref CrashValue, value);
        }

        public void ShowCrash(RunRecord Run, RunListingOutcome? Outcome, string? Direct3D12)
        {
            if (Running || LastRun != Run)
                return;

            Crash = new CrashNotice(this, Owner, Run, Outcome, Direct3D12, () => Crash = null);
            ShowingSettings = false;
        }

        public bool CanLocate => !IsInstalled && !IsStoreGame && ExecutableMissing && !Running;
        public bool CanLaunch => !ExecutableMissing && !Running && StoreBlock == null;

        private void RaiseLast()
        {
            Raise(nameof(EndedBadly));
            Raise(nameof(HasMark));
            Raise(nameof(TileText));
            Raise(nameof(LastSentence));
            Raise(nameof(RunningText));
            Raise(nameof(SidebarTip));
        }

        private void RaiseStatus()
        {
            Raise(nameof(CanLocate));
            Raise(nameof(CanLaunch));
            Raise(nameof(LastRunFailed));
            Raise(nameof(HasRuns));
            Raise(nameof(RecentRuns));
            Raise(nameof(InstalledProblem));
            Raise(nameof(HasNotice));
            Raise(nameof(LeaveVerb));
            Raise(nameof(LeaveQuestion));
            RaiseLast();
        }

        public List<CategoryViewModel> Categories
        {
            get
            {
                if (UnbuiltSchema is IReadOnlyList<SettingEntry> Schema)
                {
                    UnbuiltSchema = null;
                    BuildCategories(Schema);
                }

                return CategoryList;
            }
        }

        public string SchemaStatus => Owner.SchemaStatus;

        public string BackendWarning
        {
            get => BackendWarningValue;
            private set
            {
                if (Set(ref BackendWarningValue, value))
                    Raise(nameof(HasNotice));
            }
        }

        public string? InstalledProblem => IsStoreGame && FileMissing && Download == null ? "The program of this game is gone. Repair the game to get it back."
            : !IsInstalled || !FileMissing || Running ? null
            : Executable.Length == 0 ? "The installer of this program made no shortcut, so Brovan has nothing to launch."
            : "The file of this installed program is gone, so it cannot be launched.";

        public string MissingText => "Brovan cannot find " + (Executable.Length == 0 ? "the program" : Path.GetFileName(Executable) + " in " + Path.GetDirectoryName(Executable))
            + ". Locate it to launch it again.";

        public bool HasNotice => CanLocate || InstalledProblem != null || SchemaStatus.Length != 0 || BackendWarningValue.Length != 0;

        public bool IsDiscarded { get; private set; }

        private IReadOnlyList<SettingEntry>? UnbuiltSchema;

        // The rows of one program are hundreds of objects, and most programs are never opened.
        public void Rebuild(IReadOnlyList<SettingEntry> Schema)
        {
            UnbuiltSchema = Schema;
            CategoryList = new List<CategoryViewModel>();
            Raise(nameof(Categories));
            Raise(nameof(SchemaStatus));
            Raise(nameof(HasNotice));
            BackendWarning = Owner.BackendWarning(Model);
            RaiseSettings();
        }

        private void BuildCategories(IReadOnlyList<SettingEntry> Schema)
        {
            SettingsScope Scope = new SettingsScope(Model.Settings, Owner.InheritedValue, () =>
            {
                Owner.Save();
                BackendWarning = Owner.BackendWarning(Model);
                RaiseSettings();
                foreach (CategoryViewModel Category in CategoryList)
                    foreach (SettingRow Row in Category.Rows)
                        Row.RefreshNote();
            });

            CategoryList = SettingLabels.BuildCategories(Schema, Scope, false, Owner);
            foreach (CategoryViewModel Category in CategoryList)
                Category.PropertyChanged += (_, Event) =>
                {
                    if (Event.PropertyName == nameof(CategoryViewModel.ChangedText))
                        Raise(nameof(ChangedText));
                };
        }

        private void RaiseSettings()
        {
            Raise(nameof(ChangedText));
            Raise(nameof(BackendText));
        }

        public void Choose(string Key, string Value)
        {
            Model.Settings[Key] = Value;
            Owner.Save();
            RefreshRows();
        }

        public void RefreshRows()
        {
            foreach (CategoryViewModel Category in CategoryList)
                foreach (SettingRow Row in Category.Rows)
                    Row.Refresh();

            BackendWarning = Owner.BackendWarning(Model);
            RaiseSettings();
        }

        internal bool ApplyInstalledEntry(InstalledEntry Entry, bool Complete)
        {
            InstalledTarget? Target = Entry.Targets.FirstOrDefault();
            string NewName = string.IsNullOrWhiteSpace(Entry.DisplayName) ? Target?.Name ?? Entry.Key : Entry.DisplayName;
            string NewPath = Target?.Executable ?? string.Empty;
            string NewArguments = Target?.Arguments ?? string.Empty;
            string NewDirectory = Target?.WorkingDirectory ?? string.Empty;
            string? NewIcon = Target?.IconPath ?? Entry.IconPath;

            bool Changed = false;
            if (Complete || Entry.DisplayName != null || Target != null || Name.Length == 0)
            {
                if (Name == Model.CatalogName)
                    Name = NewName;
                Changed |= Model.CatalogName != NewName;
                Model.CatalogName = NewName;
            }
            if (Complete || Target != null)
            {
                if (Arguments == Model.CatalogArguments)
                    Arguments = NewArguments;
                if (WorkingDirectory == Model.CatalogWorkingDirectory)
                    WorkingDirectory = NewDirectory;
                Changed |= Model.CatalogArguments != NewArguments || Model.CatalogWorkingDirectory != NewDirectory;
                Model.CatalogArguments = NewArguments;
                Model.CatalogWorkingDirectory = NewDirectory;

                bool IconChanged = Model.InstalledIcon != NewIcon;
                Model.InstalledIcon = NewIcon;
                if (Executable != NewPath)
                {
                    Executable = NewPath;
                    Changed = true;
                }
                else if (IconChanged)
                    LoadIcon();
                Changed |= IconChanged;
            }

            if (Complete || Entry.UninstallExecutable != null || Entry.MsiUninstall)
            {
                if (Model.UninstallExecutable != Entry.UninstallExecutable || Model.UninstallArguments != Entry.UninstallArguments ||
                    Model.MsiUninstall != Entry.MsiUninstall)
                {
                    Model.UninstallExecutable = Entry.UninstallExecutable;
                    Model.UninstallArguments = Entry.UninstallArguments;
                    Model.MsiUninstall = Entry.MsiUninstall;
                    Raise(nameof(CanUninstall));
                    Raise(nameof(CanLeave));
                    Changed = true;
                }
            }
            return Changed;
        }

        private void OutputChanged(object? Sender, System.ComponentModel.PropertyChangedEventArgs Event)
        {
            if (Event.PropertyName == nameof(OutputViewModel.IsOpen))
                Raise(nameof(RecentRuns));
        }

        private async Task ChooseCover()
        {
            string? Picked = await Owner.Dialogs.PickFileAsync("Choose a picture for the cover", "Pictures", "*.png", "*.jpg", "*.jpeg", "*.webp", "*.bmp");
            if (Picked == null)
                return;

            if (await Task.Run(() => Cover.CanRead(Picked)))
                SetOwnCover(Picked);
            else
                Owner.ReportProblem(System.IO.Path.GetFileName(Picked) + " is not a picture that can be shown, so the cover stays as it was.");
        }

        private void SetOwnCover(string? Picture)
        {
            Model.Cover = Picture;
            Raise(nameof(HasOwnCover));
            Owner.Save();
            // The picture can be another one at the same place.
            Cover.Point(null);
            LoadArt();
        }

        private void LoadArt()
        {
            string Program = Executable;
            string? Own = Model.Cover;
            int Check = BeginFileCheck();
            Task.Run(() =>
            {
                bool Missing = IsMissing(Program);
                GameArt Found = CoverArt.Find(Program, Model.InstalledBase, Model.InstalledKey, Own);
                Dispatcher.UIThread.Post(() =>
                {
                    if (IsDiscarded || Executable != Program || Model.Cover != Own)
                        return;

                    Cover.Point(Found.Cover ?? Model.Store?.Cover);
                    FileSeen(Check, Missing);
                    HeroArtwork.Point(Found.Hero ?? Model.Store?.Hero);
                });
            });
        }

        private string IconPath => Model.InstalledIcon ?? Executable;

        private void LoadIcon()
        {
            LoadArt();
            string Path = IconPath;
            string? Base = Model.InstalledBase;
            Task.Run(() =>
            {
                bool Usable = !IsMissing(Path) && (!IsInstalled || Base != null && InstalledProgramsFingerprint.ContainsGuestFile(Base, Path));
                Bitmap? Loaded = Usable ? PeIcon.Load(Path) : null;
                Color Shade = Loaded == null ? default : PeIcon.TintOf(Loaded);
                bool Linux = Usable && !IsInstalled && BrovanHost.IsLinuxProgram(Path);
                Dispatcher.UIThread.Post(() =>
                {
                    if (IconPath == Path && !IsDiscarded)
                    {
                        Icon = Loaded;
                        Tint = Shade == default ? NoTint : Shade;
                        LinuxProgram = Linux;
                        Raise(nameof(KindText));
                    }
                    else
                    {
                        Loaded?.Dispose();
                    }
                });
            });
        }

        public void Discard()
        {
            IsDiscarded = true;
            Owner.Output.PropertyChanged -= OutputChanged;
            Icon = null;
            Cover.Point(null);
            HeroArtwork.Changed -= RaiseHero;
            HeroArtwork.Point(null);
            if (Owner.Home.Opened == this)
                Owner.Home.Opened = null;
        }

        private async Task BrowseExecutable()
        {
            if (IsInstalled)
                return;

            string? Picked = await Owner.Dialogs.PickProgramAsync("Choose the program to run");
            if (Picked != null)
            {
                Executable = Picked;
                if (Name.Length == 0)
                    Name = BrovanHost.ProgramName(Picked);
            }
        }

        private async Task BrowseWorkingDirectory()
        {
            string? Picked = await Owner.Dialogs.PickFolderAsync("Choose the folder the program starts in");
            if (Picked != null)
                WorkingDirectory = Picked;
        }
    }

    public sealed class RunRow
    {
        public RunRow(RunRecord Run, RelayCommand? ShowOutput, MainViewModel Owner)
        {
            Stopped = Run.Stopped;
            Failed = !Stopped && Run.ExitCode != 0;
            Finished = !Stopped && !Failed;
            Result = Stopped ? "Stopped" : Failed ? (string.IsNullOrEmpty(Run.Outcome) ? Capital(ExitText.Of(Run.ExitCode)) : Run.Outcome) : string.Empty;
            if (!string.IsNullOrEmpty(Run.Session))
            {
                string Session = Run.Session;
                OpenLogCommand = new RelayCommand(() => Owner.OpenRunLog(Session));
                ExportReportCommand = new AsyncCommand(() => Owner.ExportRunReport(Session), Owner.ReportError);
            }
            When = Day(Run.Started) + (Run.Started.Date < DateTime.Today.AddDays(-1) ? ", " : " at ") + Run.Started.ToString("HH:mm");
            Duration = Rough(TimeSpan.FromSeconds(Run.Seconds));
            ShowOutputCommand = ShowOutput;
            DateTime Ended = Run.Started.AddSeconds(Math.Max(0, Run.Seconds));
            Tip = Run.Started.ToString("HH:mm") + " \u2013 " + Ended.ToString("HH:mm") + " \u00b7 " + (Stopped ? "stopped" : "exit code " + Run.ExitCode);
        }

        private RunRow(DateTime Started, RelayCommand ShowOutput)
        {
            Live = true;
            Result = "Running";
            When = "Now";
            Duration = Rough(DateTime.Now - Started);
            ShowOutputCommand = ShowOutput;
        }

        public static RunRow Current(DateTime Started, RelayCommand ShowOutput)
        {
            return new RunRow(Started, ShowOutput);
        }

        public static string Day(DateTime When) => When.Date == DateTime.Today ? "Today"
            : When.Date == DateTime.Today.AddDays(-1) ? "Yesterday" : When.ToString(When.Date > DateTime.Today.AddYears(-1) && When.Date < DateTime.Today.AddYears(1) ? "MMM d" : "MMM d, yyyy");

        public static string Rough(TimeSpan Length) => Length.TotalHours >= 1 ? (int)Length.TotalHours + " h " + Length.Minutes + " min"
            : Length.TotalMinutes >= 1 ? (int)Length.TotalMinutes + " min" : Math.Max(0, (int)Length.TotalSeconds) + " s";

        public static string Capital(string Text) => char.ToUpperInvariant(Text[0]) + Text.Substring(1);

        public bool Failed { get; }
        public bool Finished { get; }
        public bool Live { get; }
        public bool Stopped { get; }
        public string Result { get; }
        public string When { get; }
        public string Duration { get; }
        public string? Tip { get; }
        public RelayCommand? ShowOutputCommand { get; }
        public bool CanShowOutput => ShowOutputCommand != null;
        public RelayCommand? OpenLogCommand { get; }
        public AsyncCommand? ExportReportCommand { get; }
        public bool HasLog => OpenLogCommand != null;
    }

    public static class ExitText
    {
        public static string Of(int Code) => unchecked((uint)Code) switch
        {
            0xC0000005 => "crashed with an access violation (0xC0000005)",
            0xC00000FD => "crashed with a stack overflow (0xC00000FD)",
            0xC0000135 => "ended because a DLL is missing (0xC0000135)",
            0xC000013A => "was interrupted (0xC000013A)",
            0xE0434352 => "crashed with a .NET error (0xE0434352)",
            0xE06D7363 => "crashed with a C++ error (0xE06D7363)",
            // The range of NTSTATUS errors. A program that returns -1 is not in it.
            >= 0xC0000000 and < 0xD0000000 => "ended with error 0x" + Code.ToString("X8"),
            _ => "exited with code " + Code,
        };
    }

    public sealed class CrashNotice
    {
        private const string DllNotFound = "STATUS_DLL_NOT_FOUND";
        private const string Crashed = "The program crashed (";

        public CrashNotice(ProfileViewModel Profile, MainViewModel Owner, RunRecord Run, RunListingOutcome? Outcome, string? Direct3D12, Action Close)
        {
            Title = Profile.Name + (Outcome?.Message != null ? " could not start" : Outcome?.Summary?.StartsWith(Crashed) == true ? " crashed" : " stopped by itself");
            string Summary = Outcome?.Message?.Trim() ?? Outcome?.Summary ?? "Brovan ended before it could record why";
            int Offset = Summary.IndexOf("+0x", StringComparison.Ordinal);
            Reason = (Offset < 0 ? Summary : Summary.Substring(0, Offset)).TrimEnd('.') + ".";
            // "The program crashed (access violation) in game.exe" below a title that says so already.
            if (Reason.StartsWith(Crashed) && Reason.IndexOf(')') is int End and > 0)
                Reason = RunRow.Capital(Reason.Substring(Crashed.Length, End - Crashed.Length) + Reason.Substring(End + 1));
            CanInstallRuntimes = Outcome?.Name == DllNotFound && Owner.Setup.HostIsLinux && !Owner.Setup.RuntimesReady;
            if (CanInstallRuntimes)
                Reason += " Installing the Visual C++ runtimes usually fixes that.";

            RetryCommand = Profile.LaunchCommand;
            CloseCommand = new RelayCommand(Close);
            InstallRuntimesCommand = new RelayCommand(() =>
            {
                Owner.ShowSetupCommand.Execute(null);
                if (Owner.Setup.InstallRuntimesCommand.CanExecute(null))
                    Owner.Setup.InstallRuntimesCommand.Execute(null);
            });
            switch (Direct3D12)
            {
                case "on":
                    Reason += " Direct3D 12 was on.";
                    OfferDirect3D12(Profile, "Try without Direct3D 12", "off");
                    break;
                case "needed":
                    Reason += " It asked for Direct3D 12, which was off.";
                    OfferDirect3D12(Profile, "Try with Direct3D 12", "on");
                    break;
                case "missing":
                    Reason += " It asked for Direct3D 12, which needs VKD3D.";
                    GraphicsText = Owner.Setup.Vkd3d.InstallText;
                    GraphicsCommand = new RelayCommand(() =>
                    {
                        Owner.ShowSetupCommand.Execute(null);
                        if (Owner.Setup.Vkd3d.InstallCommand.CanExecute(null))
                            Owner.Setup.Vkd3d.InstallCommand.Execute(null);
                    });
                    break;
            }

            if (Run.Session is string Session)
                SaveReportCommand = new AsyncCommand(() => Owner.ExportRunReport(Session), Owner.ReportError);
        }

        private void OfferDirect3D12(ProfileViewModel Profile, string Text, string Value)
        {
            GraphicsText = Text;
            GraphicsCommand = new RelayCommand(() =>
            {
                Profile.Choose("graphics.d3d12", Value);
                if (Profile.LaunchCommand.CanExecute(null))
                    Profile.LaunchCommand.Execute(null);
            });
        }

        public string Title { get; }
        public string Reason { get; }
        public string? GraphicsText { get; private set; }
        public RelayCommand? GraphicsCommand { get; private set; }
        public bool CanInstallRuntimes { get; }
        public bool CanSaveReport => SaveReportCommand != null;
        public AsyncCommand RetryCommand { get; }
        public RelayCommand InstallRuntimesCommand { get; }
        public AsyncCommand? SaveReportCommand { get; }
        public RelayCommand CloseCommand { get; }
    }

    public sealed class WelcomeViewModel
    {
        public WelcomeViewModel(MainViewModel Owner)
        {
            AddProgramCommand = Owner.AddProfileCommand;
            OpenSetupCommand = Owner.ShowSetupCommand;
            Stores = Owner.Stores;
        }

        public AsyncCommand AddProgramCommand { get; }
        public RelayCommand OpenSetupCommand { get; }
        public StoreViewModel[] Stores { get; }
    }
}
