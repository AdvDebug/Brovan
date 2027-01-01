using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text.Json.Nodes;
using System.Text.Json;
using Brovan.Core.Helpers;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using BrovanGUI.Models;
using BrovanGUI.Views;

namespace BrovanGUI.ViewModels
{
    public enum PageKind
    {
        Library,
        Profile,
        Game,
        Downloads,
        Setup,
        Settings,
        Onboarding,
    }

    public sealed class MainViewModel : ObservableObject
    {
        private readonly Dictionary<ProfileViewModel, Process> Running = new Dictionary<ProfileViewModel, Process>();
        private readonly DispatcherTimer SaveTimer;
        private const int MaxInstalledProfiles = 3072;
        private readonly Dictionary<ProfileViewModel, long> InstalledMissing = new();
        private string? CatalogBase;
        private string? CatalogFingerprint;
        private long CatalogChanged;
        private long CatalogQueried;
        private bool CatalogBusy;
        private bool CatalogRequested;
        private bool CatalogIncomplete;
        private bool CatalogVisible;
        private bool ApplyingCatalog;
        private static readonly StringComparer BaseComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        private Process? ToolProcess;
        private string? ToolTitle;
        private readonly Dictionary<Process, string> Drafts = new Dictionary<Process, string>();
        private Process? DraftOwner;
        private string? LastRun;
        private bool LastRunFailed;
        private ProfileViewModel? Selected;
        private PageKind Page;
        private SettingEntry[] Schema = Array.Empty<SettingEntry>();
        private Dictionary<string, string> SchemaDefaults = new Dictionary<string, string>();
        private Task SchemaLoad = Task.CompletedTask;
        private int SchemaGeneration;
        private string SchemaStatusValue = "Reading the settings Brovan supports...";

        public MainViewModel(Dialogs Dialogs, string? LaunchProfile)
        {
            this.Dialogs = Dialogs;
            Library = LibraryStore.Load(out string? LibraryProblem);
            SaveTimer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(400) };
            SaveTimer.Tick += (_, _) => SaveNow();
            ApplyTheme();
            ShowLibraryCommand = new RelayCommand(() => CurrentPageKind = PageKind.Library);

            Output = new OutputViewModel(Library.OutputOpen, Library.OutputHeight, () =>
            {
                Library.OutputOpen = Output.IsOpen;
                Library.OutputHeight = Output.Height;
                Save();
            });
            Output.PropertyChanged += (_, Event) =>
            {
                if (Event.PropertyName is nameof(OutputViewModel.IsOpen) or nameof(OutputViewModel.HasLines))
                    Raise(nameof(ShowOutputBar));
            };
            Output.InputSubmitted += Line =>
            {
                Process? Target = InputTarget();
                if (Target == null || !BrovanHost.SendLine(Target, Line))
                {
                    ReportProblem("Nothing is running that can read that line.");
                    return;
                }

                Output.WriteLine("< " + Line);
            };

            if (LibraryProblem != null)
                ReportProblem(LibraryProblem);

            Profiles = new ObservableCollection<ProfileViewModel>();
            Profiles.CollectionChanged += (_, Event) =>
            {
                if (Event.NewItems != null)
                {
                    foreach (ProfileViewModel Added in Event.NewItems)
                    {
                        Added.PropertyChanged += (_, Change) =>
                        {
                            if (!ApplyingCatalog && Change.PropertyName == nameof(ProfileViewModel.Name) && (!Library.SortByRecent || Home!.HasSearch))
                                RefreshLibrary();
                        };
                    }
                }

                if (!ApplyingCatalog)
                    RefreshLibrary();
            };
            AddProfileCommand = new AsyncCommand(AddProfile, ReportError);
            Accounts = new StoreAccounts(Array.ConvertAll(StoreKind.All, Kind => Kind.Id), () => InheritedValue(BrovanHost.LowMemoryKey));
            Stores = Array.ConvertAll(StoreKind.All, Kind => new StoreViewModel(this, Accounts, Kind));
            Downloads = new DownloadsViewModel(this, Accounts);
            Home = new LibraryViewModel(this);
            ApplyingCatalog = true;
            foreach (Profile Model in Library.Profiles)
                Profiles.Add(new ProfileViewModel(Model, this));
            ApplyingCatalog = false;

            InstallPackageCommand = new RelayCommand(InstallPendingPackage);
            CancelPackageCommand = new RelayCommand(() => SetPendingPackage(null));
            ShowSetupCommand = new RelayCommand(ShowSetup);
            ShowSettingsCommand = new RelayCommand(() => CurrentPageKind = PageKind.Settings);
            ShowDownloadsCommand = new RelayCommand(() =>
            {
                CurrentPageKind = PageKind.Downloads;
                Downloads.PageOpened();
            });
            OpenManualCommand = new RelayCommand(() => BrovanHost.OpenExternal("https://github.com/AdvDebug/Brovan/wiki"));

            Setup = new SetupViewModel(this);
            Settings = new SettingsViewModel(this);
            Welcome = new WelcomeViewModel(this);
            Onboarding = new OnboardingViewModel(this);

            BrovanExecutable = BrovanHost.Locate(Library.BrovanPath);
            Accounts.Service.Use(BrovanExecutable);
            Setup.Refresh();

            var Available = ProfilesForSelectedBase().ToList();
            Selected = Available.Find(Profile => Profile.Id == Library.SelectedProfile) ?? Available.FirstOrDefault();
            RefreshLibrary();
            if (!Library.WelcomeDone && !Setup.IsInitialized)
                Page = PageKind.Onboarding;
            else
                Page = BrovanExecutable == null ? PageKind.Setup : PageKind.Library;

            SchemaLoad = LoadSchema();
            Downloads.Start();
            if (LaunchProfile != null)
                LaunchNamed(LaunchProfile);
        }

        public void LaunchNamed(string LaunchProfile)
        {
            foreach (ProfileViewModel Profile in ProfilesForSelectedBase())
            {
                if (string.Equals(Profile.Name, LaunchProfile, StringComparison.OrdinalIgnoreCase) || Profile.Id == LaunchProfile)
                {
                    SelectedProfile = Profile;
                    Profile.LaunchCommand.Execute(null);
                    return;
                }
            }

            ReportProblem("No profile is named " + LaunchProfile + ".");
        }

        public Dialogs Dialogs { get; }
        public LibraryDocument Library { get; }
        public ObservableCollection<ProfileViewModel> Profiles { get; }
        public StoreAccounts Accounts { get; }
        public StoreViewModel[] Stores { get; }
        public DownloadsViewModel Downloads { get; }
        public StoreGameViewModel? OpenedGame { get; private set; }
        public LibraryViewModel Home { get; }
        public ObservableCollection<ProfileViewModel> RunningProfiles { get; } = new ObservableCollection<ProfileViewModel>();
        public OutputViewModel Output { get; }
        public SetupViewModel Setup { get; }
        public SettingsViewModel Settings { get; }
        public WelcomeViewModel Welcome { get; }
        public OnboardingViewModel Onboarding { get; }
        public AsyncCommand AddProfileCommand { get; }
        public RelayCommand InstallPackageCommand { get; }
        public RelayCommand CancelPackageCommand { get; }
        public RelayCommand ShowLibraryCommand { get; }
        public RelayCommand ShowDownloadsCommand { get; }
        public RelayCommand ShowSetupCommand { get; }
        public RelayCommand ShowSettingsCommand { get; }
        public RelayCommand OpenManualCommand { get; }
        public string? BrovanExecutable { get; private set; }

        public string SchemaStatus
        {
            get => SchemaStatusValue;
            private set => Set(ref SchemaStatusValue, value);
        }

        public ProfileViewModel? SelectedProfile
        {
            get => Selected;
            set
            {
                if (value == null && HasProfiles)
                    return;

                SelectProfile(value);
                CurrentPageKind = PageKind.Profile;
            }
        }

        private void SelectProfile(ProfileViewModel? Profile)
        {
            bool Changed = Set(ref Selected, Profile, nameof(SelectedProfile));
            Library.SelectedProfile = Profile?.Id ?? string.Empty;
            Save();
            if (Changed && Profile != null)
                Profile.ShowingSettings = false;
            MarkCurrent();
            RaiseInput();
        }

        public IEnumerable<ProfileViewModel> ProfilesForSelectedBase()
        {
            string? Base = System.IO.Path.GetDirectoryName(BrovanExecutable);
            return Profiles.Where(Profile => !Profile.IsInstalled ||
                Base != null && BaseComparer.Equals(Profile.Model.InstalledBase, Base));
        }

        private static readonly TimeSpan GoodRun = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan StarPause = TimeSpan.FromDays(7);
        private const int MaxStarRefusals = 2;
        private bool RanWell;
        private bool Offered;

        public bool Companion
        {
            get => Library.Companion;
            set
            {
                if (Library.Companion == value)
                    return;

                Library.Companion = value;
                Raise();
                Save();
            }
        }

        public bool FileOffered
        {
            get => Offered;
            set => Set(ref Offered, value);
        }

        public Season? TakeCard()
        {
            if (!Companion || HasRunning || Page == PageKind.Onboarding || PackagePromptVisible || Selected == null || Selected.LastRunFailed)
                return null;

            DateTime Now = DateTime.Now;
            int HijriYear = Seasons.HijriYearOfRamadan(Now);
            if (HijriYear != 0)
            {
                if (Library.GreetedYear == HijriYear)
                    return null;

                Library.GreetedYear = HijriYear;
                Save();
                return Season.Ramadan;
            }

            bool Due = RanWell && !Library.StarGiven && Library.StarRefusals < MaxStarRefusals && !(Now - Library.StarAsked < StarPause);
            RanWell = false;
            if (!Due)
                return null;

            Library.StarAsked = Now;
            Save();
            return Seasons.Of(Now);
        }

        public void GiveStar()
        {
            Library.StarGiven = true;
            Save();
            BrovanHost.OpenExternal("https://github.com/AdvDebug/Brovan");
        }

        public void RefuseStar()
        {
            Library.StarRefusals++;
            Save();
        }

        public bool HasProfiles => ProfilesForSelectedBase().Any();
        private bool HadProfiles;
        private ProfileViewModel? Marked;
        public bool IsProfilePage => Page == PageKind.Profile;
        public bool IsGamePage => Page == PageKind.Game;
        public bool IsDownloadsPage => Page == PageKind.Downloads;

        // A program can be moved, and midnight can pass, while the window is in the back.
        public void RefreshPrograms()
        {
            List<(ProfileViewModel Profile, int Check, string Path)> Known = Profiles.Select(Profile => (Profile, Profile.BeginFileCheck(), Profile.Executable)).ToList();
            Task.Run(() =>
            {
                List<bool> Missing = Known.ConvertAll(Item => ProfileViewModel.IsMissing(Item.Path));
                Dispatcher.UIThread.Post(() =>
                {
                    for (int i = 0; i < Known.Count; i++)
                        Known[i].Profile.FileSeen(Known[i].Check, Missing[i]);
                });
            });
        }

        private void RefreshLibrary()
        {
            Home.Refresh();
            bool Any = HasProfiles;
            if (Any == HadProfiles)
                return;

            HadProfiles = Any;
            Raise(nameof(HasProfiles));
            Raise(nameof(CurrentPage));
        }

        public PageKind CurrentPageKind
        {
            get => Page;
            set
            {
                if (Page == PageKind.Onboarding && value != PageKind.Onboarding)
                {
                    Library.WelcomeDone = true;
                    Save();
                }

                Page = value;
                if (value == PageKind.Setup)
                    _ = Setup.AskGraphicsCard();
                Raise();
                MarkCurrent();
                Raise(nameof(CurrentPage));
                Raise(nameof(IsLibraryPage));
                Raise(nameof(IsSetupPage));
                Raise(nameof(IsSettingsPage));
                Raise(nameof(IsOnboarding));
                Raise(nameof(IsProfilePage));
                Raise(nameof(IsGamePage));
                Raise(nameof(IsDownloadsPage));
                Downloads.Refresh();
                Raise(nameof(ShowOutputBar));
            }
        }

        private void MarkCurrent()
        {
            ProfileViewModel? Next = Page == PageKind.Profile ? Selected : null;
            if (Marked == Next)
                return;

            if (Marked != null)
                Marked.IsCurrent = false;
            if (Next != null)
                Next.IsCurrent = true;
            Marked = Next;
        }

        private void ShowSetup()
        {
            Setup.Refresh();
            CurrentPageKind = PageKind.Setup;
        }

        public bool IsLibraryPage => Page == PageKind.Library;
        public bool IsSetupPage => Page == PageKind.Setup;
        public bool IsSettingsPage => Page == PageKind.Settings;
        public bool IsOnboarding => Page == PageKind.Onboarding;
        public bool ShowOutputBar => Output.IsOpen || Page != PageKind.Onboarding && Output.HasLines;

        public object CurrentPage => Page switch
        {
            PageKind.Setup => Setup,
            PageKind.Settings => Settings,
            PageKind.Downloads => Downloads,
            PageKind.Onboarding => Onboarding,
            PageKind.Profile when Selected != null => Selected,
            PageKind.Game when OpenedGame != null => OpenedGame,
            _ => HasProfiles || Home?.ShownStore != null ? Home! : Welcome,
        };

        public string GamesFolder => Library.GamesFolder.Length != 0 ? Library.GamesFolder : Models.GamesFolder.Default;

        public async Task ChangeGamesFolder()
        {
            string? Picked = await Dialogs.PickFolderAsync("Choose the folder for new games");
            if (Picked == null)
                return;

            Library.GamesFolder = Picked;
            Save();
            Settings.GamesFolderChanged();
        }

        public string NewGameFolder(string Title) => Models.GamesFolder.NewFolder(GamesFolder, Title,
            Folder => Downloads.Holds(Folder) || Library.Profiles.Exists(Profile => string.Equals(Profile.Store?.Root, Folder, StringComparison.OrdinalIgnoreCase)));

        public ProfileViewModel? StoreProfile(string Store, string App) =>
            Profiles.FirstOrDefault(Profile => Profile.Model.Store is StoreInstall Kept && Kept.Id == Store && Kept.App == App);

        public StoreGameViewModel? StoreGame(string Store, string App) =>
            Array.Find(Stores, Known => Known.Id == Store)?.Games.Find(Game => Game.App == App);

        public void StoreDownloadChanged(string Store, string App, DownloadViewModel? Entry)
        {
            if (StoreProfile(Store, App) is ProfileViewModel Profile)
                Profile.Download = Entry;
            if (StoreGame(Store, App) is StoreGameViewModel Game)
                Game.Download = Entry;
        }

        // Null when the game is in the library, else what stopped it.
        public string? AdoptStoreGame(DownloadViewModel Entry)
        {
            string Root = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(Entry.Root));
            string Program = InFolder(Root, Entry.Installed?.Text("launchExe")) ?? string.Empty;
            string Start = InFolder(Root, Entry.Installed?.Text("launchDirectory")) ?? string.Empty;
            string Words = Entry.Installed?.Text("launchCommand") ?? string.Empty;
            ProfileViewModel? Known = StoreProfile(Entry.Store, Entry.App);
            Profile Model = Known?.Model ?? new Profile { Name = Entry.Title };
            Model.Store ??= new StoreInstall { Id = Entry.Store, App = Entry.App };
            StoreInstall Kept = Model.Store;
            Kept.Namespace = Entry.Namespace;
            Kept.Item = Entry.Item;
            Kept.Root = Root;
            Kept.Build = Entry.Installed?.Text("hash") ?? string.Empty;
            Kept.Version = Entry.Installed?.Text("version") ?? string.Empty;
            Kept.Latest = string.Empty;
            Kept.MayNeedSteam = Entry.Store == "steam" && Entry.Installed?.Flag("mayNeedSteam") == true;
            Kept.Checked = null;
            Kept.Cover = Entry.CoverAddress.Length != 0 ? Entry.CoverAddress : Kept.Cover;
            Kept.Hero = StoreGame(Entry.Store, Entry.App)?.HeroAddress ?? Kept.Hero;
            string OldProgram = Kept.Program, OldWords = Model.CatalogArguments, OldStart = Model.CatalogWorkingDirectory;
            Kept.Program = Program;
            Model.CatalogArguments = Words;
            Model.CatalogWorkingDirectory = Start;
            if (Known == null)
            {
                Model.Executable = Program;
                Model.Arguments = Words;
                Model.WorkingDirectory = Start;
                Library.Profiles.Add(Model);
                Known = new ProfileViewModel(Model, this);
                Known.Rebuild(Schema);
                Profiles.Add(Known);
            }
            else
            {
                if (Known.Executable == OldProgram || Known.ExecutableMissing)
                    Known.Executable = Program;
                if (Known.Arguments == OldWords)
                    Known.Arguments = Words;
                if (Known.WorkingDirectory == OldStart)
                    Known.WorkingDirectory = Start;
            }

            Known.StoreChanged();
            RefreshLibrary();
            if (Page == PageKind.Game && OpenedGame?.Store.Id == Entry.Store && OpenedGame.App == Entry.App)
                SelectedProfile = Known;

            SaveTimer.Stop();
            return Library.SavingDisabled ? "The library file cannot be written, so " + Entry.Title + " is not in it after the next start." : LibraryStore.Save(Library);
        }

        private static string? InFolder(string Root, string? Relative)
        {
            if (string.IsNullOrEmpty(Relative))
                return null;

            string Whole = System.IO.Path.GetFullPath(System.IO.Path.Combine(Root, Relative.Replace('\\', '/')));
            return Whole.StartsWith(Root + System.IO.Path.DirectorySeparatorChar, StringComparison.Ordinal) ? Whole : null;
        }

        public async Task UninstallStoreGame(ProfileViewModel Profile)
        {
            StoreInstall Kept = Profile.Model.Store!;
            Profile.FilesChange = true;
            JsonObject Reply = await Accounts.ChangeFolder(Kept.Id, "installRemove", new JsonObject { ["root"] = Kept.Root });
            Profile.FilesChange = false;
            // A folder that somebody deleted is gone. One on a drive that is not there is not.
            if (!Reply.Ok() && (System.IO.Directory.Exists(Kept.Root) || !System.IO.Directory.Exists(System.IO.Path.GetPathRoot(Kept.Root))))
            {
                ReportProblem(Profile.Name + " was not uninstalled. " + Reply.Text("message"));
                return;
            }

            RemoveProfile(Profile);
            Downloads.Forget(Kept.Id, Kept.App);
        }

        public void OpenGame(StoreGameViewModel Game)
        {
            Home.Opened = Game;
            OpenedGame = Game;
            CurrentPageKind = PageKind.Game;
            _ = Game.Describe();
        }

        public void ShowStore(StoreViewModel Store)
        {
            Home.ShowStore(Store);
            CurrentPageKind = PageKind.Library;
        }

        public void LibraryTabChanged() => Raise(nameof(CurrentPage));

        public void StoreAccountChanged(StoreViewModel Store)
        {
            if (OpenedGame?.Store == Store)
            {
                OpenedGame = null;
                if (Page == PageKind.Game)
                    CurrentPageKind = PageKind.Library;
            }
        }

        public void StoreGamesChanged(StoreViewModel Store)
        {
            if (Home?.ShownStore == Store)
                Home.Refresh();
        }

        // Edits arrive per keystroke; the file is written once they pause.
        public void Save()
        {
            SaveTimer.Stop();
            SaveTimer.Start();
        }

        public void SaveNow()
        {
            SaveTimer.Stop();
            string? Problem = LibraryStore.Save(Library);
            if (Problem != null)
                ReportProblem(Problem);
        }

        public void ReportProblem(string Message)
        {
            Output.WriteLine("[-] " + Message);
            Output.IsOpen = true;
        }

        public void ReportError(Exception Error)
        {
            ReportProblem(Error.Message);
        }

        public void ResetDefaults()
        {
            Library.Defaults.Clear();
            Save();
            DefaultsChanged();
        }

        public string BackendWarning(Profile? Model)
        {
            string? Chosen = BrovanHost.ChosenValue(Model, Library.Defaults, BrovanHost.BackendKey);
            if (Chosen == null)
            {
                return Setup.HypervisorAvailable
                    ? string.Empty
                    : "Programs run on Unicorn, the slower software backend, because " + Setup.HypervisorName + " cannot be used. " + Setup.HypervisorProblem;
            }

            string Backend = Chosen.Trim().ToLowerInvariant();
            if (SettingLabels.ChoiceAvailable(BrovanHost.BackendKey, Backend, Setup.HypervisorAvailable))
                return string.Empty;

            string Warning = SettingLabels.ChoiceLabel(BrovanHost.BackendKey, Backend) + " is selected, but this computer cannot run it, so the launch fails.";
            return Backend == BrovanHost.BackendValue ? Warning + " " + Setup.HypervisorProblem : Warning;
        }

        public string DefaultValue(string Key)
        {
            string? Value = BrovanHost.LauncherDefault(Key, Setup.HypervisorAvailable);
            if (Value != null)
                return Value;

            return SchemaDefaults.TryGetValue(Key, out string? Default) ? Default : string.Empty;
        }

        public string InheritedValue(string Key)
        {
            return Library.Defaults.TryGetValue(Key, out string? Value) ? Value : DefaultValue(Key);
        }

        public void ApplyTheme()
        {
            Application.Current!.RequestedThemeVariant = Library.Theme switch
            {
                "light" => ThemeVariant.Light,
                "system" => ThemeVariant.Default,
                _ => ThemeVariant.Dark,
            };
        }

        public Task SetBrovanPath(string Path)
        {
            Library.BrovanPath = Path;
            Save();
            return UseBrovan(BrovanHost.Locate(Path));
        }

        public Task FindBrovan()
        {
            string? Found = BrovanHost.Locate(Library.BrovanPath);
            return Found == BrovanExecutable ? Task.CompletedTask : UseBrovan(Found);
        }

        private async Task UseBrovan(string? Executable)
        {
            BrovanExecutable = Executable;
            Accounts.Service.Use(Executable);
            var Available = ProfilesForSelectedBase().ToList();
            if (Selected == null || !Available.Contains(Selected))
            {
                SelectProfile(Available.FirstOrDefault());
                Raise(nameof(CurrentPage));
            }
            RefreshLibrary();
            Setup.Refresh();
            if (IsSetupPage)
                _ = Setup.AskGraphicsCard();
            RequestInstalledCatalog();
            SchemaLoad = LoadSchema();
            await SchemaLoad;
        }

        public void RequestInstalledCatalog()
        {
            CatalogRequested = true;
            if (CatalogVisible)
                _ = SampleInstalledCatalog(true);
        }

        private string? CatalogProblem;

        public async Task SampleInstalledCatalog(bool Visible, bool Force = false)
        {
            CatalogVisible = Visible;
            CatalogRequested |= Force;
            if (!Visible || CatalogBusy || BrovanExecutable is not string Executable ||
                System.IO.Path.GetDirectoryName(Executable) is not string Base)
                return;

            CatalogBusy = true;
            try
            {
                if (!BaseComparer.Equals(CatalogBase, Base))
                {
                    CatalogBase = Base;
                    CatalogFingerprint = null;
                    CatalogChanged = 0;
                    CatalogQueried = 0;
                    CatalogRequested = true;
                    InstalledMissing.Clear();
                }

                string Fingerprint = await Task.Run(() => InstalledProgramsFingerprint.Read(Base));
                if (BrovanExecutable != Executable || !CatalogVisible)
                    return;

                long Now = Environment.TickCount64;
                if (CatalogFingerprint != null && CatalogFingerprint != Fingerprint)
                    CatalogChanged = Now;
                CatalogFingerprint = Fingerprint;

                bool ConfirmationDue = Now - CatalogQueried >= 10000 && InstalledMissing.Any(Pair => !Pair.Key.IsRunning && Now - Pair.Value >= 10000);
                if (!CatalogRequested && !ConfirmationDue && Now - CatalogQueried < (CatalogIncomplete ? 10000 : 60000) &&
                    (CatalogChanged == 0 || Now - CatalogChanged < 2000))
                    return;

                CatalogRequested = false;
                CatalogChanged = 0;
                string Json = await BrovanHost.QueryAsync(Executable, "--list-installed", Base);
                if (BrovanExecutable != Executable || !CatalogVisible)
                {
                    CatalogRequested = true;
                    return;
                }
                InstalledCatalog Catalog = JsonSerializer.Deserialize(Json, LibraryJsonContext.Default.InstalledCatalog)
                    ?? throw new JsonException("Brovan returned an empty installed-program catalog.");
                ApplyInstalledCatalog(Base, Catalog);
                CatalogIncomplete = !Catalog.Complete;
                CatalogQueried = Environment.TickCount64;
                CatalogProblem = null;
            }
            catch (Exception Error)
            {
                CatalogIncomplete = true;
                CatalogQueried = Environment.TickCount64;
                if (CatalogProblem != Error.Message)
                    ReportProblem("Could not refresh the installed-program catalog. " + Error.Message);
                CatalogProblem = Error.Message;
            }
            finally
            {
                CatalogBusy = false;
            }
        }

        private void ApplyInstalledCatalog(string Base, InstalledCatalog Catalog)
        {
            HashSet<string> Seen = new(StringComparer.Ordinal);
            if (Catalog.Entries == null)
                throw new JsonException("Brovan returned an installed-program catalog without entries.");
            foreach (InstalledEntry Entry in Catalog.Entries)
            {
                if (Entry == null || string.IsNullOrEmpty(Entry.Id) || string.IsNullOrEmpty(Entry.View) ||
                    string.IsNullOrEmpty(Entry.Key) || Entry.Targets == null || !Seen.Add(Entry.Id))
                    throw new JsonException("Brovan returned an invalid installed-program identity or target list.");
            }

            int Active = 0;
            Dictionary<string, ProfileViewModel> Existing = new(StringComparer.Ordinal);
            foreach (ProfileViewModel Profile in ProfilesForSelectedBase())
            {
                if (!Profile.IsInstalled)
                    continue;
                Active++;
                if (Profile.Model.InstalledId is string Id)
                    Existing.TryAdd(Id, Profile);
            }

            bool Changed = false;
            ApplyingCatalog = true;
            try
            {
                foreach (InstalledEntry Entry in Catalog.Entries)
                {
                    if (Existing.Remove(Entry.Id, out ProfileViewModel? Present))
                    {
                        InstalledMissing.Remove(Present);
                        Changed |= Present.ApplyInstalledEntry(Entry, Catalog.Complete);
                        continue;
                    }

                    if (Active >= MaxInstalledProfiles)
                        continue;
                    Active++;

                    int Index = Library.RemovedInstalled.FindIndex(Model => BaseComparer.Equals(Model.InstalledBase, Base) &&
                        Model.InstalledId == Entry.Id);
                    Profile Model = Index < 0 ? new Profile() : Library.RemovedInstalled[Index];
                    if (Index >= 0)
                        Library.RemovedInstalled.RemoveAt(Index);
                    Model.Source = ProfileSource.Installed;
                    Model.InstalledBase = Base;
                    Model.InstalledId = Entry.Id;
                    Model.InstalledView = Entry.View;
                    Model.InstalledKey = Entry.Key;
                    ProfileViewModel Added = new(Model, this);
                    Added.ApplyInstalledEntry(Entry, Catalog.Complete);
                    Added.Rebuild(Schema);
                    Library.Profiles.Add(Model);
                    Profiles.Add(Added);
                    Changed = true;
                }

                if (Catalog.Complete)
                {
                    long Now = Environment.TickCount64;
                    foreach (ProfileViewModel Profile in Existing.Values)
                    {
                        if (!InstalledMissing.TryGetValue(Profile, out long Since))
                            InstalledMissing.Add(Profile, Now);
                        else if (!Profile.IsRunning && Now - Since >= 10000)
                        {
                            InstalledMissing.Remove(Profile);
                            Profiles.Remove(Profile);
                            Library.Profiles.Remove(Profile.Model);
                            Library.RemovedInstalled.Add(Profile.Model);
                            if (Library.RemovedInstalled.Count > LibraryStore.MaxRemovedInstalled)
                                Library.RemovedInstalled.RemoveAt(0);
                            Profile.Discard();
                            Changed = true;
                        }
                    }
                }
            }
            finally
            {
                ApplyingCatalog = false;
            }

            if (!Changed)
                return;
            RefreshLibrary();
            if (Selected == null || Selected.IsDiscarded)
            {
                SelectProfile(ProfilesForSelectedBase().FirstOrDefault());
                if (Page == PageKind.Profile)
                    CurrentPageKind = PageKind.Library;
            }
            Save();
        }

        public void Uninstall(ProfileViewModel Profile)
        {
            if (BrovanExecutable is not string Executable || System.IO.Path.GetDirectoryName(Executable) is not string Base ||
                !BaseComparer.Equals(Profile.Model.InstalledBase, Base) || Profile.Model.UninstallExecutable is not string Image ||
                !(Profile.Model.MsiUninstall ? IsWindowsInstallerRemoval(Base, Image, Profile.Model.UninstallArguments)
                    : InstalledProgramsFingerprint.ContainsVirtualFile(Base, Image)))
            {
                ReportProblem("The uninstaller is unavailable in this Brovan installation.");
                return;
            }

            if (Profile.IsRunning || Occupied)
            {
                ReportProblem("Wait for the current operation to finish before uninstalling.");
                return;
            }

            Profile Command = new()
            {
                Executable = Image, Arguments = Profile.Model.UninstallArguments ?? string.Empty, Settings = Profile.Model.Settings
            };
            List<string> Arguments = BrovanHost.LaunchArguments(Command, Library.Defaults, Schema, Setup.HypervisorAvailable);
            _ = RunTool("Uninstalling " + Profile.Name, Arguments);
        }

        // The guest's own msiexec removes the product named by its code, and nothing else runs.
        private static bool IsWindowsInstallerRemoval(string Base, string Image, string? Arguments)
        {
            if (!string.Equals(System.IO.Path.GetFileName(Image), "msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
                Arguments == null || !Arguments.StartsWith("/x ", StringComparison.Ordinal) || !Guid.TryParseExact(Arguments[3..], "B", out _))
                return false;

            if (InstalledProgramsFingerprint.ContainsVirtualFile(Base, Image))
                return true;

            string? SystemProgram = InstalledProgramsFingerprint.FindSystemProgram(Base, "msiexec.exe");
            return SystemProgram != null && string.Equals(System.IO.Path.GetFullPath(Image), SystemProgram,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }

        private async Task LoadSchema()
        {
            int Generation = ++SchemaGeneration;
            SettingEntry[] Loaded = Array.Empty<SettingEntry>();
            string Status;

            if (BrovanExecutable == null)
            {
                Status = "Brovan was not found, so its settings cannot be shown. Go to Setup to locate it.";
            }
            else
            {
                try
                {
                    Loaded = await SettingSchema.LoadAsync(BrovanExecutable);
                    Status = string.Empty;
                }
                catch (Exception Error)
                {
                    Status = Error.Message;
                }
            }

            if (Generation != SchemaGeneration)
                return;

            Schema = Loaded;
            SchemaDefaults = new Dictionary<string, string>(Loaded.Length);
            foreach (SettingEntry Entry in Loaded)
                SchemaDefaults[Entry.Key] = Entry.DefaultText;

            SchemaStatus = Status;
            Rebuild();
        }

        public void Rebuild()
        {
            Settings.Rebuild(Schema);
            foreach (ProfileViewModel Profile in Profiles)
                Profile.Rebuild(Schema);
        }

        public void DefaultsChanged()
        {
            Settings.RefreshRows();
            foreach (ProfileViewModel Profile in Profiles)
                Profile.RefreshRows();
        }

        private async Task AddProfile()
        {
            string? Picked = await Dialogs.PickProgramAsync("Choose a program to add");
            if (Picked != null)
                AddProfileFromPath(Picked);
        }

        public void AddDroppedFiles(IEnumerable<string> Paths)
        {
            foreach (string Path in Paths.OrderBy(IsInstallerPackage))
            {
                if (PackagePromptVisible)
                    ReportProblem(System.IO.Path.GetFileName(Path) + " was not added. Add one Windows Installer package at a time.");
                else if (BrovanHost.IsProgram(Path) || IsInstallerPackage(Path) || IsArchive(Path))
                    AddProfileFromPath(Path);
                else
                    ReportProblem(System.IO.Path.GetFileName(Path) + " was not added. It is not a Windows or Linux program, or it could not be read.");
            }
        }

        private static readonly string[] ArchiveExtensions = { ".zip", ".rar", ".7z", ".gz", ".xz", ".iso", ".wim", ".esd" };

        private static bool IsArchive(string Path) =>
            Array.Exists(ArchiveExtensions, Extension => Path.EndsWith(Extension, StringComparison.OrdinalIgnoreCase)) && !BrovanHost.IsProgram(Path);

        // A Windows Installer package is not a program to keep. Its setup runs once, and what it installs joins the library.
        private static bool IsInstallerPackage(string Path) =>
            string.Equals(System.IO.Path.GetExtension(Path), ".msi", StringComparison.OrdinalIgnoreCase) && System.IO.File.Exists(Path);

        private string? PendingPackage;

        public bool PackagePromptVisible => PendingPackage != null;

        public string PackagePromptTitle => PendingPackage == null ? string.Empty : "Install " + System.IO.Path.GetFileNameWithoutExtension(PendingPackage) + "?";

        public string PackagePromptMessage => PendingPackage == null ? string.Empty :
            System.IO.Path.GetFileName(PendingPackage) + " is a Windows Installer package. Brovan runs its setup now, and the program it installs appears in your library.";

        private void SetPendingPackage(string? Path)
        {
            PendingPackage = Path;
            Raise(nameof(PackagePromptVisible));
            Raise(nameof(PackagePromptTitle));
            Raise(nameof(PackagePromptMessage));
        }

        private void InstallPendingPackage()
        {
            string? Package = PendingPackage;
            SetPendingPackage(null);
            if (Package == null)
                return;

            string Name = System.IO.Path.GetFileNameWithoutExtension(Package);
            if (BrovanExecutable == null)
            {
                ReportProblem("Brovan was not found. Open Setup and locate it first.");
                ShowSetup();
                return;
            }

            if (Occupied)
            {
                ReportProblem("Wait for the current operation to finish before installing " + Name + ".");
                return;
            }

            Setup.Refresh();
            if (Setup.NeedsSystemFiles)
            {
                CurrentPageKind = PageKind.Setup;
                ReportProblem(Name + " needs the Windows system files. Install them here, then add the package again.");
                return;
            }

            Profile Command = new() { Executable = Package };
            List<string> Arguments = BrovanHost.LaunchArguments(Command, Library.Defaults, Schema, Setup.HypervisorAvailable);
            _ = RunTool("Installing " + Name, Arguments);
        }

        public void AddProfileFromPath(string Path)
        {
            if (IsInstallerPackage(Path))
            {
                SetPendingPackage(Path);
                return;
            }

            if (IsArchive(Path))
            {
                ReportProblem(System.IO.Path.GetFileName(Path) + " was not added, because it is a container of other files. Unpack it first, then add the program from inside it.");
                return;
            }

            Profile Model = new Profile
            {
                Name = BrovanHost.ProgramName(Path),
                Executable = Path,
            };
            Library.Profiles.Add(Model);

            ProfileViewModel Profile = new ProfileViewModel(Model, this);
            Profile.Rebuild(Schema);
            Profiles.Add(Profile);
            SelectedProfile = Profile;
        }

        public void Remove(ProfileViewModel Profile)
        {
            if (!Profile.IsInstalled && !Profile.IsStoreGame)
                RemoveProfile(Profile);
        }

        private void RemoveProfile(ProfileViewModel Profile)
        {
            Stop(Profile);
            var Available = ProfilesForSelectedBase().ToList();
            int Index = Available.IndexOf(Profile);
            Available.RemoveAt(Index);
            Profiles.Remove(Profile);
            Library.Profiles.Remove(Profile.Model);
            Profile.Discard();
            SaveNow();

            SelectProfile(Available.Count == 0 ? null : Available[Math.Min(Index, Available.Count - 1)]);
            CurrentPageKind = PageKind.Library;
        }

        public async Task Launch(ProfileViewModel Profile)
        {
            if (Profile.IsStarting || !CanLaunch(Profile))
                return;

            Profile.IsStarting = true;
            try
            {
                if (Profile.IsStoreGame)
                    await Downloads.Ready;
                if (CanLaunch(Profile))
                    await LaunchChecked(Profile);
            }
            finally
            {
                Profile.IsStarting = false;
            }
        }

        private async Task LaunchChecked(ProfileViewModel Profile)
        {
            if (!SchemaLoad.IsCompleted || Schema.Length == 0)
            {
                await SchemaReady();
                if (Schema.Length == 0)
                {
                    SchemaLoad = LoadSchema();
                    await SchemaReady();
                }

                if (!CanLaunch(Profile))
                    return;
            }

            if (Setup.HostIsLinux && !BrovanHost.IsLinuxProgram(Profile.Executable))
            {
                Setup.Refresh();
                if (Setup.NeedsSystemFiles && (!await InstallSystemFiles(Profile) || !CanLaunch(Profile)))
                    return;
            }

            if (Schema.Length == 0)
                ReportProblem(Profile.Name + " starts with Brovan's own defaults, because Brovan's settings could not be read. " + SchemaStatus);

            Start(Profile);
        }

        private bool CanLaunch(ProfileViewModel Profile)
        {
            if (Running.ContainsKey(Profile) || Profile.IsDiscarded)
                return false;

            if (BrovanExecutable == null)
            {
                ReportProblem("Brovan was not found. Open Setup and locate it first.");
                ShowSetup();
                return false;
            }

            if (Profile.IsInstalled && (!BaseComparer.Equals(Profile.Model.InstalledBase, System.IO.Path.GetDirectoryName(BrovanExecutable)) ||
                !InstalledProgramsFingerprint.ContainsGuestFile(Profile.Model.InstalledBase!, Profile.Executable)))
            {
                ReportProblem("The installed program is unavailable in this Brovan installation.");
                return false;
            }

            if (Profile.StoreBlock is string Block)
            {
                ReportProblem(Block);
                return false;
            }

            Profile.CheckFile();
            if (Profile.ExecutableMissing)
            {
                ReportProblem("The program file does not exist: " + Profile.Executable);
                return false;
            }

            return true;
        }

        private async Task SchemaReady()
        {
            while (!SchemaLoad.IsCompleted)
                await SchemaLoad;
        }

        private async Task<bool> InstallSystemFiles(ProfileViewModel Profile)
        {
            CurrentPageKind = PageKind.Setup;
            if (!Setup.LicenseAccepted)
            {
                ReportProblem(Profile.Name + " needs the Windows system files. Confirm the Windows license here, then choose a Windows 11 ISO.");
                return false;
            }

            if (Setup.IsBusy)
            {
                ReportProblem(Profile.Name + " needs the Windows system files. Launch it again when the running setup task ends.");
                return false;
            }

            return await Setup.InstallSystemFilesAsync();
        }

        public event Action? Started;
        public event Action? AllEnded;

        private void Start(ProfileViewModel Profile)
        {
            List<string> Arguments = BrovanHost.LaunchArguments(Profile.Model, Library.Defaults, Schema, Setup.HypervisorAvailable);
            string Executable = BrovanExecutable!;
            string Session = Brovan.Core.Helpers.SessionIdentity.NewId();
            Process? Child = StartBrovan(Executable, Arguments, BackendWarning(Profile.Model), Code =>
            {
                if (Running.Remove(Profile, out Process? Ended))
                    Drafts.Remove(Ended);
                RunningProfiles.Remove(Profile);
                bool Stopped = StoppedByUser.Remove(Profile);
                Profile.IsRunning = false;
                Downloads.FinishStaged();
                RunRecord Run = Profile.RecordRun(Code, Stopped, Session);
                RanWell = (Code == 0 || Stopped) && Run.Seconds >= GoodRun.TotalSeconds;
                _ = DescribeRun(Profile, Run, Executable);
                RequestInstalledCatalog();
                Profile.LastExitCode = Stopped ? 0 : Code;
                LastRunFailed = !Stopped && Code != 0;
                string At = " at " + DateTime.Now.ToString("HH:mm");
                LastRun = Stopped ? Profile.Name + " stopped" + At : Code == 0 ? Profile.Name + " finished" + At : Profile.Name + " " + ExitText.Of(Code) + At;
                Output.WriteLine(LastRunFailed ? "[-] " + Profile.Name + " " + ExitText.Of(Code) + "." : "[*] " + Profile.Name + (Stopped ? " stopped." : " finished."));
                if (LastRunFailed)
                    Output.IsOpen = true;

                if (Running.Count == 0)
                {
                    OutputViewModel.ReleaseMemory();
                    AllEnded?.Invoke();
                }
            }, Session);

            if (Child == null)
                return;

            Running[Profile] = Child;
            RunningProfiles.Add(Profile);
            if (!IsProfilePage)
                SelectProfile(Profile);
            Started?.Invoke();
            Profile.Model.LastLaunched = DateTime.Now;
            Profile.IsRunning = true;
            RefreshLibrary();
            Save();
            UpdateStatus();
        }

        private static string? RenderScaleProblem(string? State) => State switch
        {
            null => null,
            "no-xrender" => "Install libXrender.",
            _ => "It does not work with this program here.",
        };

        // Exited runs on the UI thread.
        private async Task DescribeRun(ProfileViewModel Profile, RunRecord Run, string Executable)
        {
            try
            {
                string Json = await BrovanHost.QueryAsync(Executable, "--list-runs", Run.Session!);
                List<RunListing>? Runs = JsonSerializer.Deserialize(Json, LibraryJsonContext.Default.ListRunListing);
                RunListing? Found = Runs?.Find(Listing => Listing.Session == Run.Session);
                if (Found == null)
                {
                    Run.Session = null;
                    Profile.RunDescribed();
                    return;
                }

                Run.Outcome = Found.Outcome?.Summary ?? "Ended before Brovan recorded why";
                if (RenderScaleProblem(Found.RenderScale) is string Problem)
                    Output.WriteLine("[*] No lower render scale for " + Profile.Name + ". " + Problem);
                Profile.RunDescribed();
                if (!Run.Stopped && (Found.LackedDirect3D12 || (Found.Outcome?.Crashed ?? Run.ExitCode != 0)))
                {
                    Profile.ShowCrash(Run, Found.Outcome, Found.Direct3D12);
                    if (Found.Outcome?.Message != null && !Profile.IsDiscarded)
                        SelectedProfile = Profile;
                }
                Save();
            }
            catch (Exception Error)
            {
                if (!Run.Stopped)
                    ReportProblem("Could not read how " + Profile.Name + " ended. " + Error.Message);
            }
        }

        private string? RunsDirectory => BrovanExecutable == null ? null
            : System.IO.Path.Combine(System.IO.Path.GetDirectoryName(BrovanExecutable)!, "logs", "runs");

        public void OpenRunLog(string Session)
        {
            string? Directory = RunsDirectory;
            if (Directory == null)
                return;

            string Folder = System.IO.Path.Combine(Directory, System.IO.Path.GetFileName(Session));
            if (System.IO.Directory.Exists(Folder))
                BrovanHost.OpenExternal(Folder);
            else
                ReportProblem("The logs of this run were removed to stay within the log budget.");
        }

        public async Task ExportRunReport(string Session)
        {
            if (BrovanExecutable == null)
                return;

            string Downloads = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            string Folder = System.IO.Directory.Exists(Downloads) ? Downloads : System.IO.Path.GetDirectoryName(BrovanExecutable)!;
            string Zip = System.IO.Path.Combine(Folder, "brovan-report-" + System.IO.Path.GetFileName(Session) + ".zip");
            try
            {
                await BrovanHost.QueryAsync(BrovanExecutable, "--export-report", Session, Zip);
            }
            catch (InvalidOperationException)
            {
                ReportProblem("Brovan could not write the report to " + Folder + ".");
                return;
            }

            Output.WriteLine("[*] Report saved to " + Zip);
            BrovanHost.OpenExternal(Folder);
        }

        private Process? StartBrovan(string Executable, IReadOnlyList<string> Arguments, string Warning, Action<int> Exited,
            string? Session = null)
        {
            Output.WriteLine(string.Empty);
            Output.WriteLine("> " + BrovanHost.CommandLine(Executable, Arguments));
            if (Warning.Length != 0)
                Output.WriteLine("[!] " + Warning);

            try
            {
                return BrovanHost.Start(Executable, Arguments, Output.Write, Code => Dispatcher.UIThread.Post(() =>
                {
                    Exited(Code);
                    UpdateStatus();
                }), Session);
            }
            catch (Exception Error)
            {
                ReportProblem("Could not start Brovan: " + Error.Message);
                return null;
            }
        }

        private void UpdateStatus()
        {
            if (Running.Count == 0)
                Output.Status = ToolTitle ?? LastRun ?? OutputViewModel.NothingRan;
            else
                Output.Status = (ToolTitle != null ? ToolTitle + ". " : string.Empty) + "Running " + string.Join(", ", RunningNames());

            Output.StatusIsProblem = Running.Count == 0 && ToolTitle == null && LastRunFailed;
            RaiseInput();
        }

        // A line that was typed for one program must not go to another.
        private void RaiseInput()
        {
            Process? Target = InputTarget();
            if (Target != DraftOwner)
            {
                if (DraftOwner != null && (DraftOwner == Tool || Running.ContainsValue(DraftOwner)))
                    Drafts[DraftOwner] = Output.Input;
                Output.Input = Target != null && Drafts.Remove(Target, out string? Draft) ? Draft : string.Empty;
                DraftOwner = Target;
            }

            Raise(nameof(CanSendInput));
            Raise(nameof(InputPlaceholder));
            Raise(nameof(InputPrompt));
        }

        private Process? Tool
        {
            get => ToolProcess;
            set
            {
                ToolProcess = value;
                Setup.RefreshCommands();
            }
        }

        public bool ToolRunning => ToolProcess != null;
        private bool Occupied => ToolRunning || Setup.CopyingRegistry;
        public bool HasRunning => Running.Count != 0 || Tool != null;
        public bool CanSendInput => InputTarget() != null;
        public string InputPlaceholder => CanSendInput ? "Type a line and press Enter" : "Start the program to send it input";
        public string InputPrompt => !CanSendInput ? ">" : (ToolTitle ?? Selected?.Name) + " >";

        private List<string> RunningNames()
        {
            List<string> Names = new List<string>(Running.Count + 1);
            foreach (ProfileViewModel Profile in Running.Keys)
                Names.Add(Profile.Name);

            return Names;
        }

        public string StopWarning()
        {
            List<string> Names = RunningNames();
            if (ToolTitle != null)
                Names.Insert(0, ToolTitle);

            return string.Join(", ", Names) + (Names.Count == 1 ? " is still running. Closing Brovan stops it." : " are still running. Closing Brovan stops them.");
        }

        public void Stop(ProfileViewModel Profile)
        {
            if (!Running.TryGetValue(Profile, out Process? Child))
                return;

            StoppedByUser.Add(Profile);
            Kill(Child);
        }

        private readonly HashSet<ProfileViewModel> StoppedByUser = new HashSet<ProfileViewModel>();

        public string BackendLabel(Profile Model)
        {
            string Value = BrovanHost.ChosenValue(Model, Library.Defaults, BrovanHost.BackendKey)
                ?? BrovanHost.LauncherDefault(BrovanHost.BackendKey, Setup.HypervisorAvailable) ?? string.Empty;
            return SettingLabels.ChoiceLabel(BrovanHost.BackendKey, Value.Trim().ToLowerInvariant());
        }

        // A child with no window of its own cannot be reached once the launcher goes.
        public void StopAll()
        {
            Accounts.Service.End();
            foreach (Process Child in Running.Values)
                Kill(Child);

            Running.Clear();

            if (Tool != null)
            {
                Kill(Tool);
                Tool = null;
                ToolTitle = null;
            }
        }

        private static void Kill(Process Child)
        {
            try
            {
                Child.Kill(true);
            }
            catch (Exception)
            {
            }
        }

        private Process? InputTarget()
        {
            if (Tool != null)
                return Tool;

            if (Selected != null && Running.TryGetValue(Selected, out Process? Child))
                return Child;

            return null;
        }

        public Task<int> RunTool(string Title, IReadOnlyList<string> Arguments, bool ShowOutput = true)
        {
            if (BrovanExecutable == null)
                return Task.FromResult(-1);

            if (Occupied)
            {
                ReportProblem("Wait for the current operation to finish first.");
                return Task.FromResult(-1);
            }

            TaskCompletionSource<int> Done = new TaskCompletionSource<int>();
            Output.IsOpen |= ShowOutput;
            Tool = StartBrovan(BrovanExecutable, Arguments, string.Empty, Code =>
            {
                Tool = null;
                ToolTitle = null;
                Output.WriteLine(Code == 0 ? "[+] Done." : "[-] Failed with code " + Code + ".");
                Done.TrySetResult(Code);
                RequestInstalledCatalog();
            });

            if (Tool == null)
                return Task.FromResult(-1);

            ToolTitle = Title;
            UpdateStatus();
            return Done.Task;
        }
    }
}
