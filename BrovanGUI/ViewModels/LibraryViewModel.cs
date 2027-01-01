namespace BrovanGUI.ViewModels
{
    public enum LibraryTab
    {
        All,
        Store,
        Installed,
        Added,
    }

    public sealed record ContinueRow(ProfileViewModel Profile);

    public sealed record HeadRow(LibraryViewModel Library, string Count, string? Note, bool Sorts);

    public sealed record TileRow(object[] Tiles, int Columns);

    public sealed class LibraryViewModel : ObservableObject
    {
        private const int RecentCount = 6;

        private readonly MainViewModel Owner;
        private string Search = string.Empty;
        private LibraryTab Tab;
        private int ColumnCount = 6;
        private List<object> RowList = new List<object>();
        private List<ProfileViewModel> RecentList = new List<ProfileViewModel>();
        private bool BothKinds;

        public LibraryViewModel(MainViewModel Owner)
        {
            this.Owner = Owner;
            AddProgramCommand = Owner.AddProfileCommand;
            ClearSearchCommand = new RelayCommand(() => SearchText = string.Empty);
            SortByNameCommand = new RelayCommand(() => SetSort(false));
            SortByRecentCommand = new RelayCommand(() => SetSort(true));
            ShowAllCommand = new RelayCommand(() => ShowTab(LibraryTab.All));
            ShowInstalledCommand = new RelayCommand(() => ShowTab(LibraryTab.Installed));
            ShowAddedCommand = new RelayCommand(() => ShowTab(LibraryTab.Added));
        }

        public AsyncCommand AddProgramCommand { get; }
        public RelayCommand ClearSearchCommand { get; }
        public RelayCommand SortByNameCommand { get; }
        public RelayCommand SortByRecentCommand { get; }
        public RelayCommand ShowAllCommand { get; }
        public RelayCommand ShowInstalledCommand { get; }
        public RelayCommand ShowAddedCommand { get; }

        public string SearchText
        {
            get => Search;
            set
            {
                if (!Set(ref Search, value ?? string.Empty))
                    return;

                Raise(nameof(HasSearch));
                Raise(nameof(NothingText));
                Refresh();
            }
        }

        public double LeftAt { get; set; }
        public object? Opened { get; set; }

        public bool HasSearch => Search.Length != 0;
        public bool NothingFound => RowList.Count == 0 && StorePanel == null;
        public StoreViewModel[] Stores => Owner.Stores;
        public StoreViewModel? ShownStore { get; private set; }
        public object? StorePanel => ShownStore?.Panel;
        public bool ShowTiles => StorePanel == null;
        public string NothingText => "Nothing called \u201C" + Search.Trim() + "\u201D";
        public bool SortsByRecent => Owner.Library.SortByRecent;
        public string SortText => SortsByRecent ? "Sorted by last launch" : "Sorted by name";
        public ProfileViewModel? Featured => (RowList.FirstOrDefault() as ContinueRow)?.Profile;
        public bool ShowKinds => BothKinds;
        public bool IsAll => Tab == LibraryTab.All;
        public bool IsInstalled => Tab == LibraryTab.Installed;
        public bool IsAdded => Tab == LibraryTab.Added;

        public List<object> Rows
        {
            get => RowList;
            private set => Set(ref RowList, value);
        }

        public List<ProfileViewModel> Recent
        {
            get => RecentList;
            private set => Set(ref RecentList, value);
        }

        public bool HasRecent => RecentList.Count != 0;

        public int Columns
        {
            get => ColumnCount;
            set
            {
                if (Set(ref ColumnCount, Math.Max(1, value)))
                    Refresh();
            }
        }

        private void SetSort(bool Recent)
        {
            Owner.Library.SortByRecent = Recent;
            Owner.Save();
            Raise(nameof(SortsByRecent));
            Raise(nameof(SortText));
            Refresh();
        }

        public void ShowStore(StoreViewModel Store) => ShowTab(LibraryTab.Store, Store);

        private void ShowTab(LibraryTab Next, StoreViewModel? Store = null)
        {
            Tab = Next;
            ShownStore = Store;
            RaiseTabs();
            Refresh();
            Owner.LibraryTabChanged();
            _ = ShownStore?.Load();
        }

        private void RaiseTabs()
        {
            Raise(nameof(IsAll));
            Raise(nameof(IsInstalled));
            Raise(nameof(IsAdded));
            foreach (StoreViewModel Store in Stores)
                Store.ShownChanged();
        }

        public void Refresh()
        {
            List<ProfileViewModel> All = Owner.ProfilesForSelectedBase().ToList();
            bool Both = All.Exists(Profile => Profile.IsInstalled) && All.Exists(IsAddedProgram);
            if (Both != BothKinds)
            {
                BothKinds = Both;
                Raise(nameof(ShowKinds));
            }

            if (!Both && Tab is LibraryTab.Installed or LibraryTab.Added)
            {
                Tab = LibraryTab.All;
                RaiseTabs();
            }

            List<ProfileViewModel> Launched = All.Where(Profile => Profile.Model.LastLaunched != null)
                .OrderByDescending(Profile => Profile.Model.LastLaunched).Take(RecentCount).ToList();
            if (!Launched.SequenceEqual(RecentList))
            {
                Recent = Launched;
                Raise(nameof(HasRecent));
            }

            string Wanted = Search.Trim();
            if (ShownStore is StoreViewModel Store)
            {
                ShowGames(Store, Wanted);
                return;
            }

            List<ProfileViewModel> Shown = All.FindAll(Profile => (Tab == LibraryTab.All || (Tab == LibraryTab.Installed ? Profile.IsInstalled : IsAddedProgram(Profile)))
                && (Wanted.Length == 0 || Profile.Name.Contains(Wanted, StringComparison.OrdinalIgnoreCase)));
            if (Owner.Library.SortByRecent)
                Shown = Shown.OrderByDescending(Profile => Profile.Model.LastLaunched).ToList();
            else
                Shown.Sort((Left, Right) => string.Compare(Left.Name, Right.Name, StringComparison.CurrentCultureIgnoreCase));

            List<object> Next = new List<object>();
            if (Tab == LibraryTab.All && Wanted.Length == 0 && Launched.Count != 0)
                Next.Add(new ContinueRow(Launched[0]));
            if (Shown.Count != 0)
                Next.Add(new HeadRow(this, (Shown.Count == 1 ? "1 program" : Shown.Count + " programs")
                    + (Tab == LibraryTab.Installed ? " installed inside Brovan" : Tab == LibraryTab.Added ? " added from files" : string.Empty), null, true));
            Show(Next, Shown);
        }

        private static bool IsAddedProgram(ProfileViewModel Profile) => !Profile.IsInstalled && !Profile.IsStoreGame;

        private void ShowGames(StoreViewModel Store, string Wanted)
        {
            List<StoreGameViewModel> Games = Store.Games.FindAll(Game => Wanted.Length == 0 || Game.Name.Contains(Wanted, StringComparison.OrdinalIgnoreCase));
            Games.Sort((Left, Right) => string.Compare(Left.Name, Right.Name, StringComparison.CurrentCultureIgnoreCase));
            Dictionary<string, ProfileViewModel> Installed = new Dictionary<string, ProfileViewModel>();
            foreach (ProfileViewModel Profile in Owner.Profiles)
            {
                if (Profile.Model.Store is { } Kept && Kept.Id == Store.Id)
                    Installed.TryAdd(Kept.App, Profile);
            }

            List<object> Shown = Games.ConvertAll<object>(Game => (object?)Installed.GetValueOrDefault(Game.App) ?? Game);
            List<object> Next = new List<object>();
            if (Shown.Count != 0)
                Next.Add(new HeadRow(this, Store.CountText, Store.CountNote, false));
            Show(Next, Shown);
        }

        private void Show<T>(List<object> Next, List<T> Tiles) where T : class
        {
            for (int i = 0; i < Tiles.Count; i += ColumnCount)
                Next.Add(new TileRow(Tiles.GetRange(i, Math.Min(ColumnCount, Tiles.Count - i)).ToArray<object>(), ColumnCount));

            if (!SameRows(Next, RowList))
                Rows = Next;
            Raise(nameof(NothingFound));
            Raise(nameof(StorePanel));
            Raise(nameof(ShowTiles));
        }

        private static bool SameRows(List<object> Next, List<object> Old)
        {
            if (Next.Count != Old.Count)
                return false;

            for (int i = 0; i < Next.Count; i++)
            {
                bool Same = Next[i] is TileRow Row && Old[i] is TileRow Before
                    ? Row.Columns == Before.Columns && Row.Tiles.AsSpan().SequenceEqual(Before.Tiles)
                    : Next[i].Equals(Old[i]);
                if (!Same)
                    return false;
            }

            return true;
        }
    }
}
