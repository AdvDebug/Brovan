namespace BrovanGUI.ViewModels
{
    public enum LibraryTab
    {
        All,
        Installed,
        Added,
    }

    public sealed record ContinueRow(ProfileViewModel Profile);

    public sealed record HeadRow(LibraryViewModel Library, string Count);

    public sealed record TileRow(ProfileViewModel[] Profiles, int Columns);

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
        public ProfileViewModel? Opened { get; set; }

        public bool HasSearch => Search.Length != 0;
        public bool NothingFound => RowList.Count == 0;
        public string NothingText => "Nothing called \u201C" + Search.Trim() + "\u201D";
        public bool SortsByRecent => Owner.Library.SortByRecent;
        public string SortText => SortsByRecent ? "Sorted by last launch" : "Sorted by name";
        public ProfileViewModel? Featured => (RowList.FirstOrDefault() as ContinueRow)?.Profile;
        public bool ShowTabs => BothKinds;
        public bool ShowTitle => !BothKinds;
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

        private void ShowTab(LibraryTab Next)
        {
            Tab = Next;
            RaiseTabs();
            Refresh();
        }

        private void RaiseTabs()
        {
            Raise(nameof(IsAll));
            Raise(nameof(IsInstalled));
            Raise(nameof(IsAdded));
        }

        public void Refresh()
        {
            List<ProfileViewModel> All = Owner.ProfilesForSelectedBase().ToList();
            bool Both = All.Exists(Profile => Profile.IsInstalled) && All.Exists(Profile => !Profile.IsInstalled);
            if (Both != BothKinds)
            {
                BothKinds = Both;
                Raise(nameof(ShowTabs));
                Raise(nameof(ShowTitle));
            }

            if (!Both && Tab != LibraryTab.All)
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
            List<ProfileViewModel> Shown = All.FindAll(Profile => (Tab == LibraryTab.All || Profile.IsInstalled == (Tab == LibraryTab.Installed))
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
                    + (Tab == LibraryTab.Installed ? " installed inside Brovan" : Tab == LibraryTab.Added ? " added from files" : string.Empty)));
            for (int i = 0; i < Shown.Count; i += ColumnCount)
                Next.Add(new TileRow(Shown.GetRange(i, Math.Min(ColumnCount, Shown.Count - i)).ToArray(), ColumnCount));

            if (SameRows(Next, RowList))
                return;

            Rows = Next;
            Raise(nameof(NothingFound));
        }

        private static bool SameRows(List<object> Next, List<object> Old)
        {
            if (Next.Count != Old.Count)
                return false;

            for (int i = 0; i < Next.Count; i++)
            {
                bool Same = Next[i] is TileRow Row && Old[i] is TileRow Before
                    ? Row.Columns == Before.Columns && Row.Profiles.AsSpan().SequenceEqual(Before.Profiles)
                    : Next[i].Equals(Old[i]);
                if (!Same)
                    return false;
            }

            return true;
        }
    }
}
