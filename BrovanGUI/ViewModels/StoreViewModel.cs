using System.Text.Json.Nodes;
using BrovanGUI.Models;

namespace BrovanGUI.ViewModels
{
    public abstract class StoreSignInViewModel : ObservableObject
    {
        public abstract void Start();

        public virtual void Stop()
        {
        }
    }

    public sealed record StoreKind(string Id, string Title, string FullTitle, string Invitation, string Disclaimer, string BadCode, string? GamePage,
        Func<StoreAccounts, StoreViewModel, StoreSignInViewModel> SignIn)
    {
        public static readonly StoreKind[] All =
        {
            new StoreKind("steam", "Steam", "Steam",
                "Sign in to see the games you own and download them here.",
                "Brovan is not an official Valve app.",
                "Steam did not accept that code. Check it and try again.",
                "https://store.steampowered.com/app/",
                (Accounts, Store) => new SteamSignInViewModel(Accounts, Store)),
            new StoreKind("epic", "Epic", "Epic Games",
                "Sign in on Epic's page to see the games you own. Brovan never sees your password.",
                "Brovan is not an official Epic Games app.",
                "Epic did not accept that code. A code works once and only for a few minutes, so open the page again for a new one.",
                null,
                (Accounts, Store) => new EpicSignInViewModel(Accounts, Store)),
        };
    }

    public sealed class StoreGameViewModel : ObservableObject
    {
        private static readonly ArtShelf Covers = new ArtShelf(160, 384, true);
        private static readonly ArtShelf Heroes = new ArtShelf(2, 1400, false);

        private readonly LazyArt HeroArtwork = new LazyArt(Heroes);
        private string Title = string.Empty;

        public StoreGameViewModel(StoreViewModel Store, string App)
        {
            this.Store = Store;
            this.App = App;
            HeroArtwork.Changed += () =>
            {
                Raise(nameof(Hero));
                Raise(nameof(HasHero));
            };
            OpenCommand = new RelayCommand(() => Store.Open(this));
            StorePageCommand = new RelayCommand(() => BrovanHost.OpenExternal(Store.Kind.GamePage + App));
        }

        public StoreViewModel Store { get; }
        public string App { get; }
        public LazyArt Cover { get; } = new LazyArt(Covers);
        public Avalonia.Media.Imaging.Bitmap? Hero => HeroArtwork.Value;
        public bool HasHero => HeroArtwork.Exists;
        public RelayCommand OpenCommand { get; }
        public RelayCommand StorePageCommand { get; }
        public RelayCommand BackCommand => Store.BackCommand;
        public bool HasStorePage => Store.Kind.GamePage != null;

        public string Name
        {
            get => Title;
            private set
            {
                if (Set(ref Title, value))
                    Raise(nameof(Initial));
            }
        }

        public string Initial => ProfileViewModel.InitialsOf(Name);
        public string TileText => "Not installed";
        public string StateText => "In your " + Store.Title + " library, not installed";

        public void Read(JsonObject Game)
        {
            Name = Game.Text("title");
            string Wide = Game.Text("cover"), Tall = Game.Text("tall"), Back = Game.Text("hero");
            Cover.Point(Address(Tall.Length != 0 ? Tall : Wide));
            HeroArtwork.Point(Address(Back.Length != 0 ? Back : Wide));
        }

        private static string? Address(string Source) => StoreCovers.IsAddress(Source) ? Source : null;
    }

    public sealed class StoreViewModel : ObservableObject
    {
        private const long ForceMilliseconds = 30_000;

        private readonly MainViewModel Owner;
        private readonly StoreAccounts Accounts;
        private List<StoreGameViewModel> GameList = new List<StoreGameViewModel>();
        private StoreSignInViewModel? SignInValue;
        private string? ProblemValue;
        private bool LoadingValue;
        private int Left;
        private bool Incomplete;
        private int Generation;
        private long Forced = -ForceMilliseconds;

        public StoreViewModel(MainViewModel Owner, StoreAccounts Accounts, StoreKind Kind)
        {
            this.Owner = Owner;
            this.Accounts = Accounts;
            this.Kind = Kind;
            ShowCommand = new RelayCommand(() => Owner.ShowStore(this));
            SignInCommand = new RelayCommand(StartSignIn);
            CancelCommand = new RelayCommand(EndSignIn);
            SignOutCommand = new AsyncCommand(() => Accounts.Call(Id, "signOut"), Owner.ReportError);
            AgainCommand = new RelayCommand(() => _ = Load());
            Accounts.Changed += Which =>
            {
                if (Which == Id)
                    AccountChanged();
            };
        }

        public StoreKind Kind { get; }
        public string Id => Kind.Id;
        public string Title => Kind.Title;
        public string ShowTip => "Your " + Title + " games";
        public bool IsShown => Owner.Home?.ShownStore == this;
        public RelayCommand ShowCommand { get; }
        public RelayCommand SignInCommand { get; }
        public RelayCommand CancelCommand { get; }
        public AsyncCommand SignOutCommand { get; }
        public RelayCommand AgainCommand { get; }
        public RelayCommand BackCommand => Owner.ShowLibraryCommand;

        public bool SignedIn => Accounts.SignedIn(Id);
        public bool SignedOut => !SignedIn;
        public string AccountText => !SignedIn ? "Not signed in"
            : (Accounts.Name(Id) is { Length: > 0 } Name ? "Signed in as " + Name : "Signed in")
                + (OperatingSystem.IsWindows() ? string.Empty : " \u00b7 Kept in a file that only you can read");

        public List<StoreGameViewModel> Games
        {
            get => GameList;
            private set => Set(ref GameList, value);
        }

        public StoreSignInViewModel? SignIn
        {
            get => SignInValue;
            private set
            {
                if (Set(ref SignInValue, value))
                    RaisePanel();
            }
        }

        public object? Panel => SignIn != null ? SignIn : (SignedIn && Games.Count != 0 ? null : this);

        public string PanelTitle => !SignedIn ? "Play your " + Title + " games in Brovan"
            : LoadingValue ? "Loading your " + Title + " games\u2026"
            : ProblemValue != null ? "Your " + Title + " games did not load" : "No Windows games in this " + Title + " account yet";

        public string PanelText => !SignedIn ? Kind.Invitation : ProblemValue ?? string.Empty;

        public string? PanelKey => !SignedIn ? "Sign in with " + Title : LoadingValue ? null : "Try again";
        public RelayCommand PanelCommand => SignedIn ? AgainCommand : SignInCommand;
        public string? PanelNote => SignedIn ? null : Kind.Disclaimer;

        public string CountText => (Games.Count == 1 ? "1 game" : Games.Count + " games") + " in your " + Title + " library";
        public string? CountNote => ProblemValue != null ? ProblemValue
            : Left > 0 ? "Loading " + Left + " more\u2026" : Incomplete ? Title + " did not answer for all of them" : null;

        public void Open(StoreGameViewModel Game) => Owner.OpenGame(Game);

        public void ShownChanged() => Raise(nameof(IsShown));

        private void StartSignIn()
        {
            Owner.ShowStore(this);
            if (SignedIn || SignIn != null)
                return;

            SignIn = Kind.SignIn(Accounts, this);
            SignIn.Start();
        }

        private void EndSignIn()
        {
            StoreSignInViewModel? Ending = SignIn;
            SignIn = null;
            Ending?.Stop();
            _ = Load();
        }

        public async Task Load()
        {
            if (!SignedIn || SignIn != null || LoadingValue)
                return;

            int Mine = Generation;
            LoadingValue = true;
            RaisePanel();
            try
            {
                if (Games.Count == 0 && !Take(await Accounts.CallCached(Id, "libraryCached"), Mine))
                    ProblemValue = null;

                bool Force = Environment.TickCount64 - Forced >= ForceMilliseconds;
                if (Force)
                    Forced = Environment.TickCount64;
                JsonObject Reply = await Accounts.Call(Id, "library", new JsonObject { ["force"] = Force });
                for (int Before = int.MaxValue; Take(Reply, Mine) && Left > 0 && Left < Before;)
                {
                    Before = Left;
                    Reply = await Accounts.Call(Id, "libraryResolve");
                }
            }
            finally
            {
                LoadingValue = false;
                Left = 0;
                RaisePanel();
            }

            if (Mine != Generation && SignedIn)
                _ = Load();
        }

        private bool Take(JsonObject Reply, int Mine)
        {
            if (Mine != Generation)
                return false;

            if (!Reply.Ok())
            {
                ProblemValue = Describe(Reply);
                RaisePanel();
                return false;
            }

            ProblemValue = null;
            Left = Reply.Number("unresolved");
            Incomplete = Reply.Number("heldBack") > 0;
            Dictionary<string, StoreGameViewModel> Known = Games.ToDictionary(Game => Game.App);
            List<StoreGameViewModel> Next = new List<StoreGameViewModel>();
            foreach (JsonNode? Node in Reply["games"] as JsonArray ?? new JsonArray())
            {
                if (Node is not JsonObject Item || Item.Text("app") is not { Length: > 0 } App || Next.Exists(Other => Other.App == App))
                    continue;

                StoreGameViewModel Game = Known.GetValueOrDefault(App) ?? new StoreGameViewModel(this, App);
                Game.Read(Item);
                Next.Add(Game);
            }

            Games = Next;
            RaisePanel();
            return true;
        }

        private void AccountChanged()
        {
            Generation++;
            ProblemValue = null;
            Forced = -ForceMilliseconds;
            Games = new List<StoreGameViewModel>();
            RaisePanel();
            Owner.StoreAccountChanged(this);
            if (SignedIn)
                EndSignIn();
        }

        private void RaisePanel()
        {
            Raise(null);
            Owner.StoreGamesChanged(this);
        }

        public string Describe(JsonObject Reply) => Reply.Text("error") switch
        {
            "network" => Title + " could not be reached. Check the connection and try again.",
            "signedOut" => "Your " + Title + " sign-in has expired. Sign in again.",
            "rateLimited" => Title + " is refusing sign-ins after too many tries. Wait a while and try again.",
            "badPassword" => Title + " did not accept that account name or password.",
            "badCode" => Kind.BadCode,
            _ => Reply.Text("message") is { Length: > 0 } Message ? Message : Title + " gave no reason.",
        };
    }
}
