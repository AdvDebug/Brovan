using System.Text.Json.Nodes;
using BrovanGUI.Models;

namespace BrovanGUI.ViewModels
{
    public sealed class DownloadViewModel : ObservableObject
    {
        private const int RateSeconds = 6;
        private static readonly ArtShelf Covers = new ArtShelf(40, 220, true);

        private readonly DownloadsViewModel Owner;
        private readonly Queue<(long At, long Applied, long Downloaded)> Samples = new Queue<(long, long, long)>();
        private string Message = string.Empty;
        private string Error = string.Empty;
        private long Bytes;
        private long Applied;
        private long Total;
        private long FinishedAt;
        private bool InPlace;
        private bool Incomplete;

        public DownloadViewModel(DownloadsViewModel Owner, string Id)
        {
            this.Owner = Owner;
            this.Id = Id;
            PauseCommand = Owner.Command("queuePause", this);
            ResumeCommand = Owner.Command("queueResume", this);
            FirstCommand = Owner.Command("queueFirst", this);
            CancelCommand = Owner.Command("queueCancel", this);
            LaunchCommand = new RelayCommand(() => Owner.ProfileOf(this)?.LaunchCommand.Execute(null));
            OpenCommand = new RelayCommand(() => Owner.Open(this));
        }

        public string Id { get; }
        public string Store { get; private set; } = string.Empty;
        public string App { get; private set; } = string.Empty;
        public string Namespace { get; private set; } = string.Empty;
        public string Item { get; private set; } = string.Empty;
        public string Title { get; private set; } = string.Empty;
        public string Root { get; private set; } = string.Empty;
        public string Kind { get; private set; } = string.Empty;
        public string State { get; private set; } = string.Empty;
        public string CoverAddress { get; private set; } = string.Empty;
        public bool SwitchAsked { get; private set; }
        public JsonObject? Installed { get; private set; }
        public LazyArt Cover { get; } = new LazyArt(Covers);
        public AsyncCommand PauseCommand { get; }
        public AsyncCommand ResumeCommand { get; }
        public AsyncCommand FirstCommand { get; }
        public AsyncCommand CancelCommand { get; }
        public RelayCommand LaunchCommand { get; }
        public RelayCommand OpenCommand { get; }

        public string Initial => ProfileViewModel.InitialsOf(Title);
        public bool IsRunning => State == "running";
        public bool IsQueued => State == "queued";
        public bool IsPaused => State == "paused";
        public bool IsFailed => State == "failed";
        public bool IsStaged => State == "staged";
        public bool IsFinishing => State == "finishing";
        public bool IsDone => State == "done";
        public bool IsPending => !IsDone && State != "canceled";
        public bool CanPause => IsRunning || IsQueued;
        public bool IsHeld => IsStaged && !SwitchAsked && Message.Length != 0;
        public bool CanResume => IsPaused || IsFailed || IsHeld;
        public bool CanGoFirst => IsQueued && Owner.Current != this;
        public bool CanCancel => IsPending && !IsFinishing && !SwitchAsked && !(IsStaged && InPlace) && !(IsFailed && Incomplete);
        public string ResumeText => IsPaused ? "Resume" : "Try again";
        public bool CanLaunch => IsDone && Owner.ProfileOf(this)?.CanLaunch == true;
        public bool ChangesFiles => !IsDone && (Kind == "repair" || InPlace || IsStaged && SwitchAsked);
        public double Fraction => Total <= 0 ? 0 : Math.Clamp((double)Applied / Total, 0, 1);
        public string PercentText => (int)(Fraction * 100) + "%";

        public string Detail => State switch
        {
            "running" => Total <= 0 ? "Getting ready\u2026" : Prefix + SizeOf(Applied) + " of " + SizeOf(Total) + Speed(),
            "queued" => Error == "network" ? "Waiting for the connection. It tries again by itself." : Message.Length != 0 ? Message
                : Applied > 0 ? "Waiting, " + PercentText + " done" : Bytes > 0 ? SizeOf(Bytes) : "Waiting",
            "paused" => Applied > 0 ? "Paused at " + PercentText : "Paused",
            "failed" => Error == "signedOut" ? "The sign-in has expired. Sign in again in Settings, then try again." : Message.Length != 0 ? Message : "The download failed.",
            "staged" => IsHeld ? "The update is not finished. " + Message : SwitchAsked ? (Message.Length != 0 ? Message : "Finishing the update\u2026") : "Downloaded. Close the game to finish the update.",
            "finishing" => "Finishing\u2026",
            "done" => (Kind == "update" ? "Updated" : Kind == "repair" ? "Repaired" : "Ready to play") + (Total > 0 ? " \u00b7 " + SizeOf(Total) : string.Empty) + " \u00b7 " + When(),
            _ => "Removing\u2026",
        };

        public string ShortDetail => IsRunning ? (Kind == "repair" ? "Repairing" : Kind == "update" ? "Updating" : "Downloading") + (Total > 0 ? ", " + PercentText : string.Empty)
            : IsPaused ? "Paused at " + PercentText : IsFailed ? "Download failed" : IsQueued ? "Waiting to download" : IsHeld ? "Update not finished" : IsStaged || IsFinishing ? "Finishing" : string.Empty;

        private string Prefix => Kind == "update" ? "Update \u00b7 " : Kind == "repair" ? "Repair \u00b7 " : string.Empty;

        private string When()
        {
            DateTime At = DateTimeOffset.FromUnixTimeSeconds(FinishedAt).LocalDateTime;
            return RunRow.Day(At) + (At.Date < DateTime.Today.AddDays(-1) ? ", " : " at ") + At.ToString("HH:mm");
        }

        private string Speed()
        {
            if (Samples.Count < 2)
                return string.Empty;

            (long At, long Applied, long Downloaded) First = Samples.Peek(), Last = Samples.Last();
            double Seconds = (Last.At - First.At) / 1000.0;
            double Written = (Last.Applied - First.Applied) / Seconds, Received = (Last.Downloaded - First.Downloaded) / Seconds;
            if (Seconds < 1 || Written <= 0)
                return string.Empty;

            double Left = (Total - Applied) / Written;
            string Rest = Left < 60 ? "less than a minute left" : Left < 3600 ? "about " + Plural((int)Math.Round(Left / 60), "minute") + " left"
                : "about " + Plural((int)Math.Round(Left / 3600), "hour") + " left";
            return (Received > 0 ? " \u00b7 " + SizeOf((long)Received) + "/s" : string.Empty) + " \u00b7 " + Rest;
        }

        private static string Plural(int Count, string Word) => Count + " " + Word + (Count == 1 ? string.Empty : "s");

        public static string SizeOf(long Bytes)
        {
            double Size = Bytes / 1024.0;
            string[] Units = { "KB", "MB", "GB", "TB" };
            int Unit = 0;
            while (Size >= 1000 && Unit < Units.Length - 1)
            {
                Size /= 1024;
                Unit++;
            }

            return Size.ToString(Unit >= 1 && Size < 100 ? "0.#" : "0") + " " + Units[Unit];
        }

        public void Read(JsonObject Entry)
        {
            string Before = State;
            Store = Entry.Text("store");
            App = Entry.Text("app");
            Namespace = Entry.Text("namespace");
            Item = Entry.Text("item");
            Title = Entry.Text("title");
            Root = Entry.Text("root");
            Kind = Entry.Text("kind");
            State = Entry.Text("state");
            Error = Entry.Text("error");
            Message = Entry.Text("message");
            CoverAddress = Entry.Text("cover");
            InPlace = Entry.Flag("inPlace");
            SwitchAsked = Entry.Flag("switchAsked");
            Incomplete = Entry.Flag("incomplete");
            Bytes = Entry.Long("bytes");
            Applied = Entry.Long("applied");
            Total = Entry.Long("total");
            FinishedAt = Entry.Long("finishedAt");
            Installed = Entry["installed"] as JsonObject;
            Cover.Point(StoreCovers.IsAddress(CoverAddress) ? CoverAddress : null);

            if (!IsRunning || Before != State)
                Samples.Clear();
            if (IsRunning)
            {
                long Now = Environment.TickCount64;
                Samples.Enqueue((Now, Applied, Entry.Long("downloaded")));
                while (Now - Samples.Peek().At > RateSeconds * 1000)
                    Samples.Dequeue();
            }

            Raise(null);
        }

        public void SwitchBegins()
        {
            SwitchAsked = true;
            Raise(null);
        }
    }

    public sealed class DownloadsViewModel : ObservableObject
    {
        private static readonly TimeSpan RetryPause = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan CheckEvery = TimeSpan.FromHours(6);
        private static readonly TimeSpan CheckOnPage = TimeSpan.FromMinutes(10);

        private readonly MainViewModel Owner;
        private readonly StoreAccounts Accounts;
        private readonly HashSet<string> Finished = new HashSet<string>();
        private List<DownloadViewModel> All = new List<DownloadViewModel>();
        private long Seen;
        private bool Watching;
        private bool Checking;
        private string? ProblemValue;
        private readonly TaskCompletionSource FirstAnswer = new TaskCompletionSource();

        public DownloadsViewModel(MainViewModel Owner, StoreAccounts Accounts)
        {
            this.Owner = Owner;
            this.Accounts = Accounts;
        }

        public DownloadViewModel? Current { get; private set; }
        public List<DownloadViewModel> Next { get; private set; } = new List<DownloadViewModel>();
        public List<ProfileViewModel> Updates { get; private set; } = new List<ProfileViewModel>();
        public List<DownloadViewModel> Done { get; private set; } = new List<DownloadViewModel>();
        public bool HasCurrent => Current != null;
        public bool HasNext => Next.Count != 0;
        public bool HasUpdates => Updates.Count != 0;
        public bool HasDone => Done.Count != 0;
        public bool IsEmpty => !HasCurrent && !HasNext && !HasUpdates && !HasDone;
        public bool IsDownloading => All.Exists(Entry => Entry.IsRunning);
        public bool IsWorthShowing => Owner.IsDownloadsPage || HasCurrent || HasUpdates || Finished.Count != 0;
        public string? BadgeText => Current is { IsRunning: true } ? Current.PercentText : Current is { IsFailed: true } ? "!" : HasUpdates ? Updates.Count.ToString() : null;

        public string? Problem
        {
            get => ProblemValue;
            private set => Set(ref ProblemValue, value);
        }

        public DownloadViewModel? Find(string Store, string App) => All.Find(Entry => Entry.Store == Store && Entry.App == App && !Entry.IsDone);

        public ProfileViewModel? ProfileOf(DownloadViewModel Entry) => Owner.StoreProfile(Entry.Store, Entry.App);

        public bool Holds(string Folder) => All.Exists(Entry => !Entry.IsDone && string.Equals(Entry.Root, Folder, StringComparison.OrdinalIgnoreCase));

        public void Open(DownloadViewModel Entry)
        {
            if (ProfileOf(Entry) is ProfileViewModel Profile)
                Profile.OpenCommand.Execute(null);
            else
                Owner.StoreGame(Entry.Store, Entry.App)?.OpenCommand.Execute(null);
        }

        public AsyncCommand Command(string Operation, DownloadViewModel Entry) => new AsyncCommand(() => Tell(Operation, Entry.Id), Owner.ReportError);

        public void Start()
        {
            if (File.Exists(Path.Combine(StoreAccounts.Directory, "downloads.json")))
                _ = Watch();
            else
                FirstAnswer.TrySetResult();
            _ = CheckUpdates(CheckEvery);
        }

        // Until then nobody knows whether the files of a game are half changed.
        public Task Ready => FirstAnswer.Task;

        public void PageOpened()
        {
            _ = Watch();
            _ = CheckUpdates(CheckOnPage);
        }

        public async Task<string?> Add(string Store, JsonObject Game, string Kind, string Root, string Cover, long Bytes)
        {
            Game["store"] = Store;
            Game["kind"] = Kind;
            Game["root"] = Root;
            Game["cover"] = Cover;
            Game["bytes"] = Bytes;
            JsonObject Reply = await Accounts.CallWithoutAccount(Store, "queueAdd", new JsonObject { ["entry"] = Game });
            if (!Reply.Ok())
                return Reply.Text("message");

            _ = Watch();
            return null;
        }

        public Task Update(ProfileViewModel Profile) => AddInstalled(Profile, "update");

        public Task Repair(ProfileViewModel Profile) => AddInstalled(Profile, "repair");

        private async Task AddInstalled(ProfileViewModel Profile, string Kind)
        {
            StoreInstall Installed = Profile.Model.Store!;
            JsonObject Game = GameOf(Profile);
            long Bytes = 0;
            bool InPlace = false;
            if (Kind == "update")
            {
                JsonObject Facts = await Accounts.Call(Installed.Id, "prepare", new JsonObject { ["game"] = GameOf(Profile), ["root"] = Installed.Root });
                if (!Facts.Ok())
                {
                    Owner.ReportProblem(Profile.Name + " was not updated. " + Array.Find(Owner.Stores, Store => Store.Id == Installed.Id)?.Describe(Facts));
                    return;
                }

                Bytes = Facts.Long("downloadBytes");
                InPlace = Facts.Flag("older");
            }

            if ((Kind == "repair" || InPlace) && (Profile.IsRunning || Profile.IsStarting))
            {
                Owner.ReportProblem("Close " + Profile.Name + " first. This changes its files.");
                return;
            }

            Game["inPlace"] = InPlace;
            Profile.FilesChange = Kind == "repair" || InPlace;
            string? Refused = await Add(Installed.Id, Game, Kind, Installed.Root, Installed.Cover ?? string.Empty, Bytes);
            if (Refused == null)
                return;

            Profile.FilesChange = false;
            Owner.ReportProblem(Refused);
        }

        private static JsonObject GameOf(ProfileViewModel Profile) => new JsonObject
        {
            ["app"] = Profile.Model.Store!.App,
            ["namespace"] = Profile.Model.Store.Namespace,
            ["item"] = Profile.Model.Store.Item,
            ["title"] = Profile.Name,
        };

        private async Task<bool> Tell(string Operation, string Id)
        {
            JsonObject Reply = await Accounts.CallWithoutAccount(string.Empty, Operation, new JsonObject { ["id"] = Id });
            if (Reply.Ok())
                _ = Watch();
            else
                Owner.ReportProblem(Reply.Text("message"));
            return Reply.Ok();
        }

        // Each question waits in the store process until the list changes, so nothing runs while nothing happens.
        private async Task Watch()
        {
            if (Watching)
                return;

            Watching = true;
            try
            {
                do
                {
                    JsonObject Reply = await Accounts.CallWithoutAccount(string.Empty, "queueList", new JsonObject { ["seen"] = Seen });
                    if (Accounts.IsLeaving)
                        return;

                    if (Reply.Ok())
                    {
                        Problem = null;
                        Take(Reply);
                        FirstAnswer.TrySetResult();
                        continue;
                    }

                    FirstAnswer.TrySetResult();
                    Seen = 0;
                    Problem = Reply.Text("message");
                    await Task.Delay(RetryPause);
                }
                while (All.Exists(Entry => !Entry.IsDone) || Seen == 0);
            }
            finally
            {
                Watching = false;
            }
        }

        private void Take(JsonObject Reply)
        {
            Seen = Reply.Long("version");
            Dictionary<string, DownloadViewModel> Known = All.ToDictionary(Entry => Entry.Id);
            List<DownloadViewModel> Now = new List<DownloadViewModel>();
            foreach (JsonNode? Node in Reply["entries"] as JsonArray ?? new JsonArray())
            {
                if (Node is not JsonObject Entry || Entry.Text("id") is not { Length: > 0 } Id)
                    continue;

                DownloadViewModel Shown = Known.GetValueOrDefault(Id) ?? new DownloadViewModel(this, Id);
                Shown.Read(Entry);
                Now.Add(Shown);
            }

            foreach (DownloadViewModel Gone in All.Except(Now))
                Owner.StoreDownloadChanged(Gone.Store, Gone.App, null);
            All = Now;
            foreach (DownloadViewModel Entry in All)
            {
                if (Entry.IsFinishing)
                    _ = Confirm(Entry);
                Owner.StoreDownloadChanged(Entry.Store, Entry.App, Entry.IsDone ? null : Entry);
            }

            FinishStaged();
            Refresh();
        }

        private async Task Confirm(DownloadViewModel Entry)
        {
            if (!Finished.Add(Entry.Id))
                return;

            Problem = Owner.AdoptStoreGame(Entry);
            if (Problem != null || !await Tell("queueConfirm", Entry.Id))
                Finished.Remove(Entry.Id);
        }

        public void Forget(string Store, string App)
        {
            foreach (DownloadViewModel Entry in All.FindAll(Entry => Entry.Store == Store && Entry.App == App))
                _ = Tell(Entry.IsDone ? "queueClear" : "queueCancel", Entry.Id);
        }

        public void FinishStaged()
        {
            foreach (DownloadViewModel Entry in All)
            {
                if (Entry.IsStaged && !Entry.SwitchAsked && !Entry.IsHeld && ProfileOf(Entry) is not ({ IsRunning: true } or { IsStarting: true }))
                {
                    Entry.SwitchBegins();
                    Owner.StoreDownloadChanged(Entry.Store, Entry.App, Entry);
                    _ = Tell("queueSwitch", Entry.Id);
                }
            }
        }

        public void Refresh()
        {
            List<DownloadViewModel> Pending = All.FindAll(Entry => !Entry.IsDone);
            Current = Pending.Find(Entry => Entry.IsRunning) ?? Pending.FirstOrDefault();
            Next = Kept(Next, Pending.FindAll(Entry => Entry != Current));
            List<DownloadViewModel> Ended = All.FindAll(Entry => Entry.IsDone && ProfileOf(Entry)?.HasUpdate != true);
            Ended.Reverse();
            Done = Kept(Done, Ended);
            Updates = Kept(Updates, Owner.Profiles.Where(Profile => Profile.HasUpdate).ToList());
            Raise(null);
        }

        // The page builds all rows again for a new list, also when it holds the same entries.
        private static List<T> Kept<T>(List<T> Old, List<T> New) => Old.SequenceEqual(New) ? Old : New;

        private async Task CheckUpdates(TimeSpan Age)
        {
            if (Checking)
                return;

            Checking = true;
            try
            {
                foreach (StoreViewModel Store in Owner.Stores)
                {
                    List<ProfileViewModel> Due = Owner.Profiles.Where(Profile => Profile.Model.Store is StoreInstall Kept && Kept.Id == Store.Id
                        && (Kept.Checked is not DateTime Last || DateTime.UtcNow - Last > Age)).ToList();
                    if (Due.Count == 0 || !Store.SignedIn)
                        continue;

                    // The store answers only to a sign-in that is fresh, and this makes it so.
                    await Store.Load();
                    foreach (ProfileViewModel Profile in Due)
                        await CheckUpdate(Profile);
                }
            }
            finally
            {
                Checking = false;
            }

            Refresh();
        }

        private async Task CheckUpdate(ProfileViewModel Profile)
        {
            StoreInstall Kept = Profile.Model.Store!;
            JsonObject Reply = await Accounts.CallCached(Kept.Id, "updates", new JsonObject { ["game"] = GameOf(Profile), ["root"] = Kept.Root });
            if (!Reply.Ok() || Reply.Text("state") is "unknown" or "" || Reply.Text("installed") != Kept.Build)
                return;

            Kept.Latest = Reply.Text("latest");
            Kept.Checked = DateTime.UtcNow;
            Profile.StoreChanged();
            Owner.Save();
        }
    }
}
