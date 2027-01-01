using System.Text.Json;
using System.Text.Json.Nodes;

namespace BrovanGUI.Models
{
    // For the UI thread only. A record holds the refresh token of a store, never a password.
    public sealed class StoreAccounts
    {
        public static string Directory { get; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Brovan", "GUI", "stores");

        private readonly TimeSpan PageLimit = TimeSpan.FromSeconds(90);

        private readonly Dictionary<string, string?> Records = new Dictionary<string, string?>();
        private readonly Dictionary<string, SemaphoreSlim> Gates = new Dictionary<string, SemaphoreSlim>();
        private readonly HashSet<Task> Open = new HashSet<Task>();
        private bool Leaving;

        private readonly Func<string> LowMemory;

        private readonly HashSet<string> Unsaved = new HashSet<string>();

        public StoreAccounts(string[] Stores, Func<string> LowMemory)
        {
            this.LowMemory = LowMemory;
            Service.Renewed += (Store, Fresh) =>
            {
                if (Keep(Store, Fresh))
                    Unsaved.Remove(Store);
                else
                    Unsaved.Add(Store);
            };
            Service.Opening = () =>
            {
                JsonObject Kept = new JsonObject();
                foreach (string Store in Stores)
                {
                    if (Record(Store) is string Text)
                        Kept[Store] = Text;
                }

                return new JsonObject { ["op"] = "queueOpen", ["dir"] = Directory, ["records"] = Kept, ["lowMemory"] = LowMemory() };
            };
        }

        public StoreService Service { get; } = new StoreService();

        public event Action<string>? Changed;

        public bool SignedIn(string Store) => Record(Store) != null;

        public string Name(string Store)
        {
            try
            {
                return Record(Store) is string Text && JsonNode.Parse(Text) is JsonObject Kept ? Kept.Text("name") : string.Empty;
            }
            catch (JsonException)
            {
                return string.Empty;
            }
        }

        public Task<JsonObject> CallWithoutAccount(string Store, string Operation, JsonObject? Request = null)
        {
            Request ??= new JsonObject();
            Request["store"] = Store;
            Request["op"] = Operation;
            Request["lowMemory"] = LowMemory();
            return Service.Call(Request);
        }

        // Never refreshes the sign-in, so it does not wait behind a call that does.
        public Task<JsonObject> CallCached(string Store, string Operation, JsonObject? Request = null)
        {
            if (Record(Store) is not string Kept)
                return Task.FromResult(StoreReply.Failure("signedOut", string.Empty));

            Request ??= new JsonObject();
            Request["dir"] = Directory;
            Request["record"] = Kept;
            return CallWithoutAccount(Store, Operation, Request);
        }

        public bool IsBusy => Open.Count != 0;
        public bool IsLeaving => Leaving;

        private void SaveLate(string Store)
        {
            if (Unsaved.Contains(Store) && Record(Store) is string Kept && Keep(Store, Kept))
                Unsaved.Remove(Store);
        }

        // Closing the launcher waits for this one.
        public Task<JsonObject> ChangeFolder(string Store, string Operation, JsonObject Request)
        {
            Task<JsonObject> Work = CallWithoutAccount(Store, Operation, Request);
            Count(Work);
            return Work;
        }

        private void Count(Task Work)
        {
            Open.Add(Work);
            _ = Work.ContinueWith(_ => Open.Remove(Work), TaskScheduler.FromCurrentSynchronizationContext());
        }

        public Task Leave(TimeSpan Limit)
        {
            Leaving = true;
            foreach (string Store in new List<string>(Unsaved))
                SaveLate(Store);
            List<Task> Left = new List<Task>(Open);
            if (Service.IsRunning)
                Left.Add(Service.Call(new JsonObject { ["op"] = "queueClose" }));
            return Task.WhenAny(Task.WhenAll(Left), Task.Delay(Limit));
        }

        public async Task<JsonObject> Call(string Store, string Operation, JsonObject? Request = null)
        {
            if (Leaving)
                return StoreReply.Failure("failed", "The launcher is closing.");

            Task<JsonObject> Work = CallInTurn(Store, Operation, Request);
            Count(Work);
            try
            {
                return await Work.WaitAsync(PageLimit);
            }
            catch (TimeoutException)
            {
                // The call goes on, because its answer can hold a new sign-in.
                return StoreReply.Failure("network", string.Empty);
            }
        }

        // A store retires the old token when it gives a new one, so a call waits until the one before has kept its record.
        private async Task<JsonObject> CallInTurn(string Store, string Operation, JsonObject? Request)
        {
            if (!Gates.TryGetValue(Store, out SemaphoreSlim? Gate))
                Gates[Store] = Gate = new SemaphoreSlim(1);

            await Gate.WaitAsync();
            try
            {
                SaveLate(Store);
                string? Used = Record(Store);
                Request ??= new JsonObject();
                Request["dir"] = Directory;
                if (Used != null)
                    Request["record"] = Used;

                JsonObject Reply = await CallWithoutAccount(Store, Operation, Request);
                if (Reply.Ok() && (Operation == "signIn" || Reply.Text("state") == "done") && Unsaved.Remove(Store))
                {
                    await CallWithoutAccount(Store, "signOut", new JsonObject { ["record"] = Record(Store) });
                    Forget(Store);
                    return StoreReply.Failure("failed", "The sign-in could not be saved.");
                }

                if (Operation == "signOut" || Used != null && Reply.Text("error") == "signedOut")
                    Forget(Store);
                return Reply;
            }
            finally
            {
                Gate.Release();
            }
        }

        private static string FileOf(string Store) => Path.Combine(Directory, Store + ".account");

        private string? Record(string Store)
        {
            if (Records.TryGetValue(Store, out string? Kept))
                return Kept;

            try
            {
                return Records[Store] = SealedFile.Read(FileOf(Store));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                // Another program can hold the file for a moment, so the next call reads it again.
                return null;
            }
        }

        private bool Keep(string Store, string Fresh)
        {
            bool New = Record(Store) == null;
            Records[Store] = Fresh;
            try
            {
                SealedFile.Write(FileOf(Store), Fresh);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }

            if (New)
                Changed?.Invoke(Store);
            return true;
        }

        private void Forget(string Store)
        {
            Records[Store] = null;
            try
            {
                File.Delete(FileOf(Store));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }

            Changed?.Invoke(Store);
        }
    }
}
