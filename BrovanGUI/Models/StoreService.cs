using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Avalonia.Threading;

namespace BrovanGUI.Models
{
    public static class StoreReply
    {
        public static bool Ok(this JsonObject Reply) => Reply.Flag("ok");

        public static string Text(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out string? Found) ? Found : string.Empty;

        public static bool Flag(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out bool Found) && Found;

        public static long Long(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out long Found) ? Found : 0;

        public static int Number(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out int Found) ? Found : 0;

        public static JsonObject Failure(string Error, string Message) => new JsonObject { ["ok"] = false, ["error"] = Error, ["message"] = Message };
    }

    // For the UI thread only.
    public sealed class StoreService
    {
        private const string Option = "--stores";
        private const long QuickDeathMilliseconds = 60_000;
        private static readonly TimeSpan OldLimit = TimeSpan.FromSeconds(30);

        private readonly Dictionary<long, (TaskCompletionSource<JsonObject> Answer, Process From)> Open = new Dictionary<long, (TaskCompletionSource<JsonObject>, Process)>();
        private string? Executable;
        private Process? Child;
        private Process? Old;
        private TaskCompletionSource OldEnded = new TaskCompletionSource();
        private long LastCall;
        private long LastDeath = -QuickDeathMilliseconds;
        private bool DiesAgain;
        private string? Refusal;

        public event Action<string, string>? Renewed;
        public Func<JsonObject>? Opening { get; set; }
        public bool IsRunning => Child != null;

        public void Use(string? Path)
        {
            if (Executable == Path)
                return;

            End();
            Executable = Path;
            DiesAgain = false;
            Refusal = null;
        }

        public void End()
        {
            if (Child == null)
                return;

            CloseInput(Child);
            if (Old == null)
            {
                Old = Child;
                OldEnded = new TaskCompletionSource();
            }

            Child = null;
        }

        // The process answers what is open, then it ends.
        private static void CloseInput(Process Which)
        {
            try
            {
                Which.StandardInput.Close();
            }
            catch (IOException)
            {
            }
        }

        public async Task<JsonObject> Call(JsonObject Request)
        {
            // The last answers of the old process can hold a new sign-in, and the next process has to start with it.
            if (Child == null && Old != null)
                await Task.WhenAny(OldEnded.Task, Task.Delay(OldLimit));
            if (Executable == null)
                return StoreReply.Failure("failed", "Brovan was not found.");

            long Call = ++LastCall;
            TaskCompletionSource<JsonObject> Answer = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                if (Child == null)
                {
                    Child = Start(Executable);
                    if (Opening != null)
                        Send(Child, 0, Opening());
                }

                Open[Call] = (Answer, Child);
                Send(Child, Call, Request);
            }
            catch (Exception Error) when (Error is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                Open.Remove(Call);
                return StoreReply.Failure("failed", Error.Message);
            }

            return await Answer.Task;
        }

        private static void Send(Process To, long Call, JsonObject Request) =>
            To.StandardInput.WriteLine(new JsonObject { ["call"] = Call, ["request"] = Request }.ToJsonString());

        private Process Start(string Path)
        {
            if (DiesAgain && Environment.TickCount64 - LastDeath < QuickDeathMilliseconds)
                throw new IOException(Refusal ?? "Brovan's store part keeps stopping. Try again in a minute.");

            ProcessStartInfo Info = BrovanHost.PipedStart(Path, new[] { Option });
            Info.StandardInputEncoding = new UTF8Encoding(false);
            Process Started = Process.Start(Info) ?? throw new IOException("Brovan did not start.");
            BrovanHost.LeaveEfficiencyMode(Started);
            Started.ErrorDataReceived += (_, _) => { };
            Started.BeginErrorReadLine();
            Task.Factory.StartNew(() => Listen(Started), TaskCreationOptions.LongRunning);
            return Started;
        }

        private void Listen(Process From)
        {
            string? Why = null;
            try
            {
                while (From.StandardOutput.ReadLine() is string Line)
                {
                    if (JsonNode.Parse(Line) is JsonObject Whole && Whole["reply"] is JsonObject Reply && Whole["call"] is JsonValue Number && Number.TryGetValue(out long Call))
                    {
                        JsonObject? Records = Whole["records"] as JsonObject;
                        Whole.Remove("reply");
                        Dispatcher.UIThread.Post(() => Deliver(Call, Reply, Records));
                    }
                }
            }
            catch (JsonException)
            {
                // A Brovan without this option prints its help.
                Why = BrovanHost.TooOldFor(Option);
            }
            catch (Exception Error) when (Error is IOException or ObjectDisposedException)
            {
            }

            Dispatcher.UIThread.Post(() => Ended(From, Why));
        }

        private void Deliver(long Call, JsonObject Reply, JsonObject? Records)
        {
            foreach ((string Store, JsonNode? Record) in Records ?? new JsonObject())
            {
                if (Record is JsonValue Value && Value.TryGetValue(out string? Fresh))
                    Renewed?.Invoke(Store, Fresh);
            }

            if (Open.Remove(Call, out (TaskCompletionSource<JsonObject> Answer, Process From) Asked))
                Asked.Answer.SetResult(Reply);
        }

        private void Ended(Process Which, string? Why)
        {
            if (Child == Which)
            {
                Child = null;
                DiesAgain = Environment.TickCount64 - LastDeath < QuickDeathMilliseconds;
                LastDeath = Environment.TickCount64;
                Refusal = Why;
            }

            if (Old == Which)
            {
                Old = null;
                OldEnded.SetResult();
            }

            foreach ((long Call, (TaskCompletionSource<JsonObject> Answer, Process From)) in Open.Where(Asked => Asked.Value.From == Which).ToList())
            {
                Open.Remove(Call);
                Answer.SetResult(StoreReply.Failure("failed", Why ?? "Brovan's store part stopped."));
            }

            CloseInput(Which);
            Which.Dispose();
        }
    }
}
