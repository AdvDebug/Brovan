using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Avalonia.Threading;

namespace BrovanGUI.Models
{
    public static class StoreReply
    {
        public static bool Ok(this JsonObject Reply) => Reply["ok"] is JsonValue Value && Value.TryGetValue(out bool Good) && Good;

        public static string Text(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out string? Found) ? Found : string.Empty;

        public static int Number(this JsonObject Reply, string Name) => Reply[Name] is JsonValue Value && Value.TryGetValue(out int Found) ? Found : 0;

        public static JsonObject Failure(string Error, string Message) => new JsonObject { ["ok"] = false, ["error"] = Error, ["message"] = Message };
    }

    // For the UI thread only.
    public sealed class StoreService
    {
        private const string Option = "--stores";
        private const long QuickDeathMilliseconds = 60_000;

        private readonly Dictionary<long, (TaskCompletionSource<JsonObject> Answer, Process From)> Open = new Dictionary<long, (TaskCompletionSource<JsonObject>, Process)>();
        private string? Executable;
        private Process? Child;
        private long LastCall;
        private long LastDeath = -QuickDeathMilliseconds;
        private bool DiesAgain;
        private string? Refusal;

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
            if (Child != null)
                CloseInput(Child);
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

        public Task<JsonObject> Call(JsonObject Request)
        {
            if (Executable == null)
                return Task.FromResult(StoreReply.Failure("failed", "Brovan was not found."));

            long Call = ++LastCall;
            TaskCompletionSource<JsonObject> Answer = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                Child ??= Start(Executable);
                Open[Call] = (Answer, Child);
                Child.StandardInput.WriteLine(new JsonObject { ["call"] = Call, ["request"] = Request }.ToJsonString());
            }
            catch (Exception Error) when (Error is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                Open.Remove(Call);
                return Task.FromResult(StoreReply.Failure("failed", Error.Message));
            }

            return Answer.Task;
        }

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
                        Whole.Remove("reply");
                        Dispatcher.UIThread.Post(() => Deliver(Call, Reply));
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

        private void Deliver(long Call, JsonObject Reply)
        {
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
