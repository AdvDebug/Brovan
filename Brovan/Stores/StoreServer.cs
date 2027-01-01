using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;

namespace Brovan.Stores
{
    // A request is {"call":7,"request":{...}} on one line, its answer {"call":7,"reply":{...}} on one line, in any order.
    internal static class StoreServer
    {
        private const int StopMilliseconds = 2000;
        private const int AnswerMilliseconds = 10_000;

        public static void Run(TextReader input, TextWriter output)
        {
            object gate = new();
            using CountdownEvent open = new(1);
            while (input.ReadLine() is { } line)
            {
                if (line.Length == 0)
                    continue;

                // Steam and Epic calls wait for the network, which would starve the thread pool.
                open.AddCount();
                Task.Factory.StartNew(() =>
                {
                    Answer(line, output, gate);
                    open.Signal();
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }

            StoreDownloads.Stop(null);

            // An open answer can hold a new sign-in whose old one the store has already retired.
            open.Signal();
            open.Wait(AnswerMilliseconds);

            // The journal of the folder resumes a download that does not stop in time.
            StoreDownloads.StopAndWait(StopMilliseconds);
        }

        private static void Answer(string line, TextWriter output, object gate)
        {
            long call = -1;
            string reply;
            try
            {
                using JsonDocument document = JsonDocument.Parse(line);
                JsonElement root = document.RootElement;
                call = root.GetProperty("call").GetInt64();
                reply = StoreCommands.Execute(root.GetProperty("request").GetRawText());
            }
            catch (Exception failure)
            {
                // The line can hold a sign-in, so only the kind of the failure is kept.
                Utils.LogError("[stores] A request failed: " + failure.GetType().Name);
                reply = "{\"ok\":false,\"error\":\"failed\",\"message\":\"" + failure.GetType().Name + "\"}";
            }

            lock (gate)
            {
                try
                {
                    output.Write("{\"call\":" + call.ToString(CultureInfo.InvariantCulture) + ",\"reply\":" + reply + "}\n");
                    output.Flush();
                }
                catch (IOException)
                {
                    // The launcher is gone, and its end of the input ends this process too.
                }
            }
        }

        public static void RunOnConsole()
        {
            UTF8Encoding text = new(false);
            using StreamReader input = new(Console.OpenStandardInput(), text);
            using StreamWriter output = new(Console.OpenStandardOutput(), text);

            // A line that something else prints would break the protocol.
            Console.SetOut(TextWriter.Null);
            Run(input, output);
        }
    }
}
