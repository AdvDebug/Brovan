using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BrovanGUI.Models
{
    // Two launchers would sign each other out of a store and write over each other's library.
    public static class LauncherInstance
    {
        private const int HandOverMilliseconds = 1000;
        private const int WindowsSharingViolation = unchecked((int)0x80070020);
        private const int UnixWouldBlock = 11;
        private const uint IconInformation = 0x40;

        private static readonly Queue<string> Waiting = new Queue<string>();
        private static FileStream? Held;
        private static Action<string>? Handler;
        private static volatile bool Leaving;

        public static bool Own(string Directory)
        {
            try
            {
                System.IO.Directory.CreateDirectory(Directory);
                Held = new FileStream(Path.Combine(Directory, "launcher.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return true;
            }
            catch (IOException Error) when (Error.HResult is WindowsSharingViolation or UnixWouldBlock)
            {
                return false;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                // A folder that takes no lock takes no library either.
                return true;
            }
        }

        public static void Answer(Action<string> Asked)
        {
            lock (Waiting)
            {
                Handler = Asked;
                while (Waiting.TryDequeue(out string? Profile))
                    Asked(Profile);
            }
        }

        public static void Leave() => Leaving = true;

        private static void Take(string Profile)
        {
            lock (Waiting)
            {
                if (Handler != null)
                    Handler(Profile);
                else
                    Waiting.Enqueue(Profile);
            }
        }

        public static void Serve(string Directory)
        {
            Thread Listener = new Thread(() =>
            {
                while (!Leaving)
                {
                    try
                    {
                        using NamedPipeServerStream Pipe = new NamedPipeServerStream(PipeName(Directory), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly);
                        Pipe.WaitForConnection();
                        if (Leaving)
                            return;

                        using BinaryWriter Writer = new BinaryWriter(Pipe, Encoding.UTF8, true);
                        using BinaryReader Reader = new BinaryReader(Pipe, Encoding.UTF8, true);
                        Writer.Write(Environment.ProcessId);
                        Writer.Flush();
                        Take(Reader.ReadString());
                    }
                    catch (EndOfStreamException)
                    {
                    }
                    catch (Exception Error) when (IsPipeFailure(Error))
                    {
                        Thread.Sleep(HandOverMilliseconds);
                    }
                }
            }) { IsBackground = true, Name = "launcher instance" };
            Listener.Start();
        }

        public static bool HandOver(string Directory, string Profile)
        {
            try
            {
                using NamedPipeClientStream Pipe = new NamedPipeClientStream(".", PipeName(Directory), PipeDirection.InOut, PipeOptions.CurrentUserOnly);
                Pipe.Connect(HandOverMilliseconds);
                using BinaryReader Reader = new BinaryReader(Pipe, Encoding.UTF8, true);
                using BinaryWriter Writer = new BinaryWriter(Pipe, Encoding.UTF8, true);
                int Owner = Reader.ReadInt32();

                // Windows lets only the program that the person just started pass the foreground on.
                if (OperatingSystem.IsWindows())
                    AllowSetForegroundWindow(Owner);
                Writer.Write(Profile);
                Writer.Flush();
                return true;
            }
            catch (Exception Error) when (Error is TimeoutException || IsPipeFailure(Error))
            {
                return false;
            }
        }

        public static void TellNoAnswer()
        {
            const string Text = "BrovanGUI already runs, but it does not answer. It may run as administrator. Close it first.";
            if (OperatingSystem.IsWindows())
                MessageBoxW(IntPtr.Zero, Text, "Brovan", IconInformation);
            else
                Console.Error.WriteLine(Text);
        }

        // Off Windows a pipe is a socket file, and a long temporary folder makes its path invalid.
        private static bool IsPipeFailure(Exception Error) =>
            Error is IOException or UnauthorizedAccessException or SocketException or ArgumentException;

        private static string PipeName(string Directory) =>
            "BrovanGUI-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(Directory)))).Substring(0, 16);

        [DllImport("user32.dll")]
        private static extern int AllowSetForegroundWindow(int ProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(IntPtr Owner, string Text, string Title, uint Kind);
    }
}
