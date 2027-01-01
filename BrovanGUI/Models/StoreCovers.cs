using System.Security.Cryptography;
using System.Text;

namespace BrovanGUI.Models
{
    public static class StoreCovers
    {
        private const int MostFiles = 400;
        private const long MostBytes = 8 * 1024 * 1024;
        private const int AtOnce = 4;
        private const int TrimEvery = 32;

        public static string Directory { get; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Brovan", "GUI", "covers");

        private static readonly Dictionary<string, (Task<string?> Work, List<Func<bool>> Askers)> Running = new Dictionary<string, (Task<string?>, List<Func<bool>>)>();
        private static int Downloaded;
        private static readonly SemaphoreSlim Slots = new SemaphoreSlim(AtOnce);
        private static readonly Lazy<HttpClient> Client = new Lazy<HttpClient>(() => new HttpClient { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MostBytes });

        public static bool IsAddress(string Source) => Source.StartsWith("https://", StringComparison.Ordinal);

        // Null when it failed, or when nobody wants it any more by the time it has its turn.
        public static Task<string?> Fetch(string Address, Func<bool> IsWanted)
        {
            string Kept = Path.Combine(Directory, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Address))).Substring(0, 32));
            lock (Running)
            {
                if (Running.TryGetValue(Kept, out (Task<string?> Work, List<Func<bool>> Askers) Same))
                {
                    Same.Askers.Add(IsWanted);
                    return Same.Work;
                }

                if (IsKept(Kept))
                    return Task.FromResult<string?>(Kept);

                List<Func<bool>> Askers = new List<Func<bool>> { IsWanted };
                Task<string?> Work = Task.Run(() => Download(Address, Kept, Askers));
                Running[Kept] = (Work, Askers);
                Work.ContinueWith(_ =>
                {
                    lock (Running)
                        Running.Remove(Kept);
                }, TaskScheduler.Default);
                return Work;
            }
        }

        // The trim takes the files that were not used for the longest time.
        private static bool IsKept(string Kept)
        {
            try
            {
                if (!File.Exists(Kept))
                    return false;
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(Kept) > TimeSpan.FromDays(1))
                    File.SetLastWriteTimeUtc(Kept, DateTime.UtcNow);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }

            return true;
        }

        private static async Task<string?> Download(string Address, string Kept, List<Func<bool>> Askers)
        {
            await Slots.WaitAsync();
            try
            {
                lock (Running)
                {
                    if (!Askers.Exists(IsWanted => IsWanted()))
                        return null;
                }

                byte[] Picture = await Client.Value.GetByteArrayAsync(Address);
                System.IO.Directory.CreateDirectory(Directory);
                string Pending = Kept + ".new";
                await File.WriteAllBytesAsync(Pending, Picture);
                File.Move(Pending, Kept, true);
                if (Interlocked.Increment(ref Downloaded) % TrimEvery == 1)
                    Trim();
                return Kept;
            }
            catch (Exception Error) when (Error is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return null;
            }
            finally
            {
                Slots.Release();
            }
        }

        private static void Trim()
        {
            FileInfo[] Files = new DirectoryInfo(Directory).GetFiles();
            if (Files.Length <= MostFiles)
                return;

            Array.Sort(Files, (Left, Right) => Left.LastWriteTimeUtc.CompareTo(Right.LastWriteTimeUtc));
            foreach (FileInfo Old in Files.AsSpan(0, Files.Length - MostFiles))
                Old.Delete();
        }
    }
}
