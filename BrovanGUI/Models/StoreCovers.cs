using System.Security.Cryptography;
using System.Text;

namespace BrovanGUI.Models
{
    public static class StoreCovers
    {
        private const int MostFiles = 400;
        private const long MostBytes = 8 * 1024 * 1024;
        private const int AtOnce = 4;

        public static string Directory { get; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Brovan", "GUI", "covers");

        private static readonly SemaphoreSlim Slots = new SemaphoreSlim(AtOnce);
        private static readonly Lazy<HttpClient> Client = new Lazy<HttpClient>(() => new HttpClient { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MostBytes });

        public static bool IsAddress(string Source) => Source.StartsWith("https://", StringComparison.Ordinal);

        public static async Task<string?> Fetch(string Address)
        {
            string Kept = Path.Combine(Directory, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Address))).Substring(0, 32));
            await Slots.WaitAsync();
            try
            {
                if (File.Exists(Kept))
                {
                    File.SetLastWriteTimeUtc(Kept, DateTime.UtcNow);
                    return Kept;
                }

                byte[] Picture = await Client.Value.GetByteArrayAsync(Address);
                System.IO.Directory.CreateDirectory(Directory);
                string Pending = Kept + ".new";
                await File.WriteAllBytesAsync(Pending, Picture);
                File.Move(Pending, Kept, true);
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
