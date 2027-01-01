using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace BrovanGUI.Models
{
    public static class SealedFile
    {
        private const uint NoPrompt = 0x1;

        [StructLayout(LayoutKind.Sequential)]
        private struct Blob
        {
            public int Length;
            public IntPtr Data;
        }

        public static string? Read(string FilePath)
        {
            if (!File.Exists(FilePath))
                return null;

            byte[] Kept = File.ReadAllBytes(FilePath);
            byte[]? Plain = OperatingSystem.IsWindows() ? Turn(Kept, false) : Kept;
            return Plain == null ? null : Encoding.UTF8.GetString(Plain);
        }

        public static void Write(string FilePath, string Text)
        {
            byte[] Plain = Encoding.UTF8.GetBytes(Text);
            byte[] Kept = OperatingSystem.IsWindows() ? Turn(Plain, true) ?? throw new IOException("Windows could not protect the sign-in.") : Plain;

            FileStreamOptions Options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
                Options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            string Pending = FilePath + ".new";
            File.Delete(Pending);
            using (FileStream Target = new FileStream(Pending, Options))
            {
                Target.Write(Kept);
                Target.Flush(true);
            }
            File.Move(Pending, FilePath, true);
        }

        [SupportedOSPlatform("windows")]
        private static byte[]? Turn(byte[] From, bool Protect)
        {
            GCHandle Pinned = GCHandle.Alloc(From, GCHandleType.Pinned);
            Blob Out = default;
            try
            {
                Blob In = new Blob { Length = From.Length, Data = Pinned.AddrOfPinnedObject() };
                int Done = Protect ? CryptProtectData(ref In, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NoPrompt, ref Out)
                    : CryptUnprotectData(ref In, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NoPrompt, ref Out);
                if (Done == 0)
                    return null;

                byte[] Result = new byte[Out.Length];
                Marshal.Copy(Out.Data, Result, 0, Result.Length);
                return Result;
            }
            finally
            {
                Pinned.Free();
                LocalFree(Out.Data);
            }
        }

        [DllImport("crypt32.dll")]
        private static extern int CryptProtectData(ref Blob In, IntPtr Description, IntPtr Entropy, IntPtr Reserved, IntPtr Prompt, uint Flags, ref Blob Out);

        [DllImport("crypt32.dll")]
        private static extern int CryptUnprotectData(ref Blob In, IntPtr Description, IntPtr Entropy, IntPtr Reserved, IntPtr Prompt, uint Flags, ref Blob Out);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr Memory);
    }
}
