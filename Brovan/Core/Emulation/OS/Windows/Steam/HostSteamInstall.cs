using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class HostSteamInstall
    {
        public static string ClientLibrary => GeneralHelper.IsWindows ? "steamclient64.dll" : "steamclient.so";

        public static string[] SupportLibraries => GeneralHelper.IsWindows
            ? new[] { "tier0_s64.dll", "vstdlib_s64.dll" }
            : Array.Empty<string>();

        public static bool TryLocate(out string Directory, out string Error)
        {
            Directory = null;
            Error = null;

            // Valve publishes the client for x86-64 only, and the bridge calls it in process.
            if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            {
                Error = $"the Steam client is not published for {RuntimeInformation.ProcessArchitecture}";
                return false;
            }

            foreach (string Candidate in Candidates())
            {
                if (string.IsNullOrEmpty(Candidate))
                    continue;

                if (File.Exists(Path.Combine(Candidate, ClientLibrary)))
                {
                    Directory = Candidate;
                    return true;
                }
            }

            Error = "no Steam client library was found on this host";
            return false;
        }

        private static IEnumerable<string> Candidates()
        {
            string Override = Environment.GetEnvironmentVariable("BROVAN_STEAM_PATH");
            if (!string.IsNullOrEmpty(Override))
                yield return Override;

            if (GeneralHelper.IsWindows)
            {
                yield return Path.Combine(Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? "C:\\Program Files (x86)", "Steam");
                yield return Path.Combine(Environment.GetEnvironmentVariable("ProgramFiles") ?? "C:\\Program Files", "Steam");
                yield break;
            }

            string Compat = Environment.GetEnvironmentVariable("STEAM_COMPAT_CLIENT_INSTALL_PATH");
            if (!string.IsNullOrEmpty(Compat))
            {
                yield return Path.Combine(Compat, "linux64");
                yield return Compat;
            }

            string Home = Environment.GetEnvironmentVariable("HOME");
            if (string.IsNullOrEmpty(Home))
                yield break;

            yield return Path.Combine(Home, ".steam", "sdk64");
            yield return Path.Combine(Home, ".steam", "steam", "linux64");
            yield return Path.Combine(Home, ".local", "share", "Steam", "linux64");
        }

        private const int MaxLibraryListBytes = 1 << 20;

        public static bool TryGetLibraries(out List<string> Libraries)
        {
            Libraries = null;
            if (!TryLocate(out string ClientDirectory, out _))
                return false;

            string Root = SteamRoot(ClientDirectory);
            Libraries = new List<string> { Root };

            string ListPath = Path.Combine(Root, "steamapps", "libraryfolders.vdf");
            if (!File.Exists(ListPath))
                return true;

            if (!GeneralHelper.IO.TryReadHostFile(ListPath, MaxLibraryListBytes, out byte[] Data))
            {
                Utils.LogError($"[BrovSteam] Cannot read {ListPath}, or it is larger than {MaxLibraryListBytes} bytes.");
                return true;
            }

            foreach (Match Entry in Regex.Matches(Encoding.UTF8.GetString(Data), "\"path\"\\s+\"((?:[^\"\\\\]|\\\\.)*)\""))
            {
                string Library = Entry.Groups[1].Value.Replace("\\\\", "\\");
                if (Library.Length != 0)
                    Libraries.Add(Library);
            }

            return true;
        }

        // The client library sits in the root on Windows, in root/linux64 on Linux, and in ~/.steam/sdk64 beside ~/.steam/steam.
        private static string SteamRoot(string ClientDirectory)
        {
            string Directory = ClientDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string Name = Path.GetFileName(Directory);
            string Parent = Path.GetDirectoryName(Directory);
            if (GeneralHelper.IsWindows || string.IsNullOrEmpty(Parent))
                return Directory;

            if (Name == "linux64")
                return Parent;

            if (Name == "sdk64")
                return Path.Combine(Parent, "steam");

            return Directory;
        }
    }
}
