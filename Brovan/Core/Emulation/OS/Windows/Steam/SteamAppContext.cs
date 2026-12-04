using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class SteamAppContext
    {
        private enum SteamTrust
        {
            None,
            Unavailable,
            Installed,
            Approved,
            Refused,
            NeedsQuestion,
        }

        public const string GuestDirectory = "C:\\Program Files (x86)\\Steam";
        public const string GuestExe = GuestDirectory + "\\steam.exe";
        public const string GuestClientDll64 = GuestDirectory + "\\steamclient64.dll";

        private const int FullyInstalled = 4;
        private const int MaxAppIdFileBytes = 64;
        private const int MaxManifestBytes = 64 << 10;
        private const int MaxManifests = 8192;

        private static StringComparison PathComparison => GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        public uint AppId;
        public uint ClientPid;
        public ulong SteamId;
        public bool Enabled;

        public static SteamAppContext Resolve(BinaryEmulator Instance, uint ClientPid)
        {
            SteamAppContext Context = new SteamAppContext { ClientPid = ClientPid };
            if (Instance == null)
                return Context;

            NetworkAccessPolicy Policy = Instance.Settings.GetNetworkPolicy();
            SteamTrust Trust = Classify(Instance._binary?.Location, Policy, out uint AppId, out string Folder);
            if (Trust == SteamTrust.None)
                return Context;

            Context.AppId = AppId;
            switch (Trust)
            {
                case SteamTrust.Unavailable:
                    Instance.TriggerEventMessage(Policy.Mode != NetworkAccessMode.Full
                        ? $"[BrovSteam] app {AppId} runs without Steam, which needs --net=full."
                        : $"[BrovSteam] app {AppId} runs without Steam, no Steam client was found on this host.", LogFlags.Issues);
                    return Context;

                case SteamTrust.Refused:
                    Instance.TriggerEventMessage($"[BrovSteam] app {AppId} runs without Steam, it was refused for {Folder}.", LogFlags.Issues);
                    return Context;

                case SteamTrust.NeedsQuestion:
                    int Answer;
                    using (GuestSession.StartupHold Hold = GuestSession.HoldStartup())
                    {
                        // The creator of a child stops waiting for it unless it sees the hold.
                        if (Hold == null && GuestSession.SpawnToken != 0)
                        {
                            Instance.TriggerEventMessage($"[BrovSteam] app {AppId} runs without Steam, its startup cannot wait for an answer.", LogFlags.Issues);
                            return Context;
                        }

                        Answer = AskAndStore(Folder, AppId);
                    }

                    if (Answer != HostMessageBox.IdYes)
                    {
                        Instance.TriggerEventMessage($"[BrovSteam] app {AppId} runs without Steam, it was not approved for {Folder}.", LogFlags.Issues);
                        return Context;
                    }

                    break;
            }

            if (!NativeSteamClient.TryStart(AppId, out string Error))
            {
                Instance.TriggerEventMessage($"[BrovSteam] app {AppId} runs without Steam, {Error}.", LogFlags.Issues);
                return Context;
            }

            Context.SteamId = NativeSteamClient.AccountSteamId;
            Context.Enabled = true;
            Instance.TriggerEventMessage($"[BrovSteam] app {AppId} on account {Context.SteamId}.", LogFlags.General);
            return Context;
        }

        private static SteamTrust Classify(string HostImage, NetworkAccessPolicy Policy, out uint AppId, out string Folder)
        {
            AppId = 0;
            Folder = null;
            if (string.IsNullOrEmpty(HostImage))
                return SteamTrust.None;

            try
            {
                Folder = Path.GetDirectoryName(Path.GetFullPath(HostImage));
            }
            catch
            {
                return SteamTrust.None;
            }

            if (string.IsNullOrEmpty(Folder))
                return SteamTrust.None;

            uint Manifested = FindLibraryManifest(Folder, out string SteamApps, out bool Installed);
            AppId = ReadAppIdFile(Folder);
            if (AppId == 0)
                AppId = Manifested;

            if (AppId == 0)
                return SteamTrust.None;

            // The host client reaches the network where the policy cannot see the destination.
            if (Policy.Mode != NetworkAccessMode.Full || !HostSteamInstall.TryGetLibraries(out List<string> Libraries))
                return SteamTrust.Unavailable;

            if (AppId == Manifested && Installed && !GeneralHelper.IO.IsGuestWritable(Folder) && IsListedLibrary(Path.GetDirectoryName(SteamApps), Libraries))
                return SteamTrust.Installed;

            if (!SteamAppApprovals.TryGet(Folder, AppId, out bool Allowed))
                return SteamTrust.NeedsQuestion;

            return Allowed ? SteamTrust.Approved : SteamTrust.Refused;
        }

        private static int AskAndStore(string Folder, uint AppId)
        {
            string Text = $"A program in {Printable(Folder)} says it is Steam app {AppId}, but Steam did not install it.\n\n"
                + "If you allow it, programs in this folder use your Steam account as that app: its cloud saves, achievements, items and sign-in tickets.\n\n"
                + "Brovan remembers your answer for this folder.";

            int Answer = HostMessageBox.Ask("Brovan: Steam", Text, HostMessageBox.YesNo | HostMessageBox.IconWarning | HostMessageBox.DefaultButton2 | HostMessageBox.TopMost).Result;
            if (Answer == HostMessageBox.IdYes || Answer == HostMessageBox.IdNo)
                SteamAppApprovals.Store(Folder, AppId, Answer == HostMessageBox.IdYes);

            return Answer;
        }

        // A guest names its own folders, and a host file name can hold line breaks and direction overrides.
        private static string Printable(string Value)
        {
            StringBuilder Text = new StringBuilder(Value.Length);
            foreach (char Character in Value)
            {
                if (!char.IsControl(Character) && CharUnicodeInfo.GetUnicodeCategory(Character) != UnicodeCategory.Format)
                    Text.Append(Character);
            }

            return Text.ToString();
        }

        private static bool IsListedLibrary(string Library, List<string> Libraries)
        {
            string Wanted = NormalizeDirectory(Library);
            if (Wanted == null)
                return false;

            foreach (string Listed in Libraries)
            {
                if (string.Equals(NormalizeDirectory(Listed), Wanted, PathComparison))
                    return true;
            }

            return false;
        }

        private static string NormalizeDirectory(string Directory)
        {
            if (string.IsNullOrEmpty(Directory))
                return null;

            try
            {
                return Path.GetFullPath(Directory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
            catch
            {
                return null;
            }
        }

        private static uint ReadAppIdFile(string Folder)
        {
            if (!GeneralHelper.IO.TryReadHostFile(Path.Combine(Folder, "steam_appid.txt"), MaxAppIdFileBytes, out byte[] Data))
                return 0;

            return uint.TryParse(Encoding.UTF8.GetString(Data).Trim(), out uint Value) ? Value : 0;
        }

        private static uint FindLibraryManifest(string Folder, out string SteamApps, out bool Installed)
        {
            SteamApps = null;
            Installed = false;
            try
            {
                DirectoryInfo Current = new DirectoryInfo(Folder);
                while (Current != null)
                {
                    DirectoryInfo Parent = Current.Parent;
                    if (Parent != null &&
                        string.Equals(Parent.Name, "common", PathComparison) &&
                        Parent.Parent != null &&
                        string.Equals(Parent.Parent.Name, "steamapps", PathComparison))
                    {
                        SteamApps = Parent.Parent.FullName;
                        return MatchManifest(SteamApps, Current.Name, out Installed);
                    }

                    Current = Parent;
                }
            }
            catch
            {
            }

            return 0;
        }

        private static uint MatchManifest(string SteamApps, string InstallDirectory, out bool Installed)
        {
            Installed = false;
            int Scanned = 0;
            foreach (string File in Directory.EnumerateFiles(SteamApps, "appmanifest_*.acf"))
            {
                if (++Scanned > MaxManifests)
                    break;

                if (!GeneralHelper.IO.TryReadHostFile(File, MaxManifestBytes, out byte[] Data))
                    continue;

                string Text = Encoding.UTF8.GetString(Data);
                Match Install = Regex.Match(Text, "\"installdir\"\\s+\"([^\"]*)\"");
                if (!Install.Success || !string.Equals(Install.Groups[1].Value, InstallDirectory, PathComparison))
                    continue;

                Match AppId = Regex.Match(Text, "\"appid\"\\s+\"(\\d+)\"");
                if (!AppId.Success || !uint.TryParse(AppId.Groups[1].Value, out uint Value))
                    continue;

                Match State = Regex.Match(Text, "\"StateFlags\"\\s+\"(\\d+)\"");
                Installed = State.Success && int.TryParse(State.Groups[1].Value, out int Flags) && (Flags & FullyInstalled) != 0;
                return Value;
            }

            return 0;
        }
    }
}
