using System;
using System.Text.Json;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class SteamAppApprovals
    {
        private struct Approval
        {
            public string Folder;
            public uint AppId;
            public bool Allowed;
        }

        private static readonly ProgramRecordStore<Approval> Approvals = new ProgramRecordStore<Approval>(
            "steam-approvals.json", "BrovanSteamApprovals", MemoryBudget.SteamApprovals, "BrovSteam",
            ReadApproval, WriteApproval, SameApproval, Item => Item.Folder, Item => $"the answer for app {Item.AppId}");

        private static StringComparison FolderComparison => GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        internal static bool TryGet(string Folder, uint AppId, out bool Allowed)
        {
            bool Found = Approvals.TryGet(new Approval { Folder = Folder, AppId = AppId }, out Approval Stored);
            Allowed = Found && Stored.Allowed;
            return Found;
        }

        internal static void Store(string Folder, uint AppId, bool Allowed) =>
            Approvals.Store(new Approval { Folder = Folder, AppId = AppId, Allowed = Allowed });

        private static bool SameApproval(Approval Left, Approval Right) =>
            Left.AppId == Right.AppId && string.Equals(Left.Folder, Right.Folder, FolderComparison);

        private static bool ReadApproval(JsonElement Item, out Approval Record)
        {
            Record = default;
            if (!Item.TryGetProperty("dir", out JsonElement Folder) || Folder.ValueKind != JsonValueKind.String ||
                !Item.TryGetProperty("app", out JsonElement App) || App.ValueKind != JsonValueKind.Number || !App.TryGetUInt32(out uint AppId) ||
                !Item.TryGetProperty("allow", out JsonElement Allow) || (Allow.ValueKind != JsonValueKind.True && Allow.ValueKind != JsonValueKind.False))
                return false;

            Record = new Approval { Folder = Folder.GetString(), AppId = AppId, Allowed = Allow.GetBoolean() };
            return true;
        }

        private static void WriteApproval(Utf8JsonWriter Writer, Approval Item)
        {
            Writer.WriteString("dir", Item.Folder);
            Writer.WriteNumber("app", Item.AppId);
            Writer.WriteBoolean("allow", Item.Allowed);
        }
    }
}
