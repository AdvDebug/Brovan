using System.Buffers.Binary;
using System.Numerics;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT keeps a token's privileges as three masks indexed by the LUID (SEP_TOKEN_PRIVILEGES).
    internal readonly record struct PrivilegeMasks(ulong Present, ulong Enabled, ulong EnabledByDefault)
    {
        internal const uint MinLuid = 2;
        internal const uint MaxLuid = 36;
        internal const ulong ValidBits = ((1UL << ((int)MaxLuid + 1)) - 1) & ~((1UL << (int)MinLuid) - 1);

        internal const uint CreateToken = 2;
        internal const uint Tcb = 7;
        internal const uint Security = 8;
        internal const uint ChangeNotify = 23;
        internal const uint IncreaseWorkingSet = 33;
        internal const uint Impersonate = 29;
        internal const uint CreateGlobal = 30;
        internal const uint TrustedCredManAccess = 31;
        internal const uint Relabel = 32;

        internal const uint AttributeEnabledByDefault = 1;
        internal const uint AttributeEnabled = 2;
        internal const uint AttributeRemoved = 4;
        internal const uint AttributeUsedForAccess = 0x80000000;

        // NT: NtCreateLowBoxToken keeps only these.
        internal const ulong AppContainerKeep = (1UL << (int)ChangeNotify) | (1UL << (int)IncreaseWorkingSet);

        // NT: NtFilterToken with LUA_TOKEN removes the administrator privileges (SepRemoveDisabledGroupsAndPrivileges).
        internal const ulong LimitedKeep = 0xFFFFFFEEDFE9F97B;

        // lsasrv LsapKnownPrivilege, LUID 2 to 36 in order.
        private static readonly string[] Names =
        {
            "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege", "SeIncreaseQuotaPrivilege",
            "SeMachineAccountPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege",
            "SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege", "SeIncreaseBasePriorityPrivilege",
            "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeShutdownPrivilege",
            "SeDebugPrivilege", "SeAuditPrivilege", "SeSystemEnvironmentPrivilege", "SeChangeNotifyPrivilege", "SeRemoteShutdownPrivilege",
            "SeUndockPrivilege", "SeSyncAgentPrivilege", "SeEnableDelegationPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege",
            "SeCreateGlobalPrivilege", "SeTrustedCredManAccessPrivilege", "SeRelabelPrivilege", "SeIncreaseWorkingSetPrivilege",
            "SeTimeZonePrivilege", "SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege",
        };

        // NT compares the name without regard to case (LsapLookupKnownPrivilegeValue). Zero for a name it does not know.
        internal static uint LuidOf(ReadOnlySpan<char> Name)
        {
            for (int Index = 0; Index < Names.Length; Index++)
            {
                if (Name.Equals(Names[Index], StringComparison.OrdinalIgnoreCase))
                    return MinLuid + (uint)Index;
            }

            return 0;
        }

        internal static string NameOf(uint Luid) => Luid >= MinLuid && Luid <= MaxLuid ? Names[Luid - MinLuid] : null;

        internal static ulong Bit(uint Luid) => 1UL << (int)Luid;

        internal int Count => BitOperations.PopCount(Present);

        internal bool IsEnabled(uint Luid) => Luid >= MinLuid && Luid <= MaxLuid && (Present & Enabled & Bit(Luid)) != 0;

        internal uint AttributesOf(uint Luid)
            => ((Enabled & Bit(Luid)) != 0 ? AttributeEnabled : 0) | ((EnabledByDefault & Bit(Luid)) != 0 ? AttributeEnabledByDefault : 0);

        internal PrivilegeMasks Keep(ulong Mask) => new PrivilegeMasks(Present & Mask, Enabled & Mask, EnabledByDefault & Mask);

        // NT: SepMakeTokenEffectiveOnly.
        internal PrivilegeMasks EffectiveOnly() => new PrivilegeMasks(Present & Enabled, Enabled, EnabledByDefault & Enabled);

        internal bool IsValid => ((Present | Enabled | EnabledByDefault) & ~ValidBits) == 0 && (Enabled & ~Present) == 0;

        // Logon gives every privilege disabled, except these three (LsapAuSetLogonPrivilegeStates).
        internal static PrivilegeMasks AtLogon(ulong Granted)
        {
            ulong On = Granted & (Bit(ChangeNotify) | Bit(Impersonate) | Bit(CreateGlobal));
            return new PrivilegeMasks(Granted, On, On);
        }
    }

    // One revision of the part of a token that can change: the privileges, the groups, the integrity level, the default
    // DACL and the ModifiedId that NT keeps for them. A change publishes a new revision, so a reader that took one sees
    // it whole.
    internal sealed class TokenRevision
    {
        internal readonly PrivilegeMasks Masks;
        internal readonly ulong ModifiedId;

        // Null while the token has the base group set of its kind.
        internal readonly GroupOverlay Groups;

        internal readonly uint IntegrityRid;

        // Null for a token with no default DACL. The array is shared, so a reader copies it before it changes it.
        internal readonly byte[] DefaultDacl;

        private Relabelling Relabelled;

        private sealed record Relabelling(TokenGroup[] Source, TokenGroup[] List);

        internal TokenRevision(PrivilegeMasks Masks, ulong ModifiedId, GroupOverlay Groups, uint IntegrityRid, byte[] DefaultDacl)
        {
            this.Masks = Masks;
            this.ModifiedId = ModifiedId;
            this.Groups = Groups;
            this.IntegrityRid = IntegrityRid;
            this.DefaultDacl = DefaultDacl;
        }

        internal TokenRevision WithMasks(PrivilegeMasks Masks, ulong ModifiedId) => new TokenRevision(Masks, ModifiedId, Groups, IntegrityRid, DefaultDacl);

        internal TokenRevision WithGroups(GroupOverlay Groups, ulong ModifiedId) => new TokenRevision(Masks, ModifiedId, Groups, IntegrityRid, DefaultDacl);

        internal TokenRevision WithIntegrity(uint IntegrityRid, ulong ModifiedId) => new TokenRevision(Masks, ModifiedId, Groups, IntegrityRid, DefaultDacl);

        internal TokenRevision WithDefaultDacl(byte[] DefaultDacl, ulong ModifiedId) => new TokenRevision(Masks, ModifiedId, Groups, IntegrityRid, DefaultDacl);

        // The two parts a logon decides, which a token has from its creation.
        internal TokenRevision WithLogonParts(uint IntegrityRid, byte[] DefaultDacl) => new TokenRevision(Masks, ModifiedId, Groups, IntegrityRid, DefaultDacl);

        // Source with the SID of its label entry replaced by the one of this revision's level. The list and the SID are
        // built once for each source.
        internal TokenGroup[] Relabel(TokenGroup[] Source, int Label)
        {
            Relabelling Kept = Volatile.Read(ref Relabelled);
            if (Kept == null || Kept.Source != Source)
            {
                TokenGroup[] List = [.. Source];
                List[Label] = List[Label] with { Sid = NtQueryInformationToken.LabelSidOf(IntegrityRid) };
                Kept = new Relabelling(Source, List);
                Volatile.Write(ref Relabelled, Kept);
            }

            return Kept.List;
        }
    }

    // A token's groups once they differ from the base set of its kind: each entry is an index into that base set and the
    // entry's attributes, in token order. List is the same groups as TokenGroup values, built once against the base.
    internal sealed class GroupOverlay
    {
        internal const int MaxGroups = 64;

        // Only the enabled bit changes (SepAdjustGroups). EffectiveOnly drops a group without any of these.
        internal const uint AttributeMandatory = 0x1;
        internal const uint AttributeEnabledByDefault = 0x2;
        internal const uint AttributeEnabled = 0x4;
        internal const uint AttributeUseForDenyOnly = 0x10;
        internal const uint AttributeIntegrity = 0x20;
        private const uint LowAttributes = 0xF;
        internal const uint EffectiveOnlyKeep = AttributeEnabled | AttributeUseForDenyOnly | AttributeIntegrity;

        private readonly byte[] Indexes;
        private readonly uint[] Attributes;
        internal readonly TokenGroup[] List;

        private GroupOverlay(byte[] Indexes, uint[] Attributes, TokenGroup[] Base)
        {
            this.Indexes = Indexes;
            this.Attributes = Attributes;
            List = new TokenGroup[Indexes.Length];
            for (int Index = 0; Index < Indexes.Length; Index++)
                List[Index] = new TokenGroup(Base[Indexes[Index]].Sid, Attributes[Index]);
        }

        internal int Count => Indexes.Length;

        internal byte IndexAt(int Entry) => Indexes[Entry];

        internal uint AttributesAt(int Entry) => Attributes[Entry];

        // The same entries against another base of the same shape, such as the AppContainer variant of a set.
        internal GroupOverlay Rebase(TokenGroup[] Base) => new GroupOverlay(Indexes, Attributes, Base);

        // Writes the current entries of a token. Indexes and Attributes hold at least MaxGroups. Returns the count.
        internal static int Entries(GroupOverlay Overlay, TokenGroup[] Base, Span<byte> Indexes, Span<uint> Attributes)
        {
            if (Overlay != null)
            {
                Overlay.Indexes.CopyTo(Indexes);
                Overlay.Attributes.CopyTo(Attributes);
                return Overlay.Count;
            }

            for (int Index = 0; Index < Base.Length; Index++)
            {
                Indexes[Index] = (byte)Index;
                Attributes[Index] = Base[Index].Attributes;
            }

            return Base.Length;
        }

        // Null when the entries are the base set unchanged.
        internal static GroupOverlay Create(TokenGroup[] Base, ReadOnlySpan<byte> Indexes, ReadOnlySpan<uint> Attributes)
        {
            bool IsBase = Indexes.Length == Base.Length;
            for (int Entry = 0; IsBase && Entry < Indexes.Length; Entry++)
                IsBase = Indexes[Entry] == Entry && Attributes[Entry] == Base[Entry].Attributes;

            return IsBase ? null : new GroupOverlay(Indexes.ToArray(), Attributes.ToArray(), Base);
        }

        // NT: SepMakeTokenEffectiveOnly moves the last group into the slot of each one it drops.
        internal static GroupOverlay EffectiveOnly(GroupOverlay Overlay, TokenGroup[] Base)
        {
            if (Overlay == null)
                return null;

            Span<byte> Indexes = stackalloc byte[MaxGroups];
            Span<uint> Attributes = stackalloc uint[MaxGroups];
            int Count = Entries(Overlay, Base, Indexes, Attributes);
            int Entry = 0;
            while (Entry < Count)
            {
                if ((Attributes[Entry] & EffectiveOnlyKeep) != 0)
                {
                    Entry++;
                    continue;
                }

                Count--;
                Indexes[Entry] = Indexes[Count];
                Attributes[Entry] = Attributes[Count];
            }

            return Count == Overlay.Count ? Overlay : Create(Base, Indexes.Slice(0, Count), Attributes.Slice(0, Count));
        }

        // NT: a filter denies only a group that is neither deny only nor the label. It clears the low four bits, sets the
        // deny-only bit and keeps the rest, such as the logon bits (SepFilterToken, build 26300).
        internal static uint Denied(uint Attributes)
            => (Attributes & (AttributeUseForDenyOnly | AttributeIntegrity)) != 0 ? Attributes : (Attributes & ~LowAttributes) | AttributeUseForDenyOnly;

        // A state that NtAdjustGroupsToken, EffectiveOnly and a filter can reach from the base, in attributes and
        // membership. The order is not checked.
        internal static bool IsReachable(TokenGroup[] Base, ReadOnlySpan<byte> Indexes, ReadOnlySpan<uint> Attributes)
        {
            if (Indexes.Length > Base.Length || Base.Length > MaxGroups)
                return false;

            ulong Seen = 0;
            for (int Entry = 0; Entry < Indexes.Length; Entry++)
            {
                int Index = Indexes[Entry];
                if (Index >= Base.Length || (Seen & (1UL << Index)) != 0)
                    return false;
                Seen |= 1UL << Index;

                uint Original = Base[Index].Attributes;
                if (Attributes[Entry] == Denied(Original))
                    continue;
                if ((Attributes[Entry] & ~AttributeEnabled) != (Original & ~AttributeEnabled))
                    return false;
                if (Attributes[Entry] != Original && (Original & (AttributeMandatory | AttributeUseForDenyOnly)) != 0)
                    return false;
            }

            for (int Index = 0; Index < Base.Length; Index++)
            {
                if ((Seen & (1UL << Index)) == 0 && (Base[Index].Attributes & (AttributeMandatory | AttributeUseForDenyOnly | AttributeIntegrity)) != 0)
                    return false;
            }

            return true;
        }
    }

    // The privileges that logon gives each kind of token in this session. The root process reads them from the
    // guest's SECURITY hive once, and every child gets them in its launch record.
    internal sealed class LogonPrivileges
    {
        internal const string PolicyPath = "Policy";
        internal const string PolicyAccountsPath = PolicyPath + "\\Accounts";
        internal const string PrivilegesKey = "Privilgs";
        private const int MaxAccounts = 4096;
        private const int PrivilegeSetHeader = 8;
        private const int PrivilegeEntrySize = 12;
        private const int ReadAttempts = 3;

        // NT: SeMakeSystemToken. The same in every Windows 11 build compared, 22000 to 26100.
        internal static readonly PrivilegeMasks System = BuildSystem();

        // NT: services.exe removes these from its own token (ScRemoveProcessPrivileges), and every service copies it.
        internal static readonly PrivilegeMasks ServicesProcess = System.Keep(
            ~(PrivilegeMasks.Bit(PrivilegeMasks.CreateToken) | PrivilegeMasks.Bit(PrivilegeMasks.TrustedCredManAccess) | PrivilegeMasks.Bit(PrivilegeMasks.Relabel)));

        private static readonly byte[] LocalServiceSid = NtQueryInformationToken.BuildSid(5, 19);

        private static LogonPrivileges SessionTable;

        internal readonly PrivilegeMasks Elevated;
        internal readonly PrivilegeMasks Limited;
        internal readonly PrivilegeMasks LocalService;

        private LogonPrivileges(PrivilegeMasks Elevated, PrivilegeMasks Limited, PrivilegeMasks LocalService)
        {
            this.Elevated = Elevated;
            this.Limited = Limited;
            this.LocalService = LocalService;
        }

        internal static LogonPrivileges Session
            => Volatile.Read(ref SessionTable) ?? throw new InvalidOperationException("The logon privileges of this session are not set.");

        internal static void SetSession(LogonPrivileges Table) => Volatile.Write(ref SessionTable, Table);

        internal PrivilegeMasks For(User User)
        {
            return User switch
            {
                User.Admin => Elevated,
                User.Standard => Limited,
                User.System => System,
                User.LocalService => LocalService,
                _ => default,
            };
        }

        private static PrivilegeMasks BuildSystem()
        {
            ReadOnlySpan<uint> Enabled = [4, 7, 11, 13, 14, 15, 16, 20, 21, 23, 29, 30, 33, 34, 35, 36];
            ReadOnlySpan<uint> Disabled = [2, 3, 5, 8, 9, 10, 12, 17, 18, 19, 22, 25, 28, 31, 32];
            ulong On = 0;
            ulong Off = 0;
            foreach (uint Luid in Enabled)
                On |= PrivilegeMasks.Bit(Luid);
            foreach (uint Luid in Disabled)
                Off |= PrivilegeMasks.Bit(Luid);

            return new PrivilegeMasks(On | Off, On, On);
        }

        // NT: an account without a Privilgs key grants nothing.
        internal static LogonPrivileges ReadPolicy(string HivePath, out bool Missing, out bool Unfinished)
        {
            Missing = false;
            Unfinished = false;
            if (!File.Exists(HivePath))
                return HiveMissing(HivePath);

            for (int Attempt = 0; Attempt < ReadAttempts; Attempt++)
            {
                Dictionary<string, ulong> Grants = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
                string Problem = null;
                bool Absent = false;
                bool Read = false;
                bool Apart = false;
                bool Consistent = RegistryManager.ReadBootHive(HivePath, Reader =>
                {
                    Read = true;
                    Apart = Reader.HoldsUnfinishedWrite();
                    return ReadAccounts(Reader, Grants, out Problem, out Absent);
                }, Utils.LogError);
                if (Apart)
                {
                    Unfinished = true;
                    Utils.LogError($"[Privileges] The SECURITY hive {HivePath} holds a change that did not finish.");
                    return null;
                }

                if (Problem != null)
                {
                    Utils.LogError($"[Privileges] The privilege policy in {HivePath} is damaged: {Problem}");
                    return null;
                }

                if (!Consistent)
                    continue;

                if (!Read)
                    return HiveMissing(HivePath);

                Missing = Absent;
                return Absent ? null : Build(Grants);
            }

            Utils.LogError($"[Privileges] The SECURITY hive {HivePath} gave no consistent read in {ReadAttempts} attempts.");
            return null;
        }

        private static LogonPrivileges HiveMissing(string HivePath)
        {
            Utils.LogError($"[Privileges] The SECURITY hive {HivePath} is missing, so no logon can get its privileges.");
            return null;
        }

        private static bool ReadAccounts(RegistryHiveReader Reader, Dictionary<string, ulong> Grants, out string Problem, out bool Missing)
        {
            Problem = null;
            Missing = false;
            if (!Reader.TryOpenStrictPath(PolicyAccountsPath, out RegistryHiveReader.HiveKey Accounts))
            {
                Problem = $"the path to {PolicyAccountsPath} cannot be read";
                return false;
            }

            Missing = Accounts == null;
            if (Missing)
                return true;

            if (Accounts.SubKeyCount > MaxAccounts)
            {
                Problem = $"{Accounts.SubKeyCount} accounts, more than {MaxAccounts}";
                return false;
            }

            if (!Reader.TryGetStrictSubKeys(Accounts, MaxAccounts, out Dictionary<string, RegistryHiveReader.HiveKey> Names))
            {
                Problem = $"{PolicyAccountsPath} cannot be listed";
                return false;
            }

            foreach (KeyValuePair<string, RegistryHiveReader.HiveKey> Account in Names)
            {
                if (!Reader.TryGetStrictSubKey(Account.Value, PrivilegesKey, out RegistryHiveReader.HiveKey Privileges))
                {
                    Problem = $"account {Account.Key} cannot be read";
                    return false;
                }

                if (Privileges == null)
                    continue;

                if (!Reader.TryReadValueData(Privileges, string.Empty, out byte[] Data) || !TryParsePrivilegeSet(Data, out ulong Granted))
                {
                    Problem = $"the privileges of {Account.Key} do not parse";
                    return false;
                }

                Grants[Account.Key] = Granted;
            }

            return true;
        }

        // PRIVILEGE_SET: a count, a control word, then LUID_AND_ATTRIBUTES entries.
        private static bool TryParsePrivilegeSet(ReadOnlySpan<byte> Data, out ulong Granted)
        {
            Granted = 0;
            if (Data.Length < PrivilegeSetHeader)
                return false;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Data);
            if (Count > (uint)(Data.Length - PrivilegeSetHeader) / PrivilegeEntrySize || Data.Length != PrivilegeSetHeader + (int)Count * PrivilegeEntrySize)
                return false;

            for (int Index = 0; Index < (int)Count; Index++)
            {
                ReadOnlySpan<byte> Entry = Data.Slice(PrivilegeSetHeader + Index * PrivilegeEntrySize, PrivilegeEntrySize);
                uint Low = BinaryPrimitives.ReadUInt32LittleEndian(Entry);
                uint High = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4));
                if (High != 0 || Low < PrivilegeMasks.MinLuid || Low > PrivilegeMasks.MaxLuid)
                    return false;

                Granted |= PrivilegeMasks.Bit(Low);
            }

            return true;
        }

        private static LogonPrivileges Build(Dictionary<string, ulong> Grants)
        {
            ulong Full = GrantsOf(Grants, NtQueryInformationToken.InteractiveUserSid);
            ulong Partial = GrantsOf(Grants, NtQueryInformationToken.InteractiveUserSid);
            foreach (TokenGroup Group in NtQueryInformationToken.GroupsFor(WinToken.FullHalf))
                Full |= GrantsOf(Grants, Group.Sid);
            foreach (TokenGroup Group in NtQueryInformationToken.GroupsFor(WinToken.LimitedHalf))
            {
                if ((Group.Attributes & NtQueryInformationToken.SeGroupUseForDenyOnly) == 0)
                    Partial |= GrantsOf(Grants, Group.Sid);
            }

            ulong Service = GrantsOf(Grants, LocalServiceSid) | GrantsOf(Grants, NtQueryInformationToken.ServiceLogonSid)
                | GrantsOf(Grants, NtQueryInformationToken.EveryoneSid) | GrantsOf(Grants, NtQueryInformationToken.AuthenticatedUsersSid)
                | GrantsOf(Grants, NtQueryInformationToken.UsersSid);

            return new LogonPrivileges(PrivilegeMasks.AtLogon(Full), PrivilegeMasks.AtLogon(Partial & PrivilegeMasks.LimitedKeep),
                PrivilegeMasks.AtLogon(Service));
        }

        private static ulong GrantsOf(Dictionary<string, ulong> Grants, byte[] Sid)
            => Grants.TryGetValue(NtQueryInformationToken.FormatSid(Sid), out ulong Granted) ? Granted : 0;

        internal void Write(BinaryWriter Writer)
        {
            WriteMasks(Writer, Elevated);
            WriteMasks(Writer, Limited);
            WriteMasks(Writer, LocalService);
        }

        internal static bool TryRead(BinaryReader Reader, out LogonPrivileges Table)
        {
            Table = null;
            if (!TryReadMasks(Reader, out PrivilegeMasks Elevated) || !TryReadMasks(Reader, out PrivilegeMasks Limited)
                || !TryReadMasks(Reader, out PrivilegeMasks LocalService))
                return false;

            Table = new LogonPrivileges(Elevated, Limited, LocalService);
            return true;
        }

        private static void WriteMasks(BinaryWriter Writer, PrivilegeMasks Masks)
        {
            Writer.Write(Masks.Present);
            Writer.Write(Masks.Enabled);
            Writer.Write(Masks.EnabledByDefault);
        }

        private static bool TryReadMasks(BinaryReader Reader, out PrivilegeMasks Masks)
        {
            Masks = new PrivilegeMasks(Reader.ReadUInt64(), Reader.ReadUInt64(), Reader.ReadUInt64());
            return Masks.IsValid;
        }
    }
}
