using static Brovan.Core.Emulation.OS.Windows.NtQueryInformationToken;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtQuerySecurityObject : IWinSyscall
    {
        private const uint OwnerSecurityInformation = 0x00000001;
        private const uint GroupSecurityInformation = 0x00000002;
        private const uint DaclSecurityInformation = 0x00000004;
        private const uint LabelSecurityInformation = 0x00000010;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            uint SecurityInformation = (uint)Instance.WinHelper.GetArg(1);
            ulong SecurityDescriptorPtr = Instance.WinHelper.GetArg(2);
            uint Length = (uint)Instance.WinHelper.GetArg(3);
            ulong LengthNeededPtr = Instance.WinHelper.GetArg(4);

            return QuerySecurityObject(Instance, Handle, SecurityInformation, SecurityDescriptorPtr, Length, LengthNeededPtr);
        }

        private static NTSTATUS QuerySecurityObject(BinaryEmulator Instance, ulong Handle, uint SecurityInformation, ulong SecurityDescriptorPtr, uint Length, ulong LengthNeededPtr)
        {
            bool Found = Instance.WinHelper.HandleManager.TryGetLiveHandle(Handle, out _, out HandleEntry Entry);
            if (!Found && !IsSpecialHandle(Handle))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (SecurityInformation == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // NT asks READ_CONTROL of the handle for the owner, the group and the DACL.
            if (Found && (SecurityInformation & (OwnerSecurityInformation | GroupSecurityInformation | DaclSecurityInformation)) != 0
                && !HoldsReadControl(Entry.Permissions, GenericMappingOf(Handle, Entry.Object)))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            // An object with no kept descriptor reports what the caller's process would give a new object.
            NtAccessCheck.Descriptor Kept = default;
            bool HasKept = Entry.Object != null && ObjectSecurity.Find(Instance, Entry.Object) is { } KeptBytes
                && NtAccessCheck.TryParseSelfRelative(KeptBytes, out Kept);
            bool HasDescriptor = HasKept || Entry.Object == null || HasSecurityDescriptor(Instance, Entry.Object);
            ReadOnlySpan<byte> Owner = default;
            ReadOnlySpan<byte> Group = default;
            ReadOnlySpan<byte> Dacl = default;
            byte DaclAceFlags = 0;
            bool DaclPresent = false;
            if (HasDescriptor && (SecurityInformation & (OwnerSecurityInformation | GroupSecurityInformation | DaclSecurityInformation)) != 0)
            {
                WinToken Token = Instance.WinHelper.OwnProcess.GetPrimaryToken();
                if ((SecurityInformation & OwnerSecurityInformation) != 0)
                    Owner = HasKept ? Kept.Owner : OwnerOf(Token);
                if ((SecurityInformation & GroupSecurityInformation) != 0)
                    Group = HasKept ? Kept.Group : PrimaryGroupOf(Token);
                if ((SecurityInformation & DaclSecurityInformation) != 0)
                {
                    // A kept DACL part with no ACL is a NULL DACL.
                    if (HasKept)
                    {
                        Dacl = Kept.Dacl;
                        DaclPresent = Kept.DaclPresent;
                    }
                    else
                    {
                        Dacl = DaclOf(Instance, Handle, Entry.Object, Token, out DaclAceFlags, out DaclPresent);
                    }
                }
            }

            byte[]? Sacl = HasDescriptor && (SecurityInformation & LabelSecurityInformation) != 0 ? LabelAclOf(Instance, Handle, Entry.Object) : null;

            // NT places the owner, the group, the DACL and then the SACL after the header (SeQuerySecurityDescriptorInfo).
            int OwnerOffset = NtAccessCheck.SelfRelativeHeaderSize;
            int GroupOffset = OwnerOffset + Owner.Length;
            int DaclOffset = GroupOffset + Group.Length;
            int SaclOffset = DaclOffset + Dacl.Length;
            int Required = SaclOffset + (Sacl?.Length ?? 0);
            if (LengthNeededPtr != 0 && !Instance.WinHelper.WriteUInt32(LengthNeededPtr, (uint)Required))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Length < Required)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            if (SecurityDescriptorPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsMemoryRangeMapped(SecurityDescriptorPtr, (ulong)Required))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ushort Control = DaclPresent ? NtAccessCheck.SeDaclPresent : (ushort)0;
            if (DaclAceFlags != 0)
                Control |= NtAccessCheck.SeDaclAutoInherited;
            if (Sacl != null)
                Control |= NtAccessCheck.SeSaclPresent | NtAccessCheck.SeSaclAutoInherited;

            Span<byte> SecurityDescriptor = Instance.WinHelper.Shared.GetSpan((ulong)Required);
            NtAccessCheck.WriteSelfRelativeHeader(SecurityDescriptor, Control, OwnerOffset: Owner.IsEmpty ? 0 : OwnerOffset, GroupOffset: Group.IsEmpty ? 0 : GroupOffset,
                DaclOffset: Dacl.IsEmpty ? 0 : DaclOffset, SaclOffset: Sacl == null ? 0 : SaclOffset);
            Owner.CopyTo(SecurityDescriptor.Slice(OwnerOffset));
            Group.CopyTo(SecurityDescriptor.Slice(GroupOffset));
            Dacl.CopyTo(SecurityDescriptor.Slice(DaclOffset));
            Sacl?.CopyTo(SecurityDescriptor.Slice(SaclOffset));

            if (!Instance.WriteMemory(SecurityDescriptorPtr, SecurityDescriptor))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"NtQuerySecurityObject: Handle=0x{Handle:X}, SecurityInformation=0x{SecurityInformation:X}, Length=0x{Length:X}.", LogFlags.Syscall);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A handle here keeps the generic bits it was opened with, so they are mapped before the test. A type with no
        // row cannot map them and is not tested.
        internal static bool HoldsReadControl(AccessMask Held, GENERIC_MAPPING? Mapping)
        {
            return Mapping is not { } Row || HandleManager.Grants((AccessMask)NtAccessCheck.ApplyGenericMapping((uint)Held, Row), AccessMask.ReadControl);
        }

        internal static bool IsSpecialHandle(ulong Handle)
        {
            return HandleManager.IsCurrentProcessPseudoHandle(Handle) ||
                   HandleManager.IsCurrentThreadPseudoHandle(Handle) ||
                   Handle == uint.MaxValue ||
                   Handle == HandleManager.KNOWN_DLLS_DIRECTORY ||
                   Handle == HandleManager.KNOWN_DLLS32_DIRECTORY ||
                   Handle == HandleManager.RPC_CONTROL_DIRECTORY;
        }

        internal const byte FileAceFlags = NtAccessCheck.InheritedAce;
        internal const byte FolderAceFlags = NtAccessCheck.ObjectInheritAce | NtAccessCheck.ContainerInheritAce | NtAccessCheck.InheritedAce;

        // Present is false for an object that takes the default DACL of a token that has none: NT gives it no DACL part.
        private static byte[]? DaclOf(BinaryEmulator Instance, ulong Handle, IHandleObject? Object, WinToken Token, out byte AceFlags, out bool Present)
        {
            AceFlags = 0;
            Present = true;
            if (Object is WinFile Pipe && AnswersPipeDacl(Pipe))
                return PipeDaclOf(Token);

            if (Object is WinFile { Device: false } File)
            {
                AceFlags = File.Directory ? FolderAceFlags : FileAceFlags;
                return FileDaclOf(Token, AceFlags);
            }

            if (GenericMappingOf(Handle, Object) is not { } Mapping)
                return null;

            if (Object != null && Instance.WinHelper.IsNamedInSessionDirectory(Object))
                return SessionNamedDaclOf(Token, Mapping);

            byte[] Default = DaclOf(Token, Mapping);
            Present = Default != null;
            return Default;
        }

        // NT: a file or a folder on a volume takes its DACL from its folder, so its entries are inherited ones. The folders
        // of a profile give the user, SYSTEM and Administrators every file right, whichever half of the user creates the file.
        internal static byte[] FileDaclOf(WinToken Token, byte AceFlags)
        {
            uint All = NtCreateFile.FileGenericMapping.GenericAll;
            byte[] User = UserSidOf(Token);
            NtAccessCheck.AceEntry System = NtAccessCheck.AceEntry.Allow(LocalSystemSid, All) with { Flags = AceFlags };
            NtAccessCheck.AceEntry Administrators = NtAccessCheck.AceEntry.Allow(AdministratorsSid, All) with { Flags = AceFlags };
            if (User.AsSpan().SequenceEqual(LocalSystemSid))
                return NtAccessCheck.BuildAcl(System, Administrators);

            return NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.Allow(User, All) with { Flags = AceFlags }, System, Administrators);
        }

        // NT: CreatePipe passes no descriptor, so a pipe with no name takes the token default DACL, as any device file does.
        internal static bool AnswersPipeDacl(WinFile File) => File.IsNamedPipe && File.Pipe is not { IsAnonymous: true };

        // NT: a pipe answers the descriptor its creator passed. CreateNamedPipeW passes the one RtlDefaultNpAcl builds from the
        // token when the program gives none, and this is that one, with the generic rights npfs maps to the file rights.
        internal static byte[] PipeDaclOf(WinToken Token)
        {
            GENERIC_MAPPING File = NtCreateFile.FileGenericMapping;
            NtAccessCheck.AceEntry[] Aces = new NtAccessCheck.AceEntry[Token.IsAppContainer ? 6 : 5];
            int Count = 0;
            Aces[Count++] = NtAccessCheck.AceEntry.Allow(LocalSystemSid, File.GenericAll);
            Aces[Count++] = NtAccessCheck.AceEntry.Allow(AdministratorsSid, File.GenericAll);
            if (Token.IsAppContainer)
                Aces[Count++] = NtAccessCheck.AceEntry.Allow([.. Token.AppContainerSid], File.GenericAll);
            Aces[Count++] = NtAccessCheck.AceEntry.Allow(OwnerOf(Token), File.GenericAll);
            Aces[Count++] = NtAccessCheck.AceEntry.Allow(EveryoneSid, File.GenericRead);
            Aces[Count] = NtAccessCheck.AceEntry.Allow(AnonymousLogonSid, File.GenericRead);
            return NtAccessCheck.BuildAcl(Aces);
        }

        // NT: an object named in the session's BaseNamedObjects takes its DACL from that directory, which gives SYSTEM,
        // the creator owner and the logon SID of the session every right of the object's type. The creator owner is the
        // token's owner, and the logon SID is the session's, whichever token creates the object.
        internal static byte[] SessionNamedDaclOf(WinToken Token, in GENERIC_MAPPING Mapping)
        {
            byte[] Owner = OwnerOf(Token);
            NtAccessCheck.AceEntry System = NtAccessCheck.AceEntry.Allow(LocalSystemSid, Mapping.GenericAll);
            NtAccessCheck.AceEntry Logon = NtAccessCheck.AceEntry.Allow(InteractiveLogonSid, Mapping.GenericAll);
            if (Owner.AsSpan().SequenceEqual(LocalSystemSid))
                return NtAccessCheck.BuildAcl(System, Logon);

            return NtAccessCheck.BuildAcl(System, NtAccessCheck.AceEntry.Allow(Owner, Mapping.GenericAll), Logon);
        }

        // NT maps the generic rights of the default DACL to the type's rights when it creates the object (SeAssignSecurity).
        internal static byte[] DaclOf(WinToken Token, in GENERIC_MAPPING Mapping)
        {
            if (DefaultDaclOf(Token) is not { } Default)
                return null;

            byte[] Dacl = [.. Default];
            NtAccessCheck.MapAclRights(Dacl, Mapping);
            return Dacl;
        }

        private static GENERIC_MAPPING? GenericMappingOf(ulong Handle, IHandleObject? Object)
        {
            if (Object is WinSymbolicLink)
                return WinSysHelper.SymbolicLinkGenericMapping;
            if (Object != null)
                return GenericMappingOf(Object.ObjectType);
            if (HandleManager.IsCurrentThreadPseudoHandle(Handle))
                return GenericMappingOf(HandleType.ThreadHandle);

            return GenericMappingOf(HandleManager.IsCurrentProcessPseudoHandle(Handle) ? HandleType.ProcessHandle : HandleType.DirectoryHandle);
        }

        // The GenericMapping of the object type, as ObjectTypesInformation reports it. A type with no row answers a NULL DACL.
        internal static GENERIC_MAPPING? GenericMappingOf(HandleType Type)
        {
            return Type switch
            {
                HandleType.ProcessHandle => NtOpenProcess.GenericMapping,
                HandleType.ThreadHandle => Row(0x00020048, 0x00020437, 0x00121800, 0x001FFFFF),
                HandleType.TokenHandle => Row(0x0002001A, 0x000201E0, 0x00020005, 0x000F01FF),
                HandleType.JobHandle => Row(0x00020004, 0x0002000B, 0x00120000, 0x001F003F),
                HandleType.MutexHandle => Row(0x00020001, 0x00020000, 0x00120000, 0x001F0001),
                HandleType.EventHandle or HandleType.TimerHandle or HandleType.SemaphoreHandle or HandleType.IoCompletionHandle
                    => Row(0x00020001, 0x00020002, 0x00120000, 0x001F0003),
                HandleType.KeyedEventHandle => Row(0x00020001, 0x00020002, 0x00020000, 0x000F0003),
                HandleType.SectionHandle => Row(0x00020005, 0x00020002, 0x00020008, 0x000F001F),
                HandleType.FileHandle => NtCreateFile.FileGenericMapping,
                HandleType.RegistryKeyHandle => WinSysHelper.KeyGenericMapping,
                HandleType.DirectoryHandle => WinSysHelper.DirectoryGenericMapping,
                HandleType.WindowStationHandle => Win32k.WinWindowStation.GenericMapping,
                HandleType.DesktopHandle => Win32k.WinDesktop.GenericMapping,
                _ => null,
            };
        }

        // The ValidAccessMask of the object type, as ObjectTypesInformation reports it on build 26300. A type has a row
        // here when it has one in GenericMappingOf.
        internal static uint? ValidAccessMaskOf(HandleType Type)
        {
            return Type switch
            {
                HandleType.ProcessHandle or HandleType.ThreadHandle => 0x001FFFFF,
                HandleType.TokenHandle or HandleType.FileHandle => 0x001F01FF,
                HandleType.JobHandle or HandleType.RegistryKeyHandle => 0x001F003F,
                HandleType.MutexHandle => 0x001F0001,
                HandleType.EventHandle or HandleType.TimerHandle or HandleType.SemaphoreHandle or HandleType.IoCompletionHandle
                    or HandleType.KeyedEventHandle => 0x001F0003,
                HandleType.SectionHandle => 0x001F001F,
                HandleType.DirectoryHandle => 0x000F000F,
                HandleType.WindowStationHandle => 0x000F037F,
                HandleType.DesktopHandle => 0x000F01FF,
                _ => null,
            };
        }

        internal const uint SymbolicLinkValidAccessMask = 0x000FFFFF;

        private static GENERIC_MAPPING Row(uint Read, uint Write, uint Execute, uint All)
            => new GENERIC_MAPPING { GenericRead = Read, GenericWrite = Write, GenericExecute = Execute, GenericAll = All };

        // NT labels a token NO_WRITE_UP and a process or thread NO_WRITE_UP | NO_READ_UP, at the integrity level of
        // the token. Other objects that a medium process creates carry no label.
        private static byte[]? LabelAclOf(BinaryEmulator Instance, ulong Handle, IHandleObject? Object)
        {
            uint Policy = NtAccessCheck.MandatoryNoWriteUp | NtAccessCheck.MandatoryNoReadUp;
            WinToken? Token = null;
            if (Object is WinToken Labelled)
            {
                Token = Labelled;
                Policy = NtAccessCheck.MandatoryNoWriteUp;
            }
            else if (Object is WinProcess Process)
                Token = Process.GetPrimaryToken();
            else if (Object is WinRemoteThread { Process: { } Remote })
                Token = ProcessOf(Instance, Remote)?.GetPrimaryToken();
            else if (Object is EmulatedThread || HandleManager.IsCurrentProcessPseudoHandle(Handle) || HandleManager.IsCurrentThreadPseudoHandle(Handle))
                Token = Instance.WinHelper.OwnProcess.GetPrimaryToken();

            if (Token == null)
                return null;

            return NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.MandatoryLabel(LabelSidOf(IntegrityRidOf(Token)), Policy));
        }

        private static WinProcess? ProcessOf(BinaryEmulator Instance, RemoteGuestProcess Remote)
        {
            foreach (WinProcess Process in Instance.WinHelper.WinProcesses)
            {
                if (Process.Remote == Remote)
                    return Process;
            }

            return null;
        }

        // NT gives an object a descriptor only when its type requires one or the object has a name.
        private static bool HasSecurityDescriptor(BinaryEmulator Instance, IHandleObject Object)
        {
            // A window station and a desktop always have a name.
            return Object.ObjectType is HandleType.ProcessHandle or HandleType.ThreadHandle or HandleType.TokenHandle or HandleType.FileHandle
                       or HandleType.RegistryKeyHandle or HandleType.JobHandle or HandleType.DirectoryHandle
                       or HandleType.WindowStationHandle or HandleType.DesktopHandle
                   || Instance.WinHelper.IsNamedObject(Object);
        }
    }
}
