using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: NtSetInformationToken, build 26300. The kernel references the token, then checks the length, reads the buffer
    // and checks what it read. WOW64 checks the length of an x86 caller before the kernel sees the call.
    internal sealed class NtSetInformationToken : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong TokenHandle = Helper.GetArg(0);
            uint InfoClass = (uint)Helper.GetArg(1);
            ulong Information = Helper.GetArg(2);
            uint Length = (uint)Helper.GetArg(3);
            uint PointerSize = (uint)Helper.PointerSize;
            bool Wow64 = PointerSize == 4;

            uint Required;
            switch ((TOKEN_INFORMATION_CLASS)InfoClass)
            {
                // TOKEN_MANDATORY_LABEL is one SID_AND_ATTRIBUTES.
                case TOKEN_INFORMATION_CLASS.TokenIntegrityLevel:
                    Required = PointerSize * 2;
                    break;

                case TOKEN_INFORMATION_CLASS.TokenDefaultDacl:
                    Required = PointerSize;
                    break;

                default:
                    if ((Instance.Settings.Flags & LogFlags.Important) != 0)
                        Instance.TriggerEventMessage($"[!] NtSetInformationToken called with unsupported info class: 0x{InfoClass:X}", LogFlags.Important);
                    return NTSTATUS.STATUS_INVALID_INFO_CLASS;
            }

            if (Wow64 && Length < Required)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            NTSTATUS Status = Reference(Instance, TokenHandle, out WinToken Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Length < Required)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Helper.TryReadPointer(Information, out ulong Pointer))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return (TOKEN_INFORMATION_CLASS)InfoClass == TOKEN_INFORMATION_CLASS.TokenIntegrityLevel
                ? SetIntegrityLevel(Instance, Token, Pointer)
                : SetDefaultDacl(Instance, Token, Pointer);
        }

        // NT: an integrity SID is any SID of the label authority, and its level is its last subauthority. The attributes
        // of the label are not read.
        private static NTSTATUS SetIntegrityLevel(BinaryEmulator Instance, WinToken Token, ulong SidPtr)
        {
            Span<byte> Sid = stackalloc byte[NtQueryInformationToken.MaxSidLength];
            NTSTATUS Status = NtAccessCheck.ReadSid(Instance, SidPtr, Sid, out ReadOnlySpan<byte> Label);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // The header was read twice, so the copy is checked whole before anything is taken from it.
            if (!NtQueryInformationToken.IsValidSid(Label))
                return NTSTATUS.STATUS_INVALID_SID;

            if (NtQueryInformationToken.FirstSubAuthority(Label, NtQueryInformationToken.LabelAuthority) == null)
                return NTSTATUS.STATUS_INVALID_LABEL;

            uint Rid = NtQueryInformationToken.SubAuthority(Label, Label[1] - 1);
            TokenRevision Read = Token.Revision;
            if (Rid > Read.IntegrityRid)
                return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

            Token.Publish(Read.WithIntegrity(Rid, NtAllocateLocallyUniqueId.Allocate()));
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS SetDefaultDacl(BinaryEmulator Instance, WinToken Token, ulong AclPtr)
        {
            byte[] Dacl = null;
            if (AclPtr != 0)
            {
                NTSTATUS Status = NtAccessCheck.AclSize(Instance, AclPtr, out int Size);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                if (Size > ObjectSecurity.MaxDefaultDaclBytes)
                {
                    Utils.LogError($"[Issues] NtSetInformationToken was given a default DACL of {Size} bytes, and Brovan carries {ObjectSecurity.MaxDefaultDaclBytes} at most. It is refused.");
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }

                Dacl = new byte[Size];
                if (!Instance.ReadMemory(AclPtr, Dacl))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                // The copy must be one whole ACL of the size its own header gives, which was read twice.
                if (!TokenTransfer.IsWholeAcl(Dacl))
                    return NTSTATUS.STATUS_INVALID_ACL;
            }

            Token.Publish(Token.Revision.WithDefaultDacl(Dacl, NtAllocateLocallyUniqueId.Allocate()));
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Reference(BinaryEmulator Instance, ulong TokenHandle, out WinToken Token)
        {
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, AccessMask.TokenAdjustDefault, out Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Token.IsLaunchSnapshot ? WinToken.RefuseSnapshot("NtSetInformationToken") : NTSTATUS.STATUS_SUCCESS;
        }
    }
}
