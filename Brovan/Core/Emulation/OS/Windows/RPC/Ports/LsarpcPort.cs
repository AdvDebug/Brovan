using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // The LSA policy interface (MS-LSAD, MS-LSAT), for the lookups and the domains of the policy, and the credential store that the same interface serves.
    internal static class LsarpcPortHandler
    {
        public const string PortName = "\\RPC Control\\LSARPC_ENDPOINT";
        internal static readonly Guid Interface = new Guid("12345778-1234-abcd-ef00-0123456789ab");

        // MS-LSAD opnums, the ones this build's advapi32 calls. OpenPolicy3 (130) gets the fault that an LSA without it
        // gives, and advapi32 then calls OpenPolicy2.
        private const uint ProcClose = 0;
        private const uint ProcQueryInformationPolicy = 7;
        private const uint ProcLookupPrivilegeValue = 31;
        private const uint ProcLookupPrivilegeName = 32;
        private const uint ProcOpenPolicy2 = 44;
        private const uint ProcQueryInformationPolicy2 = 46;
        private const uint ProcLookupSids2 = 57;
        private const uint ProcLookupNames3 = 68;

        // POLICY_INFORMATION_CLASS.
        private const ushort PrimaryDomainInformation = 3;
        private const ushort AccountDomainInformation = 5;
        private const ushort ServerRoleInformation = 6;
        private const ushort DnsDomainInformation = 12;
        private const ushort LocalAccountDomainInformation = 14;
        private const ushort PolicyServerRolePrimary = 3;

        // The guest is in no domain.
        private const string WorkgroupName = "WORKGROUP";

        private const uint ProcCredRead = 61;
        private const uint ProcCredEnumerate = 62;
        private const uint ProcCredDelete = 65;
        private const uint CredDomainPassword = 2;
        private const uint CredDomainCertificate = 3;
        private const uint CredGenericCertificate = 5;
        private const uint CredEnumerateAll = 1;

        private const uint StatusNoSuchPrivilege = 0xC0000060;

        public static bool TryHandle(string Port, uint ProcNumber, ReadOnlySpan<byte> Stub, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            if (!string.Equals(Port, PortName, StringComparison.OrdinalIgnoreCase))
                return false;

            switch (ProcNumber)
            {
                case ProcOpenPolicy2:
                    Reply = Ndr20Writer.BuildContextHandleReply(Guid.NewGuid());
                    return true;

                case ProcClose:
                    Reply = Ndr20Writer.BuildContextHandleReply(Guid.Empty);
                    return true;

                case ProcQueryInformationPolicy:
                case ProcQueryInformationPolicy2:
                    return TryQueryPolicy(ProcNumber, Stub, Instance, out Reply);

                case ProcLookupSids2:
                    return LsaLookupPortHandler.TryTranslateSids(Stub, Instance, out Reply);

                case ProcLookupNames3:
                    return LsaLookupPortHandler.TryTranslateNames(Stub, Instance, out Reply);

                case ProcLookupPrivilegeValue:
                    return TryLookupValue(Stub, out Reply);

                case ProcLookupPrivilegeName:
                    return TryLookupName(Stub, out Reply);

                case ProcCredRead:
                case ProcCredEnumerate:
                case ProcCredDelete:
                    return TryAnswerCredential(ProcNumber, Stub, out Reply);
            }

            return false;
        }

        private static bool TryQueryPolicy(uint ProcNumber, ReadOnlySpan<byte> Stub, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _) || !Reader.TryReadUInt16(out ushort Class))
                return false;

            Ndr20Writer Writer = new Ndr20Writer(160);
            bool Known = Class is PrimaryDomainInformation or AccountDomainInformation or ServerRoleInformation or LocalAccountDomainInformation
                || (Class == DnsDomainInformation && ProcNumber == ProcQueryInformationPolicy2);
            if (!Known)
            {
                Writer.WriteUInt32(0);
                Writer.WriteUInt32((uint)NTSTATUS.STATUS_INVALID_PARAMETER);
                Reply = Writer.ToArray();
                return true;
            }

            Writer.WriteUniqueReferent();
            Writer.WriteUInt16(Class);
            Writer.AlignTo(4);
            if (Class == ServerRoleInformation)
            {
                Writer.WriteUInt16(PolicyServerRolePrimary);
                Writer.AlignTo(4);
            }
            else
            {
                bool Accounts = Class is AccountDomainInformation or LocalAccountDomainInformation;
                string Name = Accounts ? LsaLookupPortHandler.ReadComputerName(Instance) : WorkgroupName;
                LsaLookupPortHandler.WriteUnicodeStringHeader(ref Writer, Name);
                if (Class == DnsDomainInformation)
                {
                    LsaLookupPortHandler.WriteUnicodeStringHeader(ref Writer, null);
                    LsaLookupPortHandler.WriteUnicodeStringHeader(ref Writer, null);
                    Writer.WriteGuid(Guid.Empty);
                }

                if (Accounts)
                    Writer.WriteUniqueReferent();
                else
                    Writer.WriteUInt32(0);

                LsaLookupPortHandler.WriteUnicodeStringBuffer(ref Writer, Name);
                if (Accounts)
                    LsaLookupPortHandler.WriteSid(ref Writer, NtQueryInformationToken.AccountDomainSid);
            }

            Writer.WriteUInt32((uint)NTSTATUS.STATUS_SUCCESS);
            Reply = Writer.ToArray();
            return true;
        }

        // The user of the guest has no saved credentials. CredWrite is not served, so there never are any.
        private static bool TryAnswerCredential(uint ProcNumber, ReadOnlySpan<byte> Stub, out byte[] Reply)
        {
            Reply = null;
            bool Lists = ProcNumber == ProcCredEnumerate;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            uint Named = 1;
            uint Type = 1;
            ReadOnlySpan<byte> Name = default;
            if (!Reader.TryReadUInt32(out uint Server) || Server != 0 || (Lists && !Reader.TryReadUInt32(out Named))
                || (Named != 0 && (!Reader.TryReadConformantWideChars(out Name, out uint Offset) || Offset != 0)))
                return false;

            Reader.Align(sizeof(uint));
            if ((!Lists && !Reader.TryReadUInt32(out Type)) || !Reader.TryReadUInt32(out uint Flags))
                return false;

            const string TerminalServer = "TERMSRV/";
            ReadOnlySpan<char> Target = MemoryMarshal.Cast<byte, char>(Name).TrimEnd('\0');
            NTSTATUS Status = NTSTATUS.STATUS_NOT_FOUND;
            if (Lists)
            {
                if ((Flags & ~CredEnumerateAll) != 0)
                    Status = NTSTATUS.STATUS_INVALID_PARAMETER_2;
                else if (Flags != 0 && Named != 0)
                    Status = NTSTATUS.STATUS_INVALID_PARAMETER_1;
            }
            else
            {
                // NT: the name of a domain credential is a server name, and the only prefix it takes is TERMSRV.
                if (Type is CredDomainPassword or CredDomainCertificate && Target.StartsWith(TerminalServer, StringComparison.OrdinalIgnoreCase))
                    Target = Target.Slice(TerminalServer.Length);
                if (Flags != 0 || Type is 0 or > CredGenericCertificate || Target.IsEmpty
                    || (Type is CredDomainPassword or CredDomainCertificate && Target.Contains('/')))
                    Status = NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            Ndr20Writer Writer = new Ndr20Writer(12);
            if (Lists)
                Writer.WriteUInt32(0);
            if (ProcNumber != ProcCredDelete)
                Writer.WriteUInt32(0);
            Writer.WriteUInt32((uint)Status);
            Reply = Writer.ToArray();
            return true;
        }

        private static bool TryLookupValue(ReadOnlySpan<byte> Stub, out byte[] Reply)
        {
            Reply = null;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _) || !Reader.TryReadUInt16(out ushort Length) || !Reader.TryReadUInt16(out _)
                || !Reader.TryReadUInt32(out uint Referent))
                return false;

            ReadOnlySpan<byte> Chars = default;
            if (Referent != 0 && (!Reader.TryReadConformantWideChars(out Chars, out uint Offset) || Offset != 0 || Chars.Length != Length))
                return false;

            uint Luid = PrivilegeMasks.LuidOf(MemoryMarshal.Cast<byte, char>(Chars));

            Ndr20Writer Writer = new Ndr20Writer(12);
            Writer.WriteUInt32(Luid);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32(Luid != 0 ? 0 : StatusNoSuchPrivilege);
            Reply = Writer.ToArray();
            return true;
        }

        // The name is a RPC_UNICODE_STRING that RtlInitUnicodeString made, so its maximum length counts the terminator.
        private static bool TryLookupName(ReadOnlySpan<byte> Stub, out byte[] Reply)
        {
            Reply = null;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _) || !Reader.TryReadUInt32(out uint Low) || !Reader.TryReadUInt32(out uint High))
                return false;

            string Name = High == 0 ? PrivilegeMasks.NameOf(Low) : null;
            Ndr20Writer Writer = new Ndr20Writer(32 + 2 * (Name?.Length ?? 0));
            if (Name == null)
            {
                Writer.WriteUInt32(0);
                Writer.WriteUInt32(StatusNoSuchPrivilege);
                Reply = Writer.ToArray();
                return true;
            }

            ushort Length = (ushort)(Name.Length * 2);
            ushort MaximumLength = (ushort)(Length + 2);
            Writer.WriteUniqueReferent();
            Writer.WriteUInt16(Length);
            Writer.WriteUInt16(MaximumLength);
            Writer.WriteUniqueReferent();
            Writer.WriteUInt32((uint)MaximumLength / 2);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32((uint)Length / 2);
            Writer.WriteUtf16(Name);
            Writer.AlignTo(4);
            Writer.WriteUInt32(0);
            Reply = Writer.ToArray();
            return true;
        }
    }
}
