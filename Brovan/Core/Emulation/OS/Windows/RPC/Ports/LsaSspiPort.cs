using System.Buffers.Binary;
using System.Text;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // sspirpc, interface 4f32adc8-6052-4a04-8701-293ccf2096f0 v1.0. Only the list of the packages and the name of the user are served.
    internal static class LsaSspiPortHandler
    {
        public const string PortName = "\\RPC Control\\lsasspirpc";
        internal static readonly Guid Interface = new Guid("4f32adc8-6052-4a04-8701-293ccf2096f0");
        public const string ReadyEventName = "\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED";

        private const uint ProcConnect = 0;
        private const uint ProcDisconnect = 1;
        private const uint ProcCall = 3;
        private const uint ProcGetUserInfo = 15;

        // EXTENDED_NAME_FORMAT, and the bit that leaves out the domain.
        private const uint NameSamCompatible = 2;
        private const uint NameWithoutDomain = 0x10000;

        // The message has the layout of a 64-bit client for a WOW64 client too.
        private const int MessageBytes = 0xD8;
        private const int MessageApi = 0x28;
        private const int MessageResult = 0x2C;
        private const int MessageIndex = 0x40;
        private const int MessageBinding = 0x48;
        private const uint ApiGetBinding = 4;
        private const uint SecInvalidHandle = 0x80090301;

        private const int BindingName = 0x00;
        private const int BindingComment = 0x10;
        private const int BindingModule = 0x20;
        private const int BindingIndexInModule = 0x30;
        private const int BindingCapabilities = 0x34;
        private const int BindingFlags = 0x38;
        private const int BindingRpcId = 0x3C;
        private const int BindingVersion = 0x40;
        private const int BindingTokenBytes = 0x44;
        private const int BindingThunkCount = 0x48;
        private const int BindingThunks = 0x4C;
        private const uint BindingBuiltIn = 1;

        private const int CallbackBytes = 6 * sizeof(uint) + 1;

        private sealed record Package(string Name, string Comment, string Module, uint Capabilities, uint RpcId, uint TokenBytes, uint[] Thunks, uint IndexInModule = 0);

        private const uint NoRpcId = 0xFFFF;
        private const string SchannelComment = "Schannel Security Package";
        private static readonly uint[] SchannelThunks = [0x06, 0x59, 0x54, 0x52, 0x5B, 0x5E, 0x66, 0x22, 0x67, 0x68, 0x71, 0x6B, 0x75, 0xC10076];

        // The replies of the LSA of 26100.9711. An index with no package is one that LSA refuses.
        private static readonly Package[] Packages =
        [
            new Package("Negotiate", "Microsoft Package Negotiator", null, 0x00883BB3, 9, 48256, [0x0A, 0x00, 0x1E]),
            new Package("NegoExtender", "NegoExtender Security Package", "negoexts.DLL", 0x00913913, 30, 12000, []),
            new Package("Kerberos", "Microsoft Kerberos V1.0", "kerberos.DLL", 0x028F3BBF, 16, 48000, [0x0D, 0x1E]),
            new Package("NTLM", "NTLM Security Package", "msv1_0.DLL", 0x02882B37, 10, 2888, [0x10, 0x1E]),
            new Package("TSSSP", "TS Service Security Package", "tspkg.DLL", 0x00810230, 22, 13000, []),
            new Package("pku2u", "PKU2U Security Package", "pku2u.DLL", 0x00A11113, 31, 12000, []),
            new Package("CloudAP", "Cloud AP Security Package", "cloudAP.DLL", 0x00602000, 36, 0, []),
            new Package("WDigest", "Digest Authentication for Windows", "wdigest.DLL", 0x00800304, 21, 4096, []),
            new Package("Schannel", SchannelComment, "schannel.DLL", 0x004107B3, 14, 24576, SchannelThunks),
            new Package("Microsoft Unified Security Protocol Provider", SchannelComment, "schannel.DLL", 0x004107B3, 14, 24576, SchannelThunks, 1),
            new Package("SFAP", "Web Defense SFAP", "sfapm.DLL", 0x00010200, NoRpcId, 0, []),
            null,
            new Package("Default TLS SSP", SchannelComment, "schannel.DLL", 0x004107B3, 14, 24576, SchannelThunks, 1),
        ];

        public static bool TryHandle(string Port, uint ProcNumber, ReadOnlySpan<byte> Stub, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            if (!string.Equals(Port, PortName, StringComparison.OrdinalIgnoreCase))
                return false;

            switch (ProcNumber)
            {
                case ProcConnect:
                    return TryConnect(Stub, out Reply);

                case ProcDisconnect:
                    Reply = Ndr20Writer.BuildContextHandleReply(Guid.Empty);
                    return true;

                case ProcCall:
                    return TryCall(Stub, Instance, out Reply);

                case ProcGetUserInfo:
                    return TryGetUserInfo(Stub, Instance, out Reply);
            }

            return false;
        }

        private static bool TryConnect(ReadOnlySpan<byte> Stub, out byte[] Reply)
        {
            Reply = null;

            // A name asks for the rights of a logon process, which needs SeTcbPrivilege.
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadUInt32(out uint LogonProcessName) || LogonProcessName != 0)
                return false;

            Ndr20Writer Writer = new Ndr20Writer(32);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32((uint)Packages.Length);
            Writer.WriteContextHandle(Guid.NewGuid());
            Writer.WriteUInt32((uint)NTSTATUS.STATUS_SUCCESS);
            Reply = Writer.ToArray();
            return true;
        }

        private static bool TryGetUserInfo(ReadOnlySpan<byte> Stub, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _))
                return false;

            // The process and the thread of the caller.
            Reader.Align(sizeof(ulong));
            if (!Reader.TryReadBytes(2 * sizeof(ulong), out _) || !Reader.TryReadUInt32(out uint Format))
                return false;

            WinToken Token = NtQueryInformationToken.EffectiveToken(Instance);
            string Name = null;
            NTSTATUS Status = NTSTATUS.STATUS_NO_SUCH_LOGON_SESSION;
            if (!Token.IsAnonymous)
            {
                // Another format names a directory account, and the guest is in no domain.
                Status = NTSTATUS.STATUS_NONE_MAPPED;
                if ((Format & ~NameWithoutDomain) == NameSamCompatible && LsaLookupPortHandler.TryGetAccountName(Instance, NtQueryInformationToken.UserSidOf(Token), out string Domain, out string Account))
                {
                    Name = (Format & NameWithoutDomain) != 0 ? Account : Domain + "\\" + Account;
                    Status = NTSTATUS.STATUS_SUCCESS;
                }
            }

            Ndr20Writer Writer = new Ndr20Writer(40 + 2 * (Name?.Length ?? 0));
            LsaLookupPortHandler.WriteUnicodeStringHeader(ref Writer, Name);
            LsaLookupPortHandler.WriteUnicodeStringBuffer(ref Writer, Name);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32((uint)Status);
            Reply = Writer.ToArray();
            return true;
        }

        private static bool TryCall(ReadOnlySpan<byte> Stub, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _) || !Reader.TryReadUInt32(out uint Length) || !Reader.TryReadUInt32(out uint MaxCount)
                || Length != MessageBytes || MaxCount != Length || !Reader.TryReadBytes(MessageBytes, out ReadOnlySpan<byte> Request))
                return false;

            if (BinaryPrimitives.ReadUInt32LittleEndian(Request.Slice(MessageApi)) != ApiGetBinding)
                return false;

            Span<byte> Message = stackalloc byte[MessageBytes];
            Request.CopyTo(Message);
            Message.Slice(MessageBinding).Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Message.Slice(MessageResult),
                GetBinding(Instance, BinaryPrimitives.ReadUInt64LittleEndian(Request.Slice(MessageIndex)), Message.Slice(MessageBinding)));

            Ndr20Writer Writer = new Ndr20Writer(MessageBytes + 48);
            Writer.WriteUInt32(MessageBytes);
            Writer.WriteUniqueReferent();
            Writer.WriteUInt32(MessageBytes);
            Writer.WriteBytes(Message);
            Writer.WriteZeros(CallbackBytes);
            Writer.AlignTo(4);
            Writer.WriteUInt32((uint)NTSTATUS.STATUS_SUCCESS);
            Reply = Writer.ToArray();
            return true;
        }

        private static uint GetBinding(BinaryEmulator Instance, ulong Index, Span<byte> Binding)
        {
            Package Found = Index < (ulong)Packages.Length ? Packages[(int)Index] : null;

            // LSA leaves out a package that has no DLL for the width of the caller.
            string ModuleDirectory = WindowsVersionInfo.SystemRoot + (Instance.IsX86Guest ? "\\SysWOW64\\" : "\\System32\\");
            if (Found == null || (Found.Module != null && !GeneralHelper.IO.SystemCopyExists(ModuleDirectory + Found.Module)))
                return SecInvalidHandle;

            string Module = Found.Module == null ? string.Empty : WindowsVersionInfo.SystemRoot + "\\system32\\" + Found.Module;
            byte[] Text = Encoding.Unicode.GetBytes(Found.Name + "\0" + Found.Comment + "\0" + Module + "\0");

            // The client frees the page of the first string, and with it the other two.
            ulong Address = 0;
            ulong Size = (ulong)Text.Length;
            NTSTATUS Status = NtAllocateVirtualMemory.Allocate(Instance, ref Address, ref Size, NtAllocateVirtualMemory.MemCommit | NtAllocateVirtualMemory.MemReserve,
                WinSysHelper.PAGE_READWRITE, NtAllocateVirtualMemory.AddressRequirements.None);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return (uint)Status;

            if (!Instance.WriteMemory(Address, Text))
                return (uint)NTSTATUS.STATUS_ACCESS_VIOLATION;

            WriteString(Binding.Slice(BindingName), Address, Found.Name);
            ulong CommentAddress = Address + ((ulong)Found.Name.Length + 1) * sizeof(char);
            WriteString(Binding.Slice(BindingComment), CommentAddress, Found.Comment);
            if (Found.Module != null)
                WriteString(Binding.Slice(BindingModule), CommentAddress + ((ulong)Found.Comment.Length + 1) * sizeof(char), Module);

            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingIndexInModule), Found.IndexInModule);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingCapabilities), Found.Capabilities);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingFlags), Found.Module == null ? BindingBuiltIn : 0);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingRpcId), Found.RpcId);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingVersion), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingTokenBytes), Found.TokenBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingThunkCount), (uint)Found.Thunks.Length);
            for (int i = 0; i < Found.Thunks.Length; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(Binding.Slice(BindingThunks + i * sizeof(uint)), Found.Thunks[i]);
            return (uint)NTSTATUS.STATUS_SUCCESS;
        }

        private static void WriteString(Span<byte> String, ulong Address, string Text)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(String, (ushort)(Text.Length * sizeof(char)));
            BinaryPrimitives.WriteUInt16LittleEndian(String.Slice(2), (ushort)((Text.Length + 1) * sizeof(char)));
            BinaryPrimitives.WriteUInt64LittleEndian(String.Slice(8), Address);
        }
    }
}
