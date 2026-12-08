using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // The LSA policy interface (MS-LSAD), for the privilege lookups.
    internal static class LsarpcPortHandler
    {
        public const string PortName = "\\RPC Control\\LSARPC_ENDPOINT";

        // MS-LSAD opnums, the ones this build's advapi32 calls. OpenPolicy3 (130) gets the fault that an LSA without it
        // gives, and advapi32 then calls OpenPolicy2.
        private const uint ProcClose = 0;
        private const uint ProcLookupPrivilegeValue = 31;
        private const uint ProcLookupPrivilegeName = 32;
        private const uint ProcOpenPolicy2 = 44;

        private const uint StatusNoSuchPrivilege = 0xC0000060;

        public static bool TryHandle(string Port, uint ProcNumber, ReadOnlySpan<byte> Stub, out byte[] Reply)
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

                case ProcLookupPrivilegeValue:
                    return TryLookupValue(Stub, out Reply);

                case ProcLookupPrivilegeName:
                    return TryLookupName(Stub, out Reply);
            }

            return false;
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
