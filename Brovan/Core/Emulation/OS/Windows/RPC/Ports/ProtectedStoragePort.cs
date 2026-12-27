using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // dpapisrv, interface 11220835-5b26-4d94-ae86-c3e475a809de v1.0. A prompt and a strong password are refused.
    internal static class ProtectedStoragePortHandler
    {
        public const string PortName = "\\RPC Control\\protected_storage";
        internal static readonly Guid Interface = new Guid("11220835-5b26-4d94-ae86-c3e475a809de");

        private const uint ProcProtect = 0;
        private const uint ProcUnprotect = 1;

        private const uint ErrorNotEnoughMemory = 8;
        private const uint ErrorInvalidParameter = 87;
        private const uint ErrorPrivilegeNotHeld = 1314;
        private const uint ErrorBadImpersonationLevel = 1346;

        private const uint UiForbidden = 0x1;
        private const uint CredentialSync = 0x8;
        private const uint CredentialRegenerate = 0x80;
        private const uint ReservedFlags = 0x60000000;

        // The client encrypts the data for its logon (RtlEncryptMemory), after it padded it to this with the pad length.
        private const int PadBytes = 8;

        private const uint PromptBytes = 8;
        private const uint KnownPromptFlags = 0x1B;
        private const uint PromptWindowFlags = 0x0B;

        private ref struct Request
        {
            internal ReadOnlySpan<byte> Data;
            internal ReadOnlySpan<byte> Description;
            internal ReadOnlySpan<byte> Entropy;
            internal ReadOnlySpan<byte> Password;
            internal uint PromptSize;
            internal uint PromptFlags;
            internal uint Flags;
        }

        public static bool TryHandle(string Port, in LrpcMessage Message, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;
            if (!string.Equals(Port, PortName, StringComparison.OrdinalIgnoreCase) || Message.ProcNumber > ProcUnprotect)
                return false;

            bool Protects = Message.ProcNumber == ProcProtect;
            ReadOnlySpan<byte> Stub = Message.StubData;
            if ((uint)Stub.Length > MemoryBudget.PooledIoBytes)
            {
                Reply = LrpcPacket.BuildResponse(Message, WriteFailure(Protects, ErrorNotEnoughMemory).Written);
                return true;
            }

            if (!TryRead(Stub, Protects, out Request Request))
            {
                Reply = LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                return true;
            }

            uint Error = Check(Request, Protects);
            Ndr20Writer Answer = default;
            if (Error == 0)
                Error = Protects ? Protect(Request, Instance, out Answer) : Unprotect(Request, Instance, out Answer);
            if (Error != 0)
                Answer = WriteFailure(Protects, Error);

            Reply = LrpcPacket.BuildResponse(Message, Answer.Written);
            return true;
        }

        private static bool TryRead(ReadOnlySpan<byte> Stub, bool Protects, out Request Request)
        {
            Request = default;
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadUInt32(out uint DataCount) || DataCount > (uint)Stub.Length || !Reader.TryReadBytes((int)DataCount, out Request.Data)
                || !Reader.TryReadUInt32(out uint DataLength) || DataLength != DataCount)
                return false;

            if (Protects && (!Reader.TryReadConformantWideChars(out Request.Description, out uint Offset) || Offset != 0 || !TryCutAfterNull(ref Request.Description)))
                return false;

            return TryReadSized(ref Reader, Stub.Length, out Request.Entropy)
                && TryReadPrompt(ref Reader, out Request.PromptSize, out Request.PromptFlags)
                && Reader.TryReadUInt32(out Request.Flags)
                && TryReadSized(ref Reader, Stub.Length, out Request.Password);
        }

        private static bool TryCutAfterNull(ref ReadOnlySpan<byte> Text)
        {
            int End = MemoryMarshal.Cast<byte, char>(Text).IndexOf('\0');
            Text = Text.Slice(0, 2 * (End + 1));
            return End >= 0;
        }

        // [in, unique, size_is(Length)] BYTE*, DWORD Length
        private static bool TryReadSized(scoped ref Ndr20Reader Reader, int StubLength, out ReadOnlySpan<byte> Value)
        {
            Value = default;
            if (!Reader.TryReadUInt32(out uint Referent))
                return false;

            if (Referent != 0 && (!Reader.TryReadUInt32(out uint Count) || Count > (uint)StubLength || !Reader.TryReadBytes((int)Count, out Value)))
                return false;

            return Reader.TryReadUInt32(out uint Length) && Length == (uint)Value.Length;
        }

        private static bool TryReadPrompt(ref Ndr20Reader Reader, out uint Size, out uint Flags)
        {
            Size = PromptBytes;
            Flags = 0;
            return Reader.TryReadUInt32(out uint Referent) && (Referent == 0 || (Reader.TryReadUInt32(out Size) && Reader.TryReadUInt32(out Flags)));
        }

        private static uint Check(in Request Request, bool Protects)
        {
            if ((Request.Flags & ReservedFlags) != 0 || Request.PromptSize != PromptBytes || (Request.PromptFlags & ~KnownPromptFlags) != 0)
                return ErrorInvalidParameter;

            if (Protects && (Request.Flags & CredentialSync) != 0 && Request.Flags != CredentialSync)
                return ErrorInvalidParameter;

            if (Protects && (Request.Flags & CredentialRegenerate) != 0)
                return Request.Flags == CredentialRegenerate ? ErrorPrivilegeNotHeld : ErrorInvalidParameter;

            if (Protects && (Request.Data.Length < PadBytes || Request.Data.Length % PadBytes != 0))
                return DataProtection.ErrorInvalidData;

            if ((Request.PromptFlags & PromptWindowFlags) != 0)
                return (Request.Flags & UiForbidden) != 0 ? DataProtection.ErrorPasswordRestriction : DataProtection.ErrorNotSupported;

            return Request.Password.Length != 0 ? DataProtection.ErrorNotSupported : 0;
        }

        private static uint Protect(in Request Request, BinaryEmulator Instance, out Ndr20Writer Answer)
        {
            Answer = default;

            // The credentials that a domain backs up. A machine without a domain has none.
            if (Request.Flags == CredentialSync)
            {
                Answer = WriteFailure(true, 0);
                return 0;
            }

            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (!KsecDevice.HasLogonKey(Caller))
                return ErrorBadImpersonationLevel;

            byte[] Data = Request.Data.ToArray();
            try
            {
                KsecDevice.ChangeForLogon(Instance, Caller, Data, false);
                int Pad = Data[^1];
                if (Pad == 0 || Pad > PadBytes)
                    return DataProtection.ErrorInvalidData;

                uint Error = DataProtection.Protect(Caller.User, Request.Flags, Data.AsSpan(0, Data.Length - Pad), Request.Description, Request.Entropy,
                    out byte[] Blob);
                if (Error != 0)
                    return Error;

                Answer = new Ndr20Writer(Blob.Length + 24);
                WriteData(ref Answer, Blob);
                Answer.WriteUInt32(0);
                return 0;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Data);
            }
        }

        private static uint Unprotect(in Request Request, BinaryEmulator Instance, out Ndr20Writer Answer)
        {
            Answer = default;
            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (!KsecDevice.HasLogonKey(Caller))
                return ErrorBadImpersonationLevel;

            uint Error = DataProtection.Unprotect(Caller.User, (Request.Flags & UiForbidden) == 0, Request.Data, Request.Entropy, out byte[] Data, out int Length,
                out ReadOnlySpan<byte> Description);
            if (Error != 0)
                return Error;

            int Pad = PadBytes - Length % PadBytes;
            Span<byte> Padded = Data.AsSpan(0, Length + Pad);
            Padded.Slice(Length).Fill((byte)Pad);
            KsecDevice.ChangeForLogon(Instance, Caller, Padded, true);

            Answer = new Ndr20Writer(Padded.Length + Description.Length + 40);
            WriteData(ref Answer, Padded);
            uint Characters = (uint)Description.Length / 2;
            Answer.WriteUniqueReferent();
            Answer.WriteUInt32(Characters);
            Answer.WriteUInt32(0);
            Answer.WriteUInt32(Characters);
            Answer.WriteBytes(Description);
            Answer.AlignTo(4);
            Answer.WriteUInt32(0);
            return 0;
        }

        private static void WriteData(ref Ndr20Writer Writer, ReadOnlySpan<byte> Data)
        {
            Writer.WriteUniqueReferent();
            Writer.WriteUInt32((uint)Data.Length);
            Writer.WriteBytes(Data);
            Writer.AlignTo(4);
            Writer.WriteUInt32((uint)Data.Length);
        }

        private static Ndr20Writer WriteFailure(bool Protects, uint Error)
        {
            Ndr20Writer Writer = new Ndr20Writer(16);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32(0);
            if (!Protects)
                Writer.WriteUInt32(0);
            Writer.WriteUInt32(Error);
            return Writer;
        }
    }
}
