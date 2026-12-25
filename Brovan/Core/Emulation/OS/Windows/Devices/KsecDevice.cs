using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class KsecDevice : IWinDevice
    {
        public string DeviceName => "\\Device\\KsecDD";

        private const uint IOCTL_KSEC_RNG = 0x390004;
        private const uint IOCTL_KSEC_RNG_REKEY = 0x390008;
        private const uint IOCTL_KSEC_ENCRYPT_MEMORY = 0x39000E;
        private const uint IOCTL_KSEC_DECRYPT_MEMORY = 0x390012;
        private const uint IOCTL_KSEC_ENCRYPT_MEMORY_CROSS_PROCESS = 0x390016;
        private const uint IOCTL_KSEC_DECRYPT_MEMORY_CROSS_PROCESS = 0x39001A;
        private const uint IOCTL_KSEC_ENCRYPT_MEMORY_SAME_LOGON = 0x39001E;
        private const uint IOCTL_KSEC_DECRYPT_MEMORY_SAME_LOGON = 0x390022;
        private const uint IOCTL_KSEC_ENCRYPT_MEMORY_FOR_SYSTEM = 0x39007A;
        private const uint IOCTL_KSEC_DECRYPT_MEMORY_FOR_SYSTEM = 0x39007E;
        private const uint IOCTL_KSEC_CNG_REQUEST = 0x390400;

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            InternalPath = DevicePath;
            Handler = Handle;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS Handle(uint IOCTL, ref DeviceData Data, BinaryEmulator Instance)
        {
            switch (IOCTL)
            {
                case IOCTL_KSEC_RNG:
                case IOCTL_KSEC_RNG_REKEY:
                    if (Data.OutputBuffer == null || Data.OutputLength == 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    uint Size = Math.Min(Data.OutputLength, (uint)Data.OutputBuffer.Length);
                    if (Size == 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    RandomNumberGenerator.Fill(Data.OutputBuffer.AsSpan(0, (int)Size));
                    Data.Information = Size;
                    return NTSTATUS.STATUS_SUCCESS;

                case IOCTL_KSEC_ENCRYPT_MEMORY:
                    return ChangeMemory(Instance, ref Data, KeyScope.Process, true);
                case IOCTL_KSEC_DECRYPT_MEMORY:
                    return ChangeMemory(Instance, ref Data, KeyScope.Process, false);
                case IOCTL_KSEC_ENCRYPT_MEMORY_CROSS_PROCESS:
                    return ChangeMemory(Instance, ref Data, KeyScope.Machine, true);
                case IOCTL_KSEC_DECRYPT_MEMORY_CROSS_PROCESS:
                    return ChangeMemory(Instance, ref Data, KeyScope.Machine, false);
                case IOCTL_KSEC_ENCRYPT_MEMORY_SAME_LOGON:
                    return ChangeMemory(Instance, ref Data, KeyScope.Logon, true);
                case IOCTL_KSEC_DECRYPT_MEMORY_SAME_LOGON:
                    return ChangeMemory(Instance, ref Data, KeyScope.Logon, false);
                case IOCTL_KSEC_ENCRYPT_MEMORY_FOR_SYSTEM:
                    return ChangeMemory(Instance, ref Data, KeyScope.System, true);
                case IOCTL_KSEC_DECRYPT_MEMORY_FOR_SYSTEM:
                    return ChangeMemory(Instance, ref Data, KeyScope.System, false);

                // NT serves these to its security authority alone.
                case 0x390028 or 0x39002C or 0x390030 or 0x390034 or 0x39003C or 0x39004C or 0x390050 or 0x390054 or 0x39006A or 0x39006F or 0x390080:
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                case IOCTL_KSEC_CNG_REQUEST:
                    if (Data.InputBuffer != null && KsecCngProviders.IsResolveRequest(Data.InputBuffer.AsSpan(0, (int)Math.Min(Data.InputLength, (uint)Data.InputBuffer.Length))))
                        return KsecCngProviders.Resolve(Instance, ref Data);

                    if (Data.OutputBuffer != null && Data.OutputLength > 0)
                    {
                        uint OutN = Math.Min(Data.OutputLength, (uint)Data.OutputBuffer.Length);
                        Data.OutputBuffer.AsSpan(0, (int)OutN).Clear();
                        Data.Information = OutN;
                    }
                    return NTSTATUS.STATUS_SUCCESS;

                default:
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
            }
        }

        private enum KeyScope : byte
        {
            Process,
            Machine,
            Logon,
            System,
        }

        // CngEncryptMemoryEx. The driver changes the locked output pages in place and takes only its length from the input.
        private static NTSTATUS ChangeMemory(BinaryEmulator Instance, ref DeviceData Data, KeyScope Scope, bool Encrypt)
        {
            uint Size = Data.OutputBuffer == null ? 0 : Data.OutputLength;
            if (Size == 0)
                return Data.InputBuffer == null ? NTSTATUS.STATUS_INVALID_PARAMETER : NTSTATUS.STATUS_SUCCESS;

            if (Size % 8 != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (Scope is KeyScope.Logon or KeyScope.System && !HasLogonKey(Caller))
                return NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL;

            ulong Logon = NtQueryInformationToken.AuthenticationIdOf(Caller);
            if (Scope == KeyScope.System && !Encrypt && Logon != WinToken.SystemLogonId)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Span<byte> Memory = Data.OutputBuffer.AsSpan(0, (int)Size);
            if (!Instance.ReadMemory(Data.UserBuffer, Memory))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Memory.Slice((int)Math.Min(Data.InputLength, Size)).Clear();
            ChangeBytes(Instance, Scope, Logon, Memory, Encrypt);
            Data.Information = Size;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool HasLogonKey(WinToken Caller) =>
            Caller.Type != TokenType.Impersonation || Caller.ImpersonationLevel > SecurityImpersonationLevel.SecurityIdentification;

        internal static void ChangeForLogon(BinaryEmulator Instance, WinToken Caller, Span<byte> Memory, bool Encrypt) =>
            ChangeBytes(Instance, KeyScope.Logon, NtQueryInformationToken.AuthenticationIdOf(Caller), Memory, Encrypt);

        // Memory is a multiple of 8 bytes. NT takes AES for a multiple of 16.
        private static void ChangeBytes(BinaryEmulator Instance, KeyScope Scope, ulong Logon, Span<byte> Memory, bool Encrypt)
        {
            bool Wide = Memory.Length % 16 == 0;
            Span<byte> Key = stackalloc byte[SHA256.HashSizeInBytes];
            DeriveKey(Instance, Scope, Logon, Key);
            using SymmetricAlgorithm Cipher = Wide ? Aes.Create() : TripleDES.Create();
            int BlockBytes = Cipher.BlockSize / 8;
            Cipher.Key = Key.Slice(0, Wide ? 16 : 24).ToArray();
            ReadOnlySpan<byte> Vector = BootSecret.Value.AsSpan(KeySecretBytes, BlockBytes);
            if (Encrypt)
                Cipher.EncryptCbc(Memory, Vector, Memory, PaddingMode.None);
            else
                Cipher.DecryptCbc(Memory, Vector, Memory, PaddingMode.None);

            CryptographicOperations.ZeroMemory(Key);
        }

        // The process id stays in use while the process lives, and the creation time tells it from an earlier one.
        private static void DeriveKey(BinaryEmulator Instance, KeyScope Scope, ulong Logon, Span<byte> Key)
        {
            Span<byte> Source = stackalloc byte[KeySecretBytes + 1 + 2 * sizeof(ulong)];
            BootSecret.Value.AsSpan(0, KeySecretBytes).CopyTo(Source);
            Span<byte> Owner = Source.Slice(KeySecretBytes);
            Owner.Clear();
            Owner[0] = (byte)Scope;
            if (Scope == KeyScope.Process)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Owner.Slice(1), Instance.WinHelper.PID);
                BinaryPrimitives.WriteInt64LittleEndian(Owner.Slice(9), Instance.WinHelper.OwnProcess.CreationTime);
            }
            else if (Scope == KeyScope.Logon)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Owner.Slice(1), Logon);
            }

            SHA256.HashData(Source, Key);
            CryptographicOperations.ZeroMemory(Source);
        }

        private const int KeySecretBytes = 32;
        private const int VectorBytes = 16;
        private const string BootSecretFile = "memory-key.bin";

        // NT makes these bytes at each boot. All processes of a session have them, and no other session.
        private static readonly Lazy<byte[]> BootSecret = new(static () =>
        {
            const int Bytes = KeySecretBytes + VectorBytes;
            byte[] Kept = GuestSession.TryReadRecord(BootSecretFile, Bytes);
            if (Kept?.Length == Bytes)
                return Kept;

            byte[] Made = RandomNumberGenerator.GetBytes(Bytes);
            GuestSession.KeepRecord(BootSecretFile, Made);
            Kept = GuestSession.TryReadRecord(BootSecretFile, Bytes);
            return Kept?.Length == Bytes ? Kept : Made;
        });
    }
}
