using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The blob of CryptProtectData, as dpapisrv.dll writes and reads it. No field is aligned.
    internal static class DataProtection
    {
        internal const uint ErrorInvalidData = 13;
        internal const uint ErrorNotSupported = 50;
        internal const uint ErrorPasswordRestriction = 1325;
        internal const uint ErrorInternalError = 1359;
        internal const uint BadKeyState = 0x8009000B;

        // HRESULT_FROM_NT(STATUS_INVALID_PARAMETER)
        private const uint UnknownAlgorithm = 0xD000000D;

        internal const uint FlagLocalMachine = 4;
        private const uint FlagPromptOnUnprotect = 1;
        private const uint FlagAudit = 0x10;

        private const uint Version = 1;
        private const uint CipherAes256 = 0x6610;
        private const uint CipherBits = 256;
        private const uint HashSha512 = 0x800E;
        private const uint HashBits = 512;
        private const int SaltBytes = 32;
        private const int CipherKeyBytes = 32;
        private const int CipherBlockBytes = 16;
        private const int MinOuterBytes = 0x14;

        private static readonly Guid Provider = new("df9d8cd0-1501-11d1-8c7a-00c04fc297eb");

        // Description is UTF-16 with its null.
        internal static uint Protect(User Account, uint Flags, ReadOnlySpan<byte> Data, ReadOnlySpan<byte> Description, ReadOnlySpan<byte> Entropy,
            out byte[] Blob)
        {
            Blob = null;
            string Folder = MasterKeyStore.FolderOf(Account, (Flags & FlagLocalMachine) != 0);
            if (Folder == null)
                return ErrorNotSupported;

            Span<byte> MasterKey = stackalloc byte[MasterKeyStore.KeyBytes];
            Span<byte> Secret = stackalloc byte[SHA1.HashSizeInBytes];
            try
            {
                if (!MasterKeyStore.TryGetPreferred(Folder, out Guid Id, MasterKey))
                    return ErrorInternalError;

                SHA1.HashData(MasterKey, Secret);
                Span<byte> Salt = stackalloc byte[SaltBytes];
                RandomNumberGenerator.Fill(Salt);

                int DataBytes = Data.Length / CipherBlockBytes * CipherBlockBytes + CipherBlockBytes;
                byte[] Made = new byte[sizeof(uint) * 13 + 2 * 16 + 2 * SaltBytes + Description.Length + DataBytes + SHA512.HashSizeInBytes];
                BlobWriter Writer = new BlobWriter(Made);
                Writer.Write(Version);
                Writer.Write(Provider);
                int Signed = Writer.Position;
                Writer.Write(Version);
                Writer.Write(Id);
                Writer.Write(Flags & (FlagLocalMachine | FlagAudit));
                Writer.WriteSized(Description);
                Writer.Write(CipherAes256);
                Writer.Write(CipherBits);
                Writer.WriteSized(Salt);
                Writer.WriteSized(default);
                Writer.Write(HashSha512);
                Writer.Write(HashBits);
                Span<byte> SignatureSalt = Writer.TakeSized(SaltBytes);
                RandomNumberGenerator.Fill(SignatureSalt);

                using (Aes Cipher = CreateCipher(Secret, Salt, Entropy))
                    Cipher.EncryptCbc(Data, stackalloc byte[CipherBlockBytes], Writer.TakeSized(DataBytes));

                ReadOnlySpan<byte> SignedBytes = Made.AsSpan(Signed, Writer.Position - Signed);
                Sign(Secret, SignatureSalt, Entropy, SignedBytes, Writer.TakeSized(SHA512.HashSizeInBytes));
                Blob = Made;
                return 0;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MasterKey);
                CryptographicOperations.ZeroMemory(Secret);
            }
        }

        // Description is the part of the blob, UTF-16 with its null. The caller clears the data when it is done with it.
        internal static uint Unprotect(User Account, bool MayPrompt, ReadOnlySpan<byte> Blob, ReadOnlySpan<byte> Entropy, out byte[] Data, out int DataLength,
            out ReadOnlySpan<byte> Description)
        {
            Data = null;
            DataLength = 0;
            Description = default;
            if (Blob.Length < MinOuterBytes || BinaryPrimitives.ReadUInt32LittleEndian(Blob) != Version)
                return ErrorInvalidData;

            ReadOnlySpan<byte> Signed = Blob.Slice(MinOuterBytes);
            BlobReader Reader = new BlobReader(Signed);
            if (!Reader.TryRead(out uint KeyVersion) || KeyVersion != Version || !Reader.TryRead(out Guid Id) || !Reader.TryRead(out uint Flags)
                || !Reader.TryReadSized(out ReadOnlySpan<byte> Text) || !IsTerminated(Text)
                || !Reader.TryRead(out uint Cipher) || !Reader.TryRead(out uint CipherKeyBits)
                || !Reader.TryReadSized(out ReadOnlySpan<byte> Salt) || Salt.Length > SaltBytes
                || !Reader.TryReadSized(out ReadOnlySpan<byte> StrongSalt) || StrongSalt.Length > SaltBytes
                || !Reader.TryRead(out uint Hash) || !Reader.TryRead(out uint HashKeyBits)
                || !Reader.TryReadSized(out ReadOnlySpan<byte> SignatureSalt) || SignatureSalt.Length > SaltBytes
                || !Reader.TryReadSized(out ReadOnlySpan<byte> Encrypted))
                return ErrorInvalidData;

            Signed = Signed.Slice(0, Reader.Position);
            if (!Reader.TryReadSized(out ReadOnlySpan<byte> Signature))
                return ErrorInvalidData;

            if (Cipher != CipherAes256 || Hash != HashSha512)
                return UnknownAlgorithm;

            if (CipherKeyBits != CipherBits || HashKeyBits != HashBits || Encrypted.Length == 0 || Encrypted.Length % CipherBlockBytes != 0)
                return ErrorInvalidData;

            if ((Flags & FlagPromptOnUnprotect) != 0)
                return MayPrompt ? ErrorNotSupported : ErrorPasswordRestriction;

            // The blob says whose key it needs, not the caller.
            string Folder = MasterKeyStore.FolderOf(Account, (Flags & FlagLocalMachine) != 0);
            if (Folder == null)
                return ErrorNotSupported;

            Span<byte> MasterKey = stackalloc byte[MasterKeyStore.KeyBytes];
            Span<byte> Secret = stackalloc byte[SHA1.HashSizeInBytes];
            try
            {
                uint Error = MasterKeyStore.Read(Folder, Id, MasterKey);
                if (Error != 0)
                    return Error;

                SHA1.HashData(MasterKey, Secret);
                Span<byte> Expected = stackalloc byte[SHA512.HashSizeInBytes];
                Sign(Secret, SignatureSalt, Entropy, Signed, Expected);
                if (!CryptographicOperations.FixedTimeEquals(Expected, Signature))
                    return ErrorInvalidData;

                byte[] Opened = new byte[Encrypted.Length];
                using Aes Decryptor = CreateCipher(Secret, Salt, Entropy);
                if (!Decryptor.TryDecryptCbc(Encrypted, stackalloc byte[CipherBlockBytes], Opened, out DataLength))
                    return ErrorInvalidData;

                Data = Opened;
                Description = Text;
                return 0;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MasterKey);
                CryptographicOperations.ZeroMemory(Secret);
            }
        }

        private static bool IsTerminated(ReadOnlySpan<byte> Text) => Text.Length >= 2 && Text.Length % 2 == 0 && Text[^1] == 0 && Text[^2] == 0;

        private static Aes CreateCipher(ReadOnlySpan<byte> Secret, ReadOnlySpan<byte> Salt, ReadOnlySpan<byte> Entropy)
        {
            Span<byte> Derived = stackalloc byte[SHA512.HashSizeInBytes];
            Sign(Secret, Salt, Entropy, default, Derived);
            Aes Cipher = Aes.Create();
            Cipher.SetKey(Derived.Slice(0, CipherKeyBytes));
            CryptographicOperations.ZeroMemory(Derived);
            return Cipher;
        }

        private static void Sign(ReadOnlySpan<byte> Secret, ReadOnlySpan<byte> Salt, ReadOnlySpan<byte> Entropy, ReadOnlySpan<byte> Content, Span<byte> Result)
        {
            using IncrementalHash Mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA512, Secret);
            Mac.AppendData(Salt);
            Mac.AppendData(Entropy);
            Mac.AppendData(Content);
            Mac.GetHashAndReset(Result);
        }

        private ref struct BlobWriter(Span<byte> Target)
        {
            private readonly Span<byte> Target = Target;

            internal int Position { get; private set; }

            private Span<byte> Take(int Length)
            {
                Span<byte> Taken = Target.Slice(Position, Length);
                Position += Length;
                return Taken;
            }

            internal void Write(uint Value) => BinaryPrimitives.WriteUInt32LittleEndian(Take(sizeof(uint)), Value);

            internal void Write(Guid Value) => Value.TryWriteBytes(Take(16));

            internal void WriteSized(scoped ReadOnlySpan<byte> Value) => Value.CopyTo(TakeSized(Value.Length));

            internal Span<byte> TakeSized(int Length)
            {
                Write((uint)Length);
                return Take(Length);
            }
        }

        private ref struct BlobReader(ReadOnlySpan<byte> Source)
        {
            private readonly ReadOnlySpan<byte> Source = Source;

            internal int Position { get; private set; }

            private bool TryTake(uint Length, out ReadOnlySpan<byte> Taken)
            {
                Taken = default;
                if (Length > (uint)(Source.Length - Position))
                    return false;

                Taken = Source.Slice(Position, (int)Length);
                Position += (int)Length;
                return true;
            }

            internal bool TryRead(out uint Value)
            {
                bool Read = TryTake(sizeof(uint), out ReadOnlySpan<byte> Bytes);
                Value = Read ? BinaryPrimitives.ReadUInt32LittleEndian(Bytes) : 0;
                return Read;
            }

            internal bool TryRead(out Guid Value)
            {
                bool Read = TryTake(16, out ReadOnlySpan<byte> Bytes);
                Value = Read ? new Guid(Bytes) : Guid.Empty;
                return Read;
            }

            internal bool TryReadSized(out ReadOnlySpan<byte> Value)
            {
                Value = default;
                return TryRead(out uint Length) && TryTake(Length, out Value);
            }
        }
    }
}
