using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: %APPDATA%\Microsoft\Protect\<SID> with one file per key and "Preferred". The files are Brovan's own, because a user
    // without a password has nothing to encrypt a key with.
    internal static class MasterKeyStore
    {
        internal const int KeyBytes = 64;

        private const string MachineFolder = @"C:\Windows\System32\Microsoft\Protect\S-1-5-18";
        private const string SystemFolder = MachineFolder + @"\User";
        private const string PreferredName = "Preferred";

        private const uint FileVersion = 1;
        private const int IdOffset = sizeof(uint);
        private const int IdBytes = 16;
        private const int KeyOffset = IdOffset + IdBytes;
        private const int FileBytes = KeyOffset + KeyBytes;

        private const int LockTimeoutMilliseconds = 2000;

        // Null for an account that has no folder here.
        internal static string FolderOf(User Account, bool ForMachine) => Account switch
        {
            _ when ForMachine => MachineFolder,
            User.Standard or User.Admin => WinSysHelper.CurrentUserProfile + @"\AppData\Roaming\Microsoft\Protect\" + NtQueryInformationToken.InteractiveUserSidText,
            User.System => SystemFolder,
            _ => null,
        };

        // The Win32 error of the call that needs the key.
        internal static uint Read(string Folder, Guid Id, Span<byte> Key)
        {
            try
            {
                return TryRead(Folder, Id, Key) ? 0 : DataProtection.BadKeyState;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[DataProtection] A master key in {Folder} cannot be read: {Error.Message}");
                return DataProtection.ErrorInternalError;
            }
        }

        private static bool TryRead(string Folder, Guid Id, Span<byte> Key)
        {
            Span<byte> Record = stackalloc byte[FileBytes];
            try
            {
                if (!TryReadFile(Folder, Id.ToString(), Record) || BinaryPrimitives.ReadUInt32LittleEndian(Record) != FileVersion
                    || new Guid(Record.Slice(IdOffset, IdBytes)) != Id)
                    return false;

                Record.Slice(KeyOffset).CopyTo(Key);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Record);
            }
        }

        // False when the host cannot keep a key, which is logged.
        internal static bool TryGetPreferred(string Folder, out Guid Id, Span<byte> Key)
        {
            Id = Guid.Empty;
            try
            {
                return TryReadPreferred(Folder, out Id, Key) || TryMakePreferred(Folder, out Id, Key);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[DataProtection] No master key in {Folder}: {Error.Message}");
                return false;
            }
        }

        private static bool TryReadPreferred(string Folder, out Guid Id, Span<byte> Key)
        {
            Span<byte> Name = stackalloc byte[IdBytes];
            Id = TryReadFile(Folder, PreferredName, Name) ? new Guid(Name) : Guid.Empty;
            return Id != Guid.Empty && TryRead(Folder, Id, Key);
        }

        private static bool TryMakePreferred(string Folder, out Guid Id, Span<byte> Key)
        {
            Id = Guid.Empty;
            using CrossProcessLock Lock = CrossProcessLock.OpenForBase(LockName, AppContext.BaseDirectory);
            if (Lock == null || !Lock.Enter(LockTimeoutMilliseconds).IsAcquired())
            {
                Utils.LogError($"[DataProtection] No master key in {Folder}: its lock is taken.");
                return false;
            }

            Span<byte> Record = stackalloc byte[FileBytes];
            try
            {
                if (TryReadPreferred(Folder, out Id, Key))
                    return true;

                Id = Guid.NewGuid();
                BinaryPrimitives.WriteUInt32LittleEndian(Record, FileVersion);
                Id.TryWriteBytes(Record.Slice(IdOffset, IdBytes));
                RandomNumberGenerator.Fill(Record.Slice(KeyOffset));
                WriteFile(Folder, Id.ToString(), Record, false);
                try
                {
                    WriteFile(Folder, PreferredName, Record.Slice(IdOffset, IdBytes), true);
                }
                catch
                {
                    File.Delete(HostPathOf(Folder, Id.ToString(), false));
                    throw;
                }

                Record.Slice(KeyOffset).CopyTo(Key);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Record);
                Lock.Exit();
            }
        }

        private static string LockName => "BrovanMasterKeys_" + Convert.ToHexString(
            SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Path.GetFullPath(GeneralHelper.IO.VirtualFileSystemRoot).ToLowerInvariant())), 0, 8);

        // The layers below the store hold the host user's own files, so a key is looked for in the store alone.
        private static string HostPathOf(string Folder, string Name, bool Create)
        {
            string HostPath = GeneralHelper.IO.ResolveVirtualHostPath(Folder + "\\" + Name, BinaryFormat.PE, Create, NativeSystemView: true);
            return HostPath != null && GeneralHelper.IO.IsUnderRoot(HostPath, GeneralHelper.IO.VirtualFileSystemRoot) ? HostPath : null;
        }

        private static bool TryReadFile(string Folder, string Name, Span<byte> Content)
        {
            string HostPath = HostPathOf(Folder, Name, false);
            if (HostPath == null || !File.Exists(HostPath))
                return false;

            using FileStream Stream = new FileStream(HostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 0);
            return Stream.Length == Content.Length && Stream.ReadAtLeast(Content, Content.Length, false) == Content.Length;
        }

        private static void WriteFile(string Folder, string Name, ReadOnlySpan<byte> Content, bool Replace)
        {
            string HostPath = HostPathOf(Folder, Name, true) ?? throw new IOException($"{Name} has no place in the store.");
            byte[] Bytes = Content.ToArray();
            try
            {
                WindowsFileStream.PlaceStoreFile(Folder + "\\" + Name, HostPath, Replace, Staged =>
                {
                    using FileStream Stream = new FileStream(Staged, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0);
                    Stream.Write(Bytes);
                    Stream.Flush(true);
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Bytes);
            }
        }
    }
}
