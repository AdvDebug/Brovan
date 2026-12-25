using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Helpers
{
    // Reads and in place writes go through the mapping. The file handle only grows the file.
    public sealed unsafe class RegistryHiveMap : IDisposable
    {
        private MemoryMappedFile Map;
        private MemoryMappedViewAccessor View;
        private byte* Base;

        public long Length { get; private set; }

        public static RegistryHiveMap TryCreate(FileStream Stream, long Length, bool Writable)
        {
            if (Stream == null || Length <= 0)
                return null;

            MemoryMappedFile Created = null;
            MemoryMappedViewAccessor Opened = null;

            try
            {
                MemoryMappedFileAccess Access = Writable ? MemoryMappedFileAccess.ReadWrite : MemoryMappedFileAccess.Read;

                Created = MemoryMappedFile.CreateFromFile(Stream, null, Length, Access, HandleInheritability.None, true);
                Opened = Created.CreateViewAccessor(0, Length, Access);

                byte* Pointer = null;
                Opened.SafeMemoryMappedViewHandle.AcquirePointer(ref Pointer);

                if (Pointer == null)
                {
                    Opened.Dispose();
                    Created.Dispose();
                    return null;
                }

                return new RegistryHiveMap { Map = Created, View = Opened, Base = Pointer, Length = Length };
            }
            catch (Exception)
            {
                try { Opened?.Dispose(); } catch { }
                try { Created?.Dispose(); } catch { }
                return null;
            }
        }

        public bool Covers(long Offset, int Count)
        {
            return Base != null && Offset >= 0 && Count >= 0 && Offset + Count <= Length;
        }

        public ReadOnlySpan<byte> Read(long Offset, int Count)
        {
            return new ReadOnlySpan<byte>(Base + Offset, Count);
        }

        public int ReadInt32(long Offset)
        {
            return Unsafe.ReadUnaligned<int>(Base + Offset);
        }

        public short ReadInt16(long Offset)
        {
            return Unsafe.ReadUnaligned<short>(Base + Offset);
        }

        public bool Matches(long Offset, byte First, byte Second)
        {
            byte* At = Base + Offset;
            return At[0] == First && At[1] == Second;
        }

        public void Write(long Offset, ReadOnlySpan<byte> Data)
        {
            Data.CopyTo(new Span<byte>(Base + Offset, Data.Length));
        }

        internal Action TakeFlush()
        {
            MemoryMappedViewAccessor Current = View;
            return () =>
            {
                try
                {
                    Current?.Flush();
                }
                catch (ObjectDisposedException)
                {
                    // A hive that grew has a new map, and the pages of the old one went back to the file.
                }
            };
        }

        public void Dispose()
        {
            try
            {
                if (View != null)
                {
                    View.SafeMemoryMappedViewHandle.ReleasePointer();
                    View.Dispose();
                    View = null;
                }
            }
            catch
            {
            }

            try
            {
                if (Map != null)
                {
                    Map.Dispose();
                    Map = null;
                }
            }
            catch
            {
            }

            Base = null;
            Length = 0;
        }
    }

    public class Hive : IDisposable
    {
        internal const int LockTimeoutMilliseconds = 5000;

        internal string NtMountPoint;
        internal string HostPath;
        internal string LockDirectory;
        internal RegistryHiveReader Reader;
        internal RegistryHiveWriter Writer;
        internal AppHive App;

        internal FileStream Stream;
        internal SafeFileHandle Handle;
        internal RegistryHiveMap Map;
        internal long Length;
        internal CrossProcessLock WriteLock;
        internal bool LockRequired;

        private uint SeenSequence;
        private uint SeenSecondSequence;

        internal bool Writable => Writer != null;

        internal uint ReaderGeneration => Reader != null ? Reader.Generation : 0;

        internal void NoteCurrentSequence()
        {
            try
            {
                Reader.TryReadSequence(out SeenSequence, out SeenSecondSequence);
            }
            catch
            {
            }
        }

        // NT leaves the two header sequence numbers apart while a write is in flight, so both have to match.
        internal void SyncFromDisk(bool WriteLockHeld = false)
        {
            uint First;
            uint Second;
            bool Read;

            try
            {
                Read = Reader.TryReadSequence(out First, out Second);
            }
            catch
            {
                Read = false;
                First = Second = 0;
            }

            if (!Read || (First == SeenSequence && Second == SeenSecondSequence))
            {
                // A reader without the lock can see the new sequence before the bins size that goes with it, so the
                // writer reads its header again under the lock. A failure there fails the write.
                if (WriteLockHeld && Writer != null)
                {
                    Writer.ReloadHeader();
                    if (!Read || Writer.FileLength != Length)
                    {
                        Length = Writer.FileLength;
                        Remap();
                        Reader.Invalidate(Length);
                    }
                }

                return;
            }

            SeenSequence = First;
            SeenSecondSequence = Second;

            if (Writer != null)
            {
                Writer.ReloadHeader();
                Length = Writer.FileLength;
            }
            else
            {
                try
                {
                    Length = Stream.Length;
                }
                catch (IOException)
                {
                    return;
                }
            }

            Remap();
            Reader.Invalidate(Length);
        }

        private const int UnlockedReads = 3;

        private (uint First, uint Second) DeadWrite;

        // Other processes write the hive in place, so a read can overlap a write.
        internal TResult Read<TState, TResult>(TState State, Func<RegistryHiveReader, TState, TResult> Take)
        {
            for (int i = 0; i < UnlockedReads; i++)
            {
                SyncFromDisk();
                try
                {
                    TResult Result = Take(Reader, State);
                    if (IsUndisturbed())
                        return Result;
                }
                catch (InvalidDataException) when (!IsUndisturbed())
                {
                }
            }

            bool Held = WriteLock != null && WriteLock.Enter(LockTimeoutMilliseconds).IsAcquired();
            try
            {
                SyncFromDisk(WriteLockHeld: Held);
                Reader.Invalidate(Length);
                if (Held)
                    DeadWrite = (SeenSequence, SeenSecondSequence);
                return Take(Reader, State);
            }
            finally
            {
                if (Held)
                    WriteLock.Exit();
            }
        }

        private bool IsUndisturbed()
        {
            Interlocked.MemoryBarrier();
            return Reader.TryReadSequence(out uint First, out uint Second) && First == SeenSequence && Second == SeenSecondSequence
                && (First == Second || DeadWrite == (First, Second));
        }

        internal Action TakeFlush()
        {
            if (Writer == null)
                return null;

            Action FlushMap = Map?.TakeFlush();
            Action FlushFile = GeneralHelper.IO.TakeFlush(Handle);
            return () =>
            {
                try
                {
                    FlushMap?.Invoke();
                }
                finally
                {
                    FlushFile();
                }
            };
        }

        internal bool CreateKey(string RelativePath, out bool CreatedNew)
        {
            bool Created = false;
            bool Result = Mutate(RelativePath, null, 0, null, MutationKind.CreateKey, ref Created);
            CreatedNew = Created;
            return Result;
        }

        internal bool DeleteKey(string RelativePath)
        {
            bool Created = false;
            return Mutate(RelativePath, null, 0, null, MutationKind.DeleteKey, ref Created);
        }

        internal bool SetValue(string RelativePath, string Name, int Type, byte[] Data)
        {
            bool Created = false;
            return Mutate(RelativePath, Name, Type, Data, MutationKind.SetValue, ref Created);
        }

        internal bool DeleteValue(string RelativePath, string Name)
        {
            bool Created = false;
            return Mutate(RelativePath, Name, 0, null, MutationKind.DeleteValue, ref Created);
        }

        // Changes gets every change Update made, also when it fails.
        internal bool TryUpdate(Func<HiveUpdate, bool> Update, List<HiveChange> Changes)
        {
            bool Created = false;
            return Mutate(null, null, 0, null, MutationKind.Update, ref Created, Update, Changes);
        }

        private enum MutationKind
        {
            CreateKey,
            DeleteKey,
            SetValue,
            DeleteValue,
            Update
        }

        private bool Mutate(string RelativePath, string Name, int Type, byte[] Data, MutationKind Kind, ref bool CreatedNew,
            Func<HiveUpdate, bool> Update = null, List<HiveChange> Changes = null)
        {
            if (Writer == null || (LockRequired && WriteLock == null))
                return false;

            bool Held = false;

            try
            {
                if (WriteLock != null)
                {
                    if (!WriteLock.Enter(LockTimeoutMilliseconds).IsAcquired())
                        return false;
                }

                Held = true;

                SyncFromDisk(WriteLockHeld: true);

                bool Finished = false;
                try
                {
                    switch (Kind)
                    {
                        case MutationKind.CreateKey:
                            Finished = Writer.TryCreateKey(RelativePath, out CreatedNew);
                            break;
                        case MutationKind.DeleteKey:
                            Finished = Writer.TryDeleteKey(RelativePath);
                            break;
                        case MutationKind.SetValue:
                            Finished = Writer.TrySetValue(RelativePath, Name, Type, Data);
                            break;
                        case MutationKind.DeleteValue:
                            Finished = Writer.TryDeleteValue(RelativePath, Name);
                            break;
                        case MutationKind.Update:
                            Finished = Update(new HiveUpdate(this, Changes));
                            break;
                    }

                    return Finished;
                }
                finally
                {
                    // Writes are in place, so a failed mutation still needs an unfinished header.
                    Writer.CommitHeader(Finished);

                    NoteCurrentSequence();
                    RefreshAfterWrite(Kind == MutationKind.DeleteKey ? RelativePath : null);
                }
            }
            catch (Exception Error)
            {
                Utils.LogError($"[-] A registry write to {NtMountPoint} failed: {Error.Message}");
                return false;
            }
            finally
            {
                if (Held)
                    WriteLock?.Exit();
            }
        }

        internal bool TryGetValue(string RelativePath, string Name, out ValueNode Value)
        {
            Value = null;
            return Reader.TryOpenPath(RelativePath, out RegistryHiveReader.HiveKey Key) && Reader.TryGetValue(Key, Name, out Value);
        }

        internal bool TryGetValueLength(string RelativePath, string Name, out int Length)
        {
            Length = 0;
            return Reader.TryOpenPath(RelativePath, out RegistryHiveReader.HiveKey Key) && Reader.TryGetValueLength(Key, Name, out Length);
        }

        internal void RefreshAfterWrite(string RemovedPath)
        {
            Length = Writer.FileLength;
            Remap();
            Reader.NoteWrite(Length, RemovedPath);
        }

        // A new hive bin lands past the end of the mapping.
        private void Remap()
        {
            if (Map == null || Map.Length >= Length)
                return;

            RegistryHiveMap Replacement = RegistryHiveMap.TryCreate(Stream, Length, Writer != null);
            if (Replacement == null)
                return;

            Map.Dispose();
            Map = Replacement;
            Reader?.UseMap(Replacement);
            Writer?.UseMap(Replacement);
        }

        public void Dispose()
        {
            try { Reader = null; } catch { }
            try { Writer = null; } catch { }
            try { Handle = null; } catch { }

            try
            {
                if (Map != null)
                {
                    Map.Dispose();
                    Map = null;
                }
            }
            catch
            {
            }

            try
            {
                if (Stream != null)
                {
                    Stream.Dispose();
                    Stream = null;
                }
            }
            catch
            {
            }

            try
            {
                if (WriteLock != null)
                {
                    WriteLock.Dispose();
                    WriteLock = null;
                }
            }
            catch
            {
            }
        }
    }

    public readonly record struct HiveChange(string RelativePath, uint Filter);

    public sealed class HiveUpdate
    {
        // NT: REG_NOTIFY_CHANGE_NAME and REG_NOTIFY_CHANGE_LAST_SET.
        private const uint NameChanged = 0x1;
        private const uint ValueChanged = 0x4;

        private readonly Hive Owner;
        private readonly List<HiveChange> Changes;

        internal HiveUpdate(Hive Owner, List<HiveChange> Changes)
        {
            this.Owner = Owner;
            this.Changes = Changes;
            StartedUnfinished = Owner.Reader.HoldsUnfinishedWrite();
        }

        // The header state is captured under the hive lock before the update can write.
        public bool StartedUnfinished { get; }

        public bool TryGetValue(string RelativePath, string Name, out ValueNode Value) => Owner.TryGetValue(RelativePath, Name, out Value);

        public bool TrySetValue(string RelativePath, string Name, int Type, byte[] Data)
        {
            bool Written = Owner.Writer.TrySetValue(RelativePath, Name, Type, Data);
            Owner.RefreshAfterWrite(null);
            if (Written)
                Changes.Add(new HiveChange(RelativePath, ValueChanged));
            return Written;
        }

        public bool TryDeleteValue(string RelativePath, string Name)
        {
            bool Deleted = Owner.Writer.TryDeleteValue(RelativePath, Name);
            Owner.RefreshAfterWrite(null);
            if (Deleted)
                Changes.Add(new HiveChange(RelativePath, ValueChanged));
            return Deleted;
        }

        // An absent key returns true with Found set to false.
        public bool TryFindKey(string RelativePath, out bool Found)
        {
            bool Readable = Owner.Reader.TryOpenStrictPath(RelativePath, out RegistryHiveReader.HiveKey Key);
            Found = Readable && Key != null;
            return Readable;
        }

        public bool TryRepairSubKeyCount(string RelativePath)
        {
            bool Repaired = Owner.Writer.TryRepairSubKeyCount(RelativePath);
            Owner.RefreshAfterWrite(null);
            return Repaired;
        }

        public bool TryGetSubKeyNames(string RelativePath, out ICollection<string> Names)
        {
            Names = null;
            if (!Owner.Reader.TryOpenPath(RelativePath, out RegistryHiveReader.HiveKey Key) || !Owner.Reader.TryGetSubKeyNames(ref Key, out Dictionary<string, int> Found))
                return false;

            Names = Found.Keys;
            return true;
        }

        // NT: a key with subkeys is not deleted.
        public bool TryDeleteKey(string RelativePath)
        {
            bool Deleted = Owner.Writer.TryDeleteKey(RelativePath);
            Owner.RefreshAfterWrite(Deleted ? RelativePath : null);
            if (Deleted)
            {
                int Split = RelativePath.TrimEnd('\\').LastIndexOf('\\');
                Changes.Add(new HiveChange(Split <= 0 ? "\\" : RelativePath.Substring(0, Split), NameChanged));
            }

            return Deleted;
        }

        // One level at a time, so each created key reports a name change on its parent as NtCreateKey does.
        public bool TryCreateKey(string RelativePath)
        {
            string Parent = string.Empty;
            foreach (string Part in RelativePath.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                string Path = Parent + "\\" + Part;
                bool Created = Owner.Writer.TryCreateKey(Path, out bool CreatedNew);
                if (!Created || CreatedNew)
                    Owner.RefreshAfterWrite(null);
                if (!Created)
                    return false;

                if (CreatedNew)
                    Changes.Add(new HiveChange(Parent.Length == 0 ? "\\" : Parent, NameChanged));
                Parent = Path;
            }

            return true;
        }
    }

    public class KeyNode
    {
        public string FullPath;
        public int CellOffset;
        public Dictionary<string, ValueNode> Values = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, KeyNode> Subkeys = new(StringComparer.OrdinalIgnoreCase);
        public bool ValuesParsed;
    }

    public class ValueNode
    {
        public string Name;
        public int Type;
        public byte[] Data;

        public bool TryGetUInt64(out ulong Number)
        {
            bool Exact = Data?.Length == sizeof(ulong);
            Number = Exact ? BinaryPrimitives.ReadUInt64LittleEndian(Data) : 0;
            return Exact;
        }
    }

    public sealed class RegistryHiveReader
    {
        internal const int MainRootOffset = 0x1000;
        internal const int MaxDataSegment = 16344;

        // Each with the cell size in front and without the name or the entries that follow.
        private const int KeyRecordBytes = 0x50;
        private const int ValueRecordBytes = 0x18;
        private const int ListHeaderBytes = 0x08;

        internal const ushort ListFast = 'l' | ('f' << 8);
        internal const ushort ListHashed = 'l' | ('h' << 8);
        internal const ushort ListPlain = 'l' | ('i' << 8);
        internal const ushort ListIndex = 'r' | ('i' << 8);

        private const int NameCompressedFlag = 0x0020;
        private const int ValueNameCompressedFlag = 0x0001;
        private static readonly Encoding StrictUnicode = new UnicodeEncoding(false, false, true);

        private readonly SafeFileHandle Handle;
        private RegistryHiveMap Map;
        private long Length;

        private readonly Dictionary<string, PathEntry> PathCache = new(StringComparer.OrdinalIgnoreCase);
        private HiveKey CachedRootKey;

        private struct PathEntry
        {
            public HiveKey Key;
            public uint Generation;
        }

        // Bumped when the hive changes, so a HiveKey re-reads its cell.
        internal uint Generation;

        public RegistryHiveReader(SafeFileHandle Handle, long Length)
        {
            this.Handle = Handle ?? throw new ArgumentNullException(nameof(Handle));
            this.Length = Length;
            ValidateRegf();
        }

        internal void Invalidate(long NewLength)
        {
            Length = NewLength;
            PathCache.Clear();
            CachedRootKey = null;
            Generation++;
        }

        // A key cell never moves while it lives, so only a removed path leaves the cache. It is cached under
        // every spelling the traversal used, so all of them go.
        internal void NoteWrite(long NewLength, string RemovedPath)
        {
            Length = NewLength;
            Generation++;

            if (string.IsNullOrEmpty(RemovedPath))
                return;

            RemovedPath = NormalizeRelativePath(RemovedPath);

            DropPathAndDescendants(RemovedPath);

            string Rewritten = RewriteControlSet(RemovedPath);
            if (!ReferenceEquals(Rewritten, RemovedPath))
                DropPathAndDescendants(Rewritten);

            if (RemovedPath.StartsWith("\\Wow6432Node\\", StringComparison.OrdinalIgnoreCase))
            {
                string Stripped = "\\" + RemovedPath.Substring("\\Wow6432Node\\".Length);
                DropPathAndDescendants(Stripped);

                string StrippedRewritten = RewriteControlSet(Stripped);
                if (!ReferenceEquals(StrippedRewritten, Stripped))
                    DropPathAndDescendants(StrippedRewritten);
            }
        }

        private void DropPathAndDescendants(string Path)
        {
            PathCache.Remove(Path);

            string Prefix = Path + "\\";
            List<string> Stale = null;

            foreach (string Cached in PathCache.Keys)
            {
                if (!Cached.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                    continue;

                Stale ??= new List<string>();
                Stale.Add(Cached);
            }

            if (Stale == null)
                return;

            for (int i = 0; i < Stale.Count; i++)
                PathCache.Remove(Stale[i]);
        }

        internal static string RewriteControlSet(string Path)
        {
            if (Path.IndexOf("\\CurrentControlSet\\", StringComparison.OrdinalIgnoreCase) == -1)
                return Path;

            return Path.Replace("\\CurrentControlSet\\", "\\ControlSet001\\", StringComparison.OrdinalIgnoreCase);
        }

        internal int RootCellOffset
        {
            get
            {
                int FromHeader = ReadI32(0x24);
                return FromHeader > 0 ? FromHeader : 0x20;
            }
        }

        internal bool TryReadSequence(out uint First, out uint Second)
        {
            First = 0;
            Second = 0;

            if (Length < 0x0C)
                return false;

            First = (uint)ReadI32(0x04);
            Second = (uint)ReadI32(0x08);
            return true;
        }

        internal const int HeaderChecksumOffset = 0x1FC;

        // regf stores checksum values 0 and 0xFFFFFFFF as 1 and 0xFFFFFFFE.
        internal static uint HeaderChecksum(ReadOnlySpan<byte> Header)
        {
            uint Checksum = 0;
            for (int Offset = 0; Offset < HeaderChecksumOffset; Offset += 4)
                Checksum ^= BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(Offset, 4));

            if (Checksum == 0)
                return 1;
            return Checksum == uint.MaxValue ? uint.MaxValue - 1 : Checksum;
        }

        internal bool HoldsUnfinishedWrite()
        {
            if (!TryReadSequence(out uint First, out uint Second))
                return false;
            if (First != Second)
                return true;
            if (Length < HeaderChecksumOffset + 4)
                return false;

            Span<byte> Header = stackalloc byte[HeaderChecksumOffset + 4];
            ReadSpan(0, Header);
            return HeaderChecksum(Header) != BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(HeaderChecksumOffset));
        }

        internal void UseMap(RegistryHiveMap Mapping)
        {
            Map = Mapping;
        }

        private int ReadRaw(Span<byte> Buffer, long Offset)
        {
            if (Map != null && Map.Covers(Offset, Buffer.Length))
            {
                Map.Read(Offset, Buffer.Length).CopyTo(Buffer);
                return Buffer.Length;
            }

            return RandomAccess.Read(Handle, Buffer, Offset);
        }

        public HiveKey GetRootKey()
        {
            return CachedRootKey ??= ReadKeyAtAbsolute(MainRootOffset + RootCellOffset);
        }

        private void StorePathResult(string Path, HiveKey Key)
        {
            if (PathCache.Count >= Settings.MemoryBudget.RegistryPathCacheEntries)
                PathCache.Clear();

            PathCache[Path] = new PathEntry { Key = Key, Generation = Generation };
        }

        public bool TryOpenPath(string RelativePath, out HiveKey Key)
        {
            Key = default;

            if (string.IsNullOrEmpty(RelativePath))
                return false;

            RelativePath = NormalizeRelativePath(RelativePath);

            if (RelativePath == "\\")
            {
                Key = GetRootKey();
                return true;
            }

            if (PathCache.TryGetValue(RelativePath, out PathEntry Cached) && (Cached.Key != null || Cached.Generation == Generation))
            {
                Key = Cached.Key;
                return Cached.Key != null;
            }

            bool Resolved = TryOpenPathUncached(RelativePath, out HiveKey Opened);
            StorePathResult(RelativePath, Resolved ? Opened : null);
            Key = Resolved ? Opened : default;
            return Resolved;
        }

        private bool TryOpenPathUncached(string RelativePath, out HiveKey Key)
        {
            Key = default;

            static bool TryTraverse(RegistryHiveReader Self, string Path, out HiveKey OutKey)
            {
                OutKey = default;

                HiveKey Current = Self.GetRootKey();

                Path = RewriteControlSet(Path);

                string[] Parts = Path.Trim('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
                string Prefix = string.Empty;
                for (int i = 0; i < Parts.Length; i++)
                {
                    Prefix = string.Concat(Prefix, "\\", Parts[i]);

                    if (Self.PathCache.TryGetValue(Prefix, out PathEntry CachedNode)
                        && (CachedNode.Key != null || CachedNode.Generation == Self.Generation))
                    {
                        if (CachedNode.Key == null)
                            return false;

                        Current = CachedNode.Key;
                        continue;
                    }

                    if (!Self.TryGetSubKey(Current, Parts[i], out HiveKey Next))
                    {
                        Self.StorePathResult(Prefix, null);
                        return false;
                    }

                    Self.StorePathResult(Prefix, Next);
                    Current = Next;
                }

                OutKey = Current;
                return true;
            }

            if (TryTraverse(this, RelativePath, out HiveKey Found))
            {
                Key = Found;
                return true;
            }

            // A hive with no Wow6432Node answers the 32-bit view from its root, as the writer does.
            if (RelativePath.StartsWith("\\Wow6432Node\\", StringComparison.OrdinalIgnoreCase) && !TryTraverse(this, "\\Wow6432Node", out _))
            {
                string Alt = "\\" + RelativePath.Substring("\\Wow6432Node\\".Length);
                if (TryTraverse(this, Alt, out Found))
                {
                    Key = Found;
                    return true;
                }
            }
            else if (RelativePath.Equals("\\Wow6432Node", StringComparison.OrdinalIgnoreCase))
            {
                if (TryTraverse(this, "\\", out Found))
                {
                    Key = Found;
                    return true;
                }
            }

            return false;
        }

        public bool TryGetValueLength(HiveKey Key, string Name, out int Length)
        {
            Length = 0;
            if (!Refresh(Key) || !TryFindValue(Key, Name ?? string.Empty, out RawHiveValue Raw))
                return false;

            Length = Raw.DataLength;
            return true;
        }

        // Writes and questions often alternate, so only a second question in a row is worth the table.
        private bool TryFindValue(HiveKey Key, string Name, out RawHiveValue Raw)
        {
            Raw = default;
            if (Key.ValuesAsked || Key.ValuesParsed)
            {
                EnsureValuesParsed(ref Key);
                return Key.Values != null && Key.Values.TryGetValue(Name, out Raw);
            }

            Key.ValuesAsked = true;
            if (Key.ValueCount <= 0)
                return false;

            int ListAbs = MainRootOffset + Key.ValueOffsets + 4;
            EnsureInBounds(ListAbs, Key.ValueCount * 4);

            for (int i = 0; i < Key.ValueCount; i++)
            {
                int RelOffset = ReadI32(ListAbs + (i * 4));
                int VkAbs = MainRootOffset + RelOffset;
                EnsureInBounds(VkAbs, ValueRecordBytes);
                if (!IsSignature(VkAbs + 4, (byte)'v', (byte)'k') || !ValueNameMatches(VkAbs, Name))
                    continue;

                Raw = ReadValueRecord(RelOffset, Name);
                return true;
            }

            return false;
        }

        private bool ValueNameMatches(int VkAbs, string Name)
        {
            const int StackLimit = 256;

            int Length = (ushort)ReadI16(VkAbs + 0x06);
            bool Compressed = ((ushort)ReadI16(VkAbs + 0x14) & ValueNameCompressedFlag) != 0;
            if (Length != (Compressed ? Name.Length : Name.Length * 2))
                return false;

            if (Length > StackLimit)
                return string.Equals(ReadValueName(VkAbs), Name, StringComparison.OrdinalIgnoreCase);

            EnsureInBounds(VkAbs + 0x18, Length);
            Span<byte> Stored = stackalloc byte[Length];
            ReadBytes(VkAbs + 0x18, Stored);
            return RegistryHiveWriter.NameEquals(Stored, Name, Compressed);
        }

        private RawHiveValue ReadValueRecord(int RelOffset, string Name)
        {
            int VkAbs = MainRootOffset + RelOffset;
            int Size = ReadI32(VkAbs + 0x08);
            bool Inline = (Size & unchecked((int)0x80000000)) != 0;
            return new RawHiveValue
            {
                Type = ReadI32(VkAbs + 0x10),
                Name = Name,
                DataLength = Size & 0x7FFFFFFF,
                DataOffset = Inline ? RelOffset + 0x0C : ReadI32(VkAbs + 0x0C) + 4,
                Inline = Inline
            };
        }

        public bool TryGetValue(HiveKey Key, string Name, out ValueNode Value)
        {
            Value = null;
            Name ??= string.Empty;

            if (!Refresh(Key) || !TryFindValue(Key, Name, out RawHiveValue Raw))
                return false;

            byte[] ValueData = ReadValueData(Raw);

            Value = new ValueNode
            {
                Name = Name,
                Type = Raw.Type,
                Data = ValueData
            };

            return true;
        }

        public bool TryGetSubKey(HiveKey Parent, string Name, out HiveKey SubKey)
        {
            SubKey = default;

            if (!Refresh(Parent))
                return false;

            HiveKey Local = Parent;

            if (Local.SubKeys == null)
            {
                if (TrySearchSubKey(Local.SubKeyBlockOffset, Name, 0, out int Found, out bool Searched))
                {
                    SubKey = ReadKeyAtAbsolute(MainRootOffset + Found);
                    return true;
                }

                if (Searched)
                    return false;
            }

            EnsureSubKeysParsed(ref Local);

            if (Local.SubKeys == null)
                return false;

            if (!Local.SubKeys.TryGetValue(Name, out int SubKeyRelOffset))
                return false;

            int Abs = MainRootOffset + SubKeyRelOffset;
            SubKey = ReadKeyAtAbsolute(Abs);
            return true;
        }

        // "lf" and "lh" lists are name ordered, so a name is found without reading the rest. A name outside
        // plain ASCII may order differently here than in the kernel, so Searched reports whether the whole
        // list was covered.
        private bool TrySearchSubKey(int BlockOffset, string Name, int Depth, out int Offset, out bool Searched)
        {
            Offset = 0;
            Searched = false;

            if (BlockOffset <= 0)
            {
                Searched = true;
                return false;
            }

            if (Depth > 4)
                return false;

            int ItemAbs = MainRootOffset + BlockOffset;
            EnsureInBounds(ItemAbs, ListHeaderBytes);

            ushort BlockType = ReadKind(ItemAbs + 4);
            bool Hashed = BlockType == ListFast || BlockType == ListHashed;

            int Count = (ushort)ReadI16(ItemAbs + 0x06);
            int EntriesAbs = ItemAbs + 0x08;

            if (BlockType == ListIndex)
            {
                EnsureInBounds(EntriesAbs, Count * 4);

                bool AllSearched = true;

                for (int i = 0; i < Count; i++)
                {
                    if (TrySearchSubKey(ReadI32(EntriesAbs + (i * 4)), Name, Depth + 1, out Offset, out bool ChildSearched))
                    {
                        Searched = true;
                        return true;
                    }

                    AllSearched &= ChildSearched;
                }

                Searched = AllSearched;
                return false;
            }

            if (!Hashed || !IsPlainName(Name))
                return false;

            Searched = true;
            EnsureInBounds(EntriesAbs, Count * 8);

            int Low = 0;
            int High = Count - 1;

            while (Low <= High)
            {
                int Middle = (Low + High) / 2;
                int Candidate = ReadI32(EntriesAbs + (Middle * 8));
                string CandidateName = ReadKeyName(MainRootOffset + Candidate);
                int Order = string.Compare(CandidateName, Name, StringComparison.OrdinalIgnoreCase);

                if (Order == 0)
                {
                    Offset = Candidate;
                    return true;
                }

                if (!IsPlainName(CandidateName))
                    Searched = false;

                if (Order < 0)
                    Low = Middle + 1;
                else
                    High = Middle - 1;
            }

            return false;
        }

        private static bool IsPlainName(string Name)
        {
            for (int i = 0; i < Name.Length; i++)
            {
                if (Name[i] > 0x7F)
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Resolves the Index'th "nk" offset in a subkey list, descending through "ri" index roots and
        /// decrementing Index by the size of each sublist it skips.
        /// </summary>
        private bool TryFindSubKeyOffset(int BlockOffset, ref int Index, int Depth, out int Offset)
        {
            const int MaxIndexDepth = 4;

            Offset = 0;

            if (BlockOffset <= 0 || Depth > MaxIndexDepth)
                return false;

            int ItemAbs = MainRootOffset + BlockOffset;
            EnsureInBounds(ItemAbs, ListHeaderBytes);

            ushort BlockType = ReadKind(ItemAbs + 4);
            bool Hashed = BlockType == ListFast || BlockType == ListHashed;
            bool IndexRoot = BlockType == ListIndex;

            if (!Hashed && !IndexRoot && BlockType != ListPlain)
                return false;

            int EntrySize = Hashed ? 8 : 4;
            int Count = (ushort)ReadI16(ItemAbs + 0x06);
            int EntriesAbs = ItemAbs + 0x08;

            EnsureInBounds(EntriesAbs, Count * EntrySize);

            if (!IndexRoot)
            {
                if (Index >= Count)
                {
                    Index -= Count;
                    return false;
                }

                Offset = ReadI32(EntriesAbs + (Index * EntrySize));
                return true;
            }

            for (int i = 0; i < Count; i++)
            {
                if (TryFindSubKeyOffset(ReadI32(EntriesAbs + (i * EntrySize)), ref Index, Depth + 1, out Offset))
                    return true;
            }

            return false;
        }

        public bool TryGetSubKeyNames(ref HiveKey Key, out Dictionary<string, int> Names)
        {
            Names = null;

            if (!Refresh(Key))
                return false;

            EnsureSubKeysParsed(ref Key);

            Names = Key.SubKeys;
            return Names != null;
        }

        // The order is that of NT, which numbers the children in list order.
        internal bool TryGetSubKeyNameAt(HiveKey Key, int Index, out string Name)
        {
            Name = null;
            if (Index < 0 || !Refresh(Key))
                return false;

            if (!Key.HasDamagedSubKey)
            {
                int Left = Index;
                if (!TryFindSubKeyOffset(Key.SubKeyBlockOffset, ref Left, 0, out int Offset))
                    return false;

                int Abs = MainRootOffset + Offset;
                EnsureInBounds(Abs, KeyRecordBytes);
                if (IsSignature(Abs + 4, (byte)'n', (byte)'k'))
                {
                    Name = ReadKeyName(Abs);
                    return true;
                }

                Key.HasDamagedSubKey = true;
            }

            EnsureSubKeysParsed(ref Key);
            foreach (string Whole in Key.SubKeys.Keys)
            {
                if (Index-- == 0)
                {
                    Name = Whole;
                    return true;
                }
            }

            return false;
        }

        // The sizes are the largest since the key last was empty, in bytes, as NT reports them.
        internal bool TryGetKeySizes(HiveKey Key, out HiveKeySizes Sizes)
        {
            Sizes = default;
            if (!Refresh(Key))
                return false;

            int NameField = ReadI32(Key.KeyBlockAbs + SubKeyNameSizeOffset);
            int LongestSubKeyName = NameField & 0xFFFF;

            // Where a hive has something in the upper half, the size in the lower half can be too small.
            if ((NameField & ~0xFFFF) != 0)
            {
                EnsureSubKeysParsed(ref Key);
                foreach (string SubKeyName in Key.SubKeys.Keys)
                    LongestSubKeyName = Math.Max(LongestSubKeyName, SubKeyName.Length * 2);
            }

            Sizes = new HiveKeySizes(Key.SubKeyCount, LongestSubKeyName, Key.ValueCount, ReadI32(Key.KeyBlockAbs + ValueNameSizeOffset),
                ReadI32(Key.KeyBlockAbs + ValueDataSizeOffset));
            return true;
        }

        public bool TryQueryKeyHeader(HiveKey Key, out int SubKeyCount, out int ValueCount, out string Name)
        {
            SubKeyCount = 0;
            ValueCount = 0;
            Name = null;

            if (!Refresh(Key))
                return false;

            int Abs = Key.KeyBlockAbs;
            EnsureInBounds(Abs, KeyRecordBytes);

            if (!IsSignature(Abs + 4, (byte)'n', (byte)'k'))
                return false;

            SubKeyCount = ReadI32(Abs + 0x18);
            ValueCount = ReadI32(Abs + 0x28);

            Name = ReadKeyName(Abs);
            return true;
        }

        // NT numbers the values in the order they were made.
        internal bool TryGetValueAt(HiveKey Key, int Index, out RawHiveValue Raw)
        {
            Raw = default;
            if (Index < 0 || !Refresh(Key) || Index >= Key.ValueCount)
                return false;

            if (!Key.HasDamagedValue)
            {
                int ListAbs = MainRootOffset + Key.ValueOffsets + 4;
                EnsureInBounds(ListAbs, Key.ValueCount * 4);

                int RelOffset = ReadI32(ListAbs + (Index * 4));
                int VkAbs = MainRootOffset + RelOffset;
                EnsureInBounds(VkAbs, ValueRecordBytes);
                if (IsSignature(VkAbs + 4, (byte)'v', (byte)'k'))
                {
                    Raw = ReadValueRecord(RelOffset, ReadValueName(VkAbs));
                    return true;
                }

                Key.HasDamagedValue = true;
            }

            EnsureValuesParsed(ref Key);
            foreach (RawHiveValue Whole in Key.Values.Values)
            {
                if (Index-- == 0)
                {
                    Raw = Whole;
                    return true;
                }
            }

            return false;
        }

        public bool TryEnumerateValueFull(HiveKey Key, int Index, out string Name, out int Type, out byte[] Data)
        {
            bool Found = TryGetValueAt(Key, Index, out RawHiveValue Raw);
            Name = Raw.Name;
            Type = Raw.Type;
            Data = Found ? ReadValueData(Raw) : null;
            return Found;
        }

        public bool TryReadValueData(HiveKey Key, string Name, out byte[] Data)
        {
            Data = null;

            if (!Refresh(Key) || !TryFindValue(Key, Name ?? string.Empty, out RawHiveValue Raw))
                return false;

            Data = ReadValueData(Raw);
            return true;
        }

        internal bool TryGetStrictRoot(out HiveKey Key) => TryReadStrictKey(ReadI32(0x24), out Key, out _);

        // Unreadable paths return false. Absent paths return true with a null Key.
        internal bool TryOpenStrictPath(string RelativePath, out HiveKey Key)
        {
            if (!TryGetStrictRoot(out Key))
                return false;

            foreach (string Part in RelativePath.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                if (!TryGetStrictSubKey(Key, Part, out Key))
                    return false;
                if (Key == null)
                    return true;
            }

            return true;
        }

        internal bool TryGetStrictSubKey(HiveKey Parent, string Name, out HiveKey Key)
        {
            bool Complete = TryGetStrictSubKeys(Parent, 16384, out Dictionary<string, HiveKey> Keys);
            Keys.TryGetValue(Name, out Key);
            return Complete;
        }

        internal bool TryGetStrictSubKeys(HiveKey Key, int Limit, out Dictionary<string, HiveKey> Keys)
        {
            Keys = new Dictionary<string, HiveKey>(StringComparer.OrdinalIgnoreCase);
            if (Key.SubKeyCount == 0 && Key.SubKeyBlockOffset is 0 or -1)
                return true;

            int Remaining = 32768;
            bool Complete = ReadStrictSubKeys(Key.SubKeyBlockOffset, Keys, Limit, 0, ref Remaining);
            return Complete && Keys.Count == Key.SubKeyCount;
        }

        private bool ReadStrictSubKeys(int Relative, Dictionary<string, HiveKey> Keys, int Limit, int Depth, ref int Remaining)
        {
            if (Depth > 4 || !TryStrictCell(Relative, 4, out int Abs, out int Size))
                return false;

            Span<byte> Header = stackalloc byte[4];
            ReadSpan(Abs, Header);
            ushort Kind = BinaryPrimitives.ReadUInt16LittleEndian(Header);
            int Count = BinaryPrimitives.ReadUInt16LittleEndian(Header[2..]);
            int Width = Kind switch
            {
                ListFast or ListHashed => 8,
                ListPlain or ListIndex => 4,
                _ => 0
            };
            if (Width == 0 || Count > (Size - 4) / Width)
                return false;

            bool Complete = true;
            for (int Index = 0; Index < Count; Index++)
            {
                if (Remaining == 0)
                    return false;
                Remaining--;
                int Child = ReadI32(Abs + 4 + Index * Width);
                if (Kind == ListIndex)
                    Complete &= ReadStrictSubKeys(Child, Keys, Limit, Depth + 1, ref Remaining);
                else if (Keys.Count == Limit)
                    return false;
                else
                    Complete &= TryReadStrictKey(Child, out HiveKey Key, out string Name) && Keys.TryAdd(Name, Key);
            }

            return Complete;
        }

        private bool TryReadStrictKey(int Relative, out HiveKey Key, out string Name)
        {
            Key = null;
            Name = null;
            if (!TryStrictCell(Relative, 0x4C, out int Abs, out int Size))
                return false;

            Span<byte> Header = stackalloc byte[0x4C];
            ReadSpan(Abs, Header);
            int NameBytes = BinaryPrimitives.ReadUInt16LittleEndian(Header[0x48..]);
            bool Compressed = (BinaryPrimitives.ReadUInt16LittleEndian(Header[2..]) & NameCompressedFlag) != 0;
            if (Header[0] != 'n' || Header[1] != 'k' || NameBytes == 0 ||
                !TryReadStrictName(Abs + Header.Length, Size - Header.Length, NameBytes, Compressed, out Name) ||
                Name.Contains('\\'))
                return false;

            int SubKeyCount = BinaryPrimitives.ReadInt32LittleEndian(Header[0x14..]);
            int ValueCount = BinaryPrimitives.ReadInt32LittleEndian(Header[0x24..]);
            if (SubKeyCount < 0 || ValueCount < 0)
                return false;

            Key = new HiveKey
            {
                KeyBlockAbs = Abs - 4,
                ParentCell = BinaryPrimitives.ReadInt32LittleEndian(Header[0x10..]),
                Name = Name,
                SubKeyCount = SubKeyCount,
                SubKeyBlockOffset = BinaryPrimitives.ReadInt32LittleEndian(Header[0x1C..]),
                ValueCount = ValueCount,
                ValueOffsets = BinaryPrimitives.ReadInt32LittleEndian(Header[0x28..]),
                Stamp = BinaryPrimitives.ReadInt32LittleEndian(Header[0x44..]),
                Generation = Generation
            };
            return true;
        }

        internal bool TryReadStrictStrings(HiveKey Key, string[] Requested, ref int RemainingChecks, out string[] Values)
        {
            const int MaxValues = 1024;
            const int MaxStringBytes = 8192;
            Values = new string[Requested.Length];
            if (Key.ValueCount == 0)
                return Key.ValueOffsets is 0 or -1;
            if (Key.ValueCount > MaxValues || !TryStrictCell(Key.ValueOffsets, Key.ValueCount * 4, out int List, out _))
                return false;

            Span<byte> Header = stackalloc byte[0x14];
            HashSet<string> Seen = new(StringComparer.OrdinalIgnoreCase);
            bool Complete = true;
            for (int Index = 0; Index < Key.ValueCount; Index++)
            {
                if (RemainingChecks == 0)
                    return false;
                RemainingChecks--;

                if (!TryStrictCell(ReadI32(List + Index * 4), Header.Length, out int Abs, out int CellSize))
                {
                    Complete = false;
                    continue;
                }

                ReadSpan(Abs, Header);
                int NameBytes = BinaryPrimitives.ReadUInt16LittleEndian(Header[2..]);
                bool Compressed = (BinaryPrimitives.ReadUInt16LittleEndian(Header[0x10..]) & ValueNameCompressedFlag) != 0;
                if (Header[0] != 'v' || Header[1] != 'k' ||
                    !TryReadStrictName(Abs + Header.Length, CellSize - Header.Length, NameBytes, Compressed, out string Name) ||
                    !Seen.Add(Name))
                {
                    Complete = false;
                    continue;
                }

                int Field = Array.FindIndex(Requested, RequestedName => RequestedName.Equals(Name, StringComparison.OrdinalIgnoreCase));
                if (Field < 0)
                    continue;

                int RawSize = BinaryPrimitives.ReadInt32LittleEndian(Header[4..]);
                int Bytes = RawSize & int.MaxValue;
                int Type = BinaryPrimitives.ReadInt32LittleEndian(Header[0xC..]);
                if (Type is not (1 or 2) || Bytes > MaxStringBytes || (Bytes & 1) != 0 || RawSize < 0 && Bytes > 4)
                {
                    Complete = false;
                    continue;
                }

                int Data = Abs + 8;
                if (RawSize >= 0 && Bytes != 0)
                {
                    if (RemainingChecks == 0)
                        return false;
                    RemainingChecks--;
                    if (!TryStrictCell(BinaryPrimitives.ReadInt32LittleEndian(Header[8..]), Bytes, out Data, out _))
                    {
                        Complete = false;
                        continue;
                    }
                }

                byte[] Text = new byte[Bytes];
                ReadSpan(Data, Text);
                if (TryDecodeStrictString(Text, false, out string Value, TrimTerminator: true))
                    Values[Field] = Value;
                else
                    Complete = false;
            }

            return Complete;
        }

        private bool TryReadStrictName(int Abs, int Available, int Bytes, bool Compressed, out string Name)
        {
            Name = null;
            if (Bytes > 1024 || Bytes > Available || (!Compressed && (Bytes & 1) != 0))
                return false;

            Span<byte> Text = stackalloc byte[Bytes];
            ReadSpan(Abs, Text);
            return TryDecodeStrictString(Text, Compressed, out Name, TrimTerminator: false);
        }

        private static bool TryDecodeStrictString(ReadOnlySpan<byte> Text, bool Compressed, out string Value, bool TrimTerminator)
        {
            try
            {
                Value = (Compressed ? Encoding.Latin1 : StrictUnicode).GetString(Text);
                if (TrimTerminator)
                    Value = Value.TrimEnd('\0');
                return !Value.Contains('\0');
            }
            catch (DecoderFallbackException)
            {
                Value = null;
                return false;
            }
        }

        private bool TryStrictCell(int Relative, int Minimum, out int Data, out int DataSize)
        {
            Data = 0;
            DataSize = 0;
            long Abs = (long)MainRootOffset + Relative;
            if (Relative < 0x20 || (Relative & 7) != 0 || Abs > Math.Min(Length, int.MaxValue) - 4)
                return false;

            long Size = -(long)ReadI32((int)Abs);
            if (Size < Minimum + 4L || (Size & 7) != 0 || Size > Math.Min(Length, int.MaxValue) - Abs)
                return false;

            Data = (int)Abs + 4;
            DataSize = (int)Size - 4;
            return true;
        }

        private void ValidateRegf()
        {
            if (Length < 4)
                throw new InvalidDataException("Hive too small");

            if (ReadAscii(0, 4) != "regf")
                throw new InvalidDataException("Invalid regf signature");
        }

        internal bool IsLive(HiveKey Key) => Refresh(Key);

        private bool Refresh(HiveKey Key)
        {
            if (Key == null)
                return false;

            if (Key.Generation == Generation)
                return !Key.Invalid;

            Key.Generation = Generation;
            Key.ValuesAsked = false;
            Key.ValuesParsed = false;
            Key.SubKeysParsed = false;
            Key.Values = null;
            Key.SubKeys = null;

            if (Key.KeyBlockAbs <= 0 || (long)Key.KeyBlockAbs + KeyRecordBytes > Length || !IsSignature(Key.KeyBlockAbs + 4, (byte)'n', (byte)'k')
                || ReadI32(Key.KeyBlockAbs + ParentCellOffset) != Key.ParentCell || ReadI32(Key.KeyBlockAbs + StampOffset) != Key.Stamp
                || ReadKeyName(Key.KeyBlockAbs) != Key.Name)
            {
                Key.Invalid = true;
                return false;
            }

            Key.Invalid = false;
            Key.SubKeyCount = ReadI32(Key.KeyBlockAbs + 0x18);
            Key.SubKeyBlockOffset = ReadI32(Key.KeyBlockAbs + 0x20);
            Key.ValueCount = ReadI32(Key.KeyBlockAbs + 0x28);
            Key.ValueOffsets = ReadI32(Key.KeyBlockAbs + 0x2C);
            return true;
        }

        private const int ParentCellOffset = 0x14;

        // NT uses WorkVar only in memory. The writer puts a number there that tells two keys in one cell apart.
        private const int StampOffset = 0x48;

        // The upper half holds the user, virtualization and debug flags.
        internal const int SubKeyNameSizeOffset = 0x38;
        internal const int ValueNameSizeOffset = 0x40;
        internal const int ValueDataSizeOffset = 0x44;

        private HiveKey ReadKeyAtAbsolute(int Abs)
        {
            EnsureInBounds(Abs, KeyRecordBytes);

            if (!IsSignature(Abs + 4, (byte)'n', (byte)'k'))
                throw new InvalidDataException($"Expected nk at {Abs:X}");

            int SubKeyCount = ReadI32(Abs + 0x18);
            int SubKeys = ReadI32(Abs + 0x20);
            int ValueCount = ReadI32(Abs + 0x28);
            int Offsets = ReadI32(Abs + 0x2C);

            return new HiveKey
            {
                KeyBlockAbs = Abs,
                ParentCell = ReadI32(Abs + ParentCellOffset),
                Stamp = ReadI32(Abs + StampOffset),
                Name = ReadKeyName(Abs),
                SubKeyBlockOffset = SubKeys,
                SubKeyCount = SubKeyCount,
                ValueCount = ValueCount,
                ValueOffsets = Offsets,
                Generation = Generation,
                ValuesParsed = false,
                SubKeysParsed = false,
                Values = null,
                SubKeys = null
            };
        }

        private string ReadKeyName(int Abs)
        {
            int Flags = (ushort)ReadI16(Abs + 0x06);
            short NameLen = ReadI16(Abs + 0x4C);
            return ReadRecordName(Abs + 0x50, NameLen, (Flags & NameCompressedFlag) != 0);
        }

        private void EnsureValuesParsed(ref HiveKey Key)
        {
            if (Key.ValuesParsed)
                return;

            Key.ValuesParsed = true;

            Dictionary<string, RawHiveValue> Values = new(Key.ValueCount > 0 ? Key.ValueCount : 0, StringComparer.OrdinalIgnoreCase);

            if (Key.ValueCount <= 0)
            {
                Key.Values = Values;
                return;
            }

            int ListAbs = MainRootOffset + Key.ValueOffsets + 4;
            EnsureInBounds(ListAbs, Key.ValueCount * 4);

            for (int i = 0; i < Key.ValueCount; i++)
            {
                int RelOffset = ReadI32(ListAbs + (i * 4));
                int VkAbs = MainRootOffset + RelOffset;

                EnsureInBounds(VkAbs, ValueRecordBytes);

                if (!IsSignature(VkAbs + 4, (byte)'v', (byte)'k'))
                    continue;

                string ValueName = ReadValueName(VkAbs);
                Values.TryAdd(ValueName, ReadValueRecord(RelOffset, ValueName));
            }

            Key.Values = Values;
        }

        private void EnsureSubKeysParsed(ref HiveKey Key)
        {
            if (Key.SubKeysParsed)
                return;

            Key.SubKeysParsed = true;

            Dictionary<string, int> SubKeys = new(Key.SubKeyCount > 0 ? Key.SubKeyCount : 0, StringComparer.OrdinalIgnoreCase);

            CollectSubKeys(Key.SubKeyBlockOffset, SubKeys, 0);

            Key.SubKeys = SubKeys;
        }

        private void CollectSubKeys(int BlockOffset, Dictionary<string, int> SubKeys, int Depth)
        {
            const int MaxIndexDepth = 4;

            if (BlockOffset <= 0 || Depth > MaxIndexDepth)
                return;

            int ItemAbs = MainRootOffset + BlockOffset;
            EnsureInBounds(ItemAbs, ListHeaderBytes);

            ushort BlockType = ReadKind(ItemAbs + 4);
            bool Hashed = BlockType == ListFast || BlockType == ListHashed;
            bool IndexRoot = BlockType == ListIndex;

            if (!Hashed && !IndexRoot && BlockType != ListPlain)
                return;

            int EntrySize = Hashed ? 8 : 4;
            int Count = (ushort)ReadI16(ItemAbs + 0x06);
            int EntriesAbs = ItemAbs + 0x08;

            EnsureInBounds(EntriesAbs, Count * EntrySize);

            for (int i = 0; i < Count; i++)
            {
                int Offset = ReadI32(EntriesAbs + (i * EntrySize));

                if (IndexRoot)
                {
                    CollectSubKeys(Offset, SubKeys, Depth + 1);
                    continue;
                }

                int SubKeyAbs = MainRootOffset + Offset;

                EnsureInBounds(SubKeyAbs, KeyRecordBytes);

                if (!IsSignature(SubKeyAbs + 4, (byte)'n', (byte)'k'))
                    continue;

                string SubKeyName = ReadKeyName(SubKeyAbs);

                if (!SubKeys.ContainsKey(SubKeyName))
                    SubKeys.Add(SubKeyName, Offset);
            }
        }

        private byte[] ReadValueData(RawHiveValue Raw)
        {
            if (Raw.DataLength <= 0)
                return Array.Empty<byte>();

            if (Raw.Inline)
            {
                int AbsInline = MainRootOffset + Raw.DataOffset;
                int InlineSize = Math.Min(Raw.DataLength, 4);

                EnsureInBounds(AbsInline, InlineSize);

                byte[] Tmp = new byte[InlineSize];
                ReadBytes(AbsInline, Tmp, 0, Tmp.Length);
                return Tmp;
            }

            int Abs = MainRootOffset + Raw.DataOffset;

            if (Raw.DataLength > MaxDataSegment && IsSignature(Abs, (byte)'d', (byte)'b'))
                return ReadBigData(Abs, Raw.DataLength);

            EnsureInBounds(Abs, Raw.DataLength);

            byte[] Result = new byte[Raw.DataLength];
            ReadBytes(Abs, Result, 0, Result.Length);
            return Result;
        }

        // Past 16344 bytes a value points at a "db" record that chains fixed size segments.
        private byte[] ReadBigData(int Abs, int TotalLength)
        {
            EnsureInBounds(Abs, 8);

            int SegmentCount = (ushort)ReadI16(Abs + 2);
            int ListRel = ReadI32(Abs + 4);
            if (SegmentCount <= 0 || ListRel <= 0)
                return Array.Empty<byte>();

            int ListAbs = MainRootOffset + ListRel + 4;
            EnsureInBounds(ListAbs, SegmentCount * 4);

            // The size field is whatever the record says, so cap it at what the segments can hold.
            long Capacity = Math.Min((long)SegmentCount * MaxDataSegment, Length);
            if (TotalLength > Capacity)
                TotalLength = (int)Capacity;

            byte[] Result = new byte[TotalLength];
            int Written = 0;

            for (int i = 0; i < SegmentCount && Written < TotalLength; i++)
            {
                int SegmentRel = ReadI32(ListAbs + (i * 4));
                if (SegmentRel <= 0)
                    break;

                int SegmentAbs = MainRootOffset + SegmentRel;
                EnsureInBounds(SegmentAbs, 4);

                int CellSize = -ReadI32(SegmentAbs);
                int Usable = Math.Min(Math.Min(CellSize - 4, MaxDataSegment), TotalLength - Written);
                if (Usable <= 0)
                    break;

                ReadBytes(SegmentAbs + 4, Result, Written, Usable);
                Written += Usable;
            }

            return Result;
        }

        private static string NormalizeRelativePath(string Path)
        {
            Path = Path.TrimEnd('\0');

            if (!Path.StartsWith("\\", StringComparison.Ordinal))
                Path = "\\" + Path;

            while (Path.Contains("\\\\", StringComparison.Ordinal))
                Path = Path.Replace("\\\\", "\\", StringComparison.Ordinal);

            if (Path.Length > 1 && Path.EndsWith("\\", StringComparison.Ordinal))
                Path = Path.TrimEnd('\\');

            Path = Path.Trim().TrimEnd('\0');
            return Path;
        }

        private string ReadValueName(int VkAbs)
        {
            int Flags = (ushort)ReadI16(VkAbs + 0x14);
            short NameLen = ReadI16(VkAbs + 0x06);
            return ReadRecordName(VkAbs + 0x18, NameLen, (Flags & ValueNameCompressedFlag) != 0);
        }

        private string ReadRecordName(int Offset, int Length, bool Compressed)
        {
            if (Length <= 0)
                return string.Empty;

            EnsureInBounds(Offset, Length);

            const int StackLimit = 256;

            if (Length <= StackLimit)
            {
                Span<byte> Buf = stackalloc byte[Length];
                ReadBytes(Offset, Buf);
                return DecodeRecordName(Buf, Compressed);
            }

            byte[] Rented = ArrayPool<byte>.Shared.Rent(Length);
            try
            {
                Span<byte> Buf = Rented.AsSpan(0, Length);
                ReadBytes(Offset, Buf);
                return DecodeRecordName(Buf, Compressed);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private static string DecodeRecordName(Span<byte> Buffer, bool Compressed)
        {
            if (Compressed)
            {
                int Actual = Buffer.Length;
                while (Actual > 0 && Buffer[Actual - 1] == 0)
                    Actual--;

                return Actual == 0 ? string.Empty : Encoding.Latin1.GetString(Buffer.Slice(0, Actual));
            }

            int Bytes = Buffer.Length & ~1;
            if (Bytes == 0)
                return string.Empty;

            return Encoding.Unicode.GetString(Buffer.Slice(0, Bytes)).TrimEnd('\0');
        }

        private string ReadAscii(int Offset, int Length)
        {
            EnsureInBounds(Offset, Length);

            const int StackLimit = 256;

            if (Length <= StackLimit)
            {
                Span<byte> Buf = stackalloc byte[Length];
                ReadBytes(Offset, Buf);
                return Encoding.ASCII.GetString(Buf);
            }

            byte[] Rented = ArrayPool<byte>.Shared.Rent(Length);
            try
            {
                Span<byte> Buf = Rented.AsSpan(0, Length);
                ReadBytes(Offset, Buf);
                return Encoding.ASCII.GetString(Buf);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private void EnsureInBounds(int Offset, int Size)
        {
            if (Offset < 0 || Size < 0)
                throw new InvalidDataException("Hive read out of bounds");

            long End = (long)Offset + (long)Size;
            if (End > Length)
                throw new InvalidDataException("Hive read out of bounds");
        }

        private int ReadI32(int Offset)
        {
            if (Map != null && Map.Covers(Offset, 4))
                return Map.ReadInt32(Offset);

            Span<byte> Buf = stackalloc byte[4];
            ReadSpan(Offset, Buf);
            return MemoryMarshal.Read<int>(Buf);
        }

        private short ReadI16(int Offset)
        {
            if (Map != null && Map.Covers(Offset, 2))
                return Map.ReadInt16(Offset);

            Span<byte> Buf = stackalloc byte[2];
            ReadSpan(Offset, Buf);
            return MemoryMarshal.Read<short>(Buf);
        }

        private ushort ReadKind(int Abs)
        {
            return (ushort)ReadI16(Abs);
        }

        private bool IsSignature(int Abs, byte First, byte Second)
        {
            if (Map != null && Map.Covers(Abs, 2))
                return Map.Matches(Abs, First, Second);

            Span<byte> Buf = stackalloc byte[2];
            ReadSpan(Abs, Buf);
            return Buf[0] == First && Buf[1] == Second;
        }

        private void ReadSpan(int Offset, Span<byte> Buffer)
        {
            EnsureInBounds(Offset, Buffer.Length);

            int Total = 0;

            while (Total < Buffer.Length)
            {
                int Read = ReadRaw(Buffer.Slice(Total), Offset + Total);
                if (Read <= 0)
                    throw new InvalidDataException("Failed to read hive data");

                Total += Read;
            }
        }

        private void ReadBytes(int Offset, byte[] Buffer, int BufferOffset, int Count)
        {
            EnsureInBounds(Offset, Count);

            int Total = 0;

            while (Total < Count)
            {
                int Read = ReadRaw(Buffer.AsSpan(BufferOffset + Total, Count - Total), Offset + Total);
                if (Read <= 0)
                    throw new InvalidDataException("Failed to read hive data");

                Total += Read;
            }
        }

        private void ReadBytes(int Offset, Span<byte> Buffer)
        {
            EnsureInBounds(Offset, Buffer.Length);

            int Total = 0;

            while (Total < Buffer.Length)
            {
                int Read = ReadRaw(Buffer.Slice(Total), Offset + Total);
                if (Read <= 0)
                    throw new InvalidDataException("Failed to read hive data");

                Total += Read;
            }
        }

        public class HiveKey
        {
            internal int KeyBlockAbs;
            internal int ParentCell;
            internal int Stamp;
            internal string Name;
            public int SubKeyBlockOffset;
            public int SubKeyCount;
            public int ValueCount;
            public int ValueOffsets;

            internal uint Generation;
            internal bool Invalid;

            internal bool ValuesAsked;
            internal bool ValuesParsed;
            internal bool SubKeysParsed;

            // From then on an index counts only the whole records, so a damaged one does not end a listing.
            internal bool HasDamagedValue;
            internal bool HasDamagedSubKey;

            internal Dictionary<string, RawHiveValue> Values;
            internal Dictionary<string, int> SubKeys;
        }

        internal readonly record struct HiveKeySizes(int SubKeys, int LongestSubKeyName, int Values, int LongestValueName, int LargestValue);

        public struct RawHiveValue
        {
            public int Type;
            public string Name;
            public int DataLength;
            public int DataOffset;
            public bool Inline;
        }
    }

    // Free cells come from this session and from appended bins, so a write never walks a large hive's free space.
    public sealed class RegistryHiveWriter
    {
        private const int RootOffset = RegistryHiveReader.MainRootOffset;
        private const int MaxSegment = RegistryHiveReader.MaxDataSegment;

        private const int HbinHeaderSize = 0x20;
        private const int HbinAlignment = 0x1000;
        private const int HbinGrowth = 0x10000;
        private const int FreeCellScanStep = 4 << 20;
        private const int HbinSignature = 0x6E696268;

        private const int KeyHeaderSize = 0x4C;
        private const int ValueHeaderSize = 0x14;
        private const int MaxInlineRecord = 640;

        private const int KeyNameCompressed = 0x0020;
        private const int ValueNameCompressed = 0x0001;

        private readonly SafeFileHandle Handle;
        // Free cells by size class, as NT keeps them. Class c holds sizes from 8 << c up to 16 << c.
        private const int FreeCellClasses = 20;
        private readonly List<FreeCell>[] FreeCells = new List<FreeCell>[FreeCellClasses];
        private int FreeCellCount;
        private int FreeCellsListed;
        private RegistryHiveMap Map;

        private long Length;
        private int BinsSize;
        private uint Sequence;
        private bool Dirty;

        // The next bin the free cell scan reads, -1 after the last bin, or ScanDamaged.
        private const long ScanDamaged = -2;
        private long ScanCursor;

        private struct FreeCell
        {
            public int Offset;
            public int Size;
        }

        public RegistryHiveWriter(SafeFileHandle Handle)
        {
            this.Handle = Handle ?? throw new ArgumentNullException(nameof(Handle));
            ReloadHeader();
        }

        internal void UseMap(RegistryHiveMap Mapping)
        {
            Map = Mapping;
        }

        internal long FileLength => Length;

        internal uint ReadSequence()
        {
            return (uint)ReadI32(0x04);
        }

        internal void ReloadHeader()
        {
            BinsSize = ReadI32(0x28);
            Length = RootOffset + (long)BinsSize;
            Sequence = ReadSequence();
            Dirty = false;
        }

        internal void CommitHeader(bool Finished)
        {
            if (!Dirty)
                return;

            // NT writes one sector. Here the secondary sequence must follow the matching checksum.
            WriteI32(0x28, BinsSize);
            WriteI64(0x0C, DateTime.UtcNow.ToFileTimeUtc());
            uint Second = Finished ? Sequence + 1 : (uint)ReadI32(0x08);
            WriteChecksum(Second);
            if (Finished)
            {
                Interlocked.MemoryBarrier();
                WriteI32(0x08, (int)Second);
                Sequence = Second;
            }

            Dirty = false;
        }

        // NT advances the primary sequence before writing and the secondary only at commit.
        private void BeginWrite()
        {
            Dirty = true;
            WriteI32(0x04, (int)(Sequence + 1));
            WriteChecksum((uint)ReadI32(0x08));
            Interlocked.MemoryBarrier();
        }

        // The secondary sequence may still be pending on disk.
        private void WriteChecksum(uint Second)
        {
            Span<byte> Head = stackalloc byte[RegistryHiveReader.HeaderChecksumOffset];
            ReadInto(0, Head);
            BinaryPrimitives.WriteUInt32LittleEndian(Head.Slice(0x08), Second);
            WriteI32(RegistryHiveReader.HeaderChecksumOffset, (int)RegistryHiveReader.HeaderChecksum(Head));
        }

        public bool TryCreateKey(string RelativePath, out bool CreatedNew)
        {
            CreatedNew = false;

            int Current = RootCell();
            string[] Parts = SplitWithWow64Fallback(Current, RelativePath);

            for (int i = 0; i < Parts.Length; i++)
            {
                if (TryFindSubKey(Current, Parts[i], out int Child))
                {
                    Current = Child;
                    continue;
                }

                if (!TryAddSubKey(Current, Parts[i], out Child))
                    return false;

                Current = Child;
                CreatedNew = true;
            }

            return true;
        }

        // NT refuses to delete a key that still has subkeys.
        public bool TryDeleteKey(string RelativePath)
        {
            int Parent = RootCell();
            string[] Parts = SplitWithWow64Fallback(Parent, RelativePath);
            if (Parts.Length == 0)
                return false;

            for (int i = 0; i < Parts.Length - 1; i++)
            {
                if (!TryFindSubKey(Parent, Parts[i], out Parent))
                    return false;
            }

            string Leaf = Parts[Parts.Length - 1];
            if (!TryFindSubKey(Parent, Leaf, out int Target))
                return false;

            if (ReadI32(RootOffset + Target + 0x18) > 0)
                return false;

            if (!TryRemoveSubKey(Parent, Leaf))
                return false;

            ReleaseKeyContents(Target);
            ReleaseSecurity(ReadI32(RootOffset + Target + 0x30));
            ReleaseCell(Target);

            int Left = Math.Max(0, ReadI32(RootOffset + Parent + 0x18) - 1);
            WriteI32(RootOffset + Parent + 0x18, Left);
            if (Left == 0)
                WriteSubKeyNameSize(Parent, 0);
            WriteI64(RootOffset + Parent + 0x08, DateTime.UtcNow.ToFileTimeUtc());
            return true;
        }

        private int ReadSubKeyNameSize(int KeyRel) => ReadI32(RootOffset + KeyRel + RegistryHiveReader.SubKeyNameSizeOffset) & 0xFFFF;

        private void WriteSubKeyNameSize(int KeyRel, int Bytes)
        {
            long FieldAbs = RootOffset + KeyRel + RegistryHiveReader.SubKeyNameSizeOffset;
            WriteI32(FieldAbs, (ReadI32(FieldAbs) & ~0xFFFF) | Bytes);
        }

        public bool TrySetValue(string RelativePath, string Name, int Type, byte[] Data)
        {
            if (!TryFindKey(RelativePath, out int KeyRel))
                return false;

            Name ??= string.Empty;
            Data ??= Array.Empty<byte>();

            if (TryFindValue(KeyRel, Name, out _, out int ValueRel))
            {
                // The old data is released only once nothing points at it, so a writer that dies here leaves no
                // referenced cell marked free.
                int OldSizeField = ReadI32(RootOffset + ValueRel + 0x08);
                int OldDataRel = ReadI32(RootOffset + ValueRel + 0x0C);
                WriteValueData(Data, out int SizeField, out int OffsetField, out byte[] Inline);
                StoreValueFields(ValueRel, SizeField, OffsetField, Inline, Type);
                ReleaseValueData(OldSizeField, OldDataRel);
            }
            else
            {
                WriteValueData(Data, out int SizeField, out int OffsetField, out byte[] Inline);
                int NewValue = CreateValueCell(Name, Type, SizeField, OffsetField, Inline);
                if (!TryAppendValue(KeyRel, NewValue))
                {
                    ReleaseCell(NewValue);
                    return false;
                }
            }

            long KeyAbs = RootOffset + KeyRel;
            int NameBytes = Encoding.Unicode.GetByteCount(Name);
            if (NameBytes > ReadI32(KeyAbs + RegistryHiveReader.ValueNameSizeOffset))
                WriteI32(KeyAbs + RegistryHiveReader.ValueNameSizeOffset, NameBytes);
            if (Data.Length > ReadI32(KeyAbs + RegistryHiveReader.ValueDataSizeOffset))
                WriteI32(KeyAbs + RegistryHiveReader.ValueDataSizeOffset, Data.Length);

            WriteI64(KeyAbs + 0x08, DateTime.UtcNow.ToFileTimeUtc());
            return true;
        }

        public bool TryDeleteValue(string RelativePath, string Name)
        {
            if (!TryFindKey(RelativePath, out int KeyRel))
                return false;

            Name ??= string.Empty;

            if (!TryFindValue(KeyRel, Name, out int Index, out int ValueRel))
                return false;

            long KeyAbs = RootOffset + KeyRel;
            int Count = ReadI32(KeyAbs + 0x28);
            int ListRel = ReadI32(KeyAbs + 0x2C);
            long EntriesAbs = RootOffset + ListRel + 4;

            CopyEntries(EntriesAbs + ((Index + 1) * 4), EntriesAbs + (Index * 4), (Count - 1 - Index) * 4);
            WriteI32(KeyAbs + 0x28, Count - 1);

            if (Count - 1 == 0)
            {
                WriteI32(KeyAbs + RegistryHiveReader.ValueNameSizeOffset, 0);
                WriteI32(KeyAbs + RegistryHiveReader.ValueDataSizeOffset, 0);
                WriteI32(KeyAbs + 0x2C, -1);
                ReleaseCell(ListRel);
            }

            ReleaseValueData(ValueRel);
            ReleaseCell(ValueRel);

            WriteI64(KeyAbs + 0x08, DateTime.UtcNow.ToFileTimeUtc());
            return true;
        }

        private int RootCell()
        {
            int FromHeader = ReadI32(0x24);
            return FromHeader > 0 ? FromHeader : 0x20;
        }

        private static string[] SplitPath(string RelativePath)
        {
            if (string.IsNullOrEmpty(RelativePath))
                return Array.Empty<string>();

            RelativePath = RegistryHiveReader.RewriteControlSet(RelativePath);

            return RelativePath.Trim('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
        }

        // An interrupted write can link a subkey before updating the parent's count.
        public bool TryRepairSubKeyCount(string RelativePath)
        {
            if (!TryFindKey(RelativePath, out int KeyRel) || !TryCountListed(ReadI32(RootOffset + KeyRel + 0x20), 0, out int Listed))
                return false;

            if (ReadI32(RootOffset + KeyRel + 0x18) != Listed)
                WriteI32(RootOffset + KeyRel + 0x18, Listed);
            return true;
        }

        private bool TryCountListed(int ListRel, int Depth, out int Listed)
        {
            Listed = 0;
            if (ListRel <= 0)
                return Depth == 0;

            if (Depth > 4 || !TryReadListHeader(RootOffset + ListRel, out ushort Kind, out int Count, out int EntrySize))
                return false;

            if (Kind != RegistryHiveReader.ListIndex)
            {
                Listed = Count;
                return true;
            }

            long EntriesAbs = RootOffset + ListRel + 8;
            for (int i = 0; i < Count; i++)
            {
                if (!TryCountListed(ReadI32(EntriesAbs + (i * EntrySize)), Depth + 1, out int Child))
                    return false;
                Listed += Child;
            }

            return true;
        }

        private bool TryFindKey(string RelativePath, out int KeyRel)
        {
            KeyRel = RootCell();

            string[] Parts = SplitWithWow64Fallback(KeyRel, RelativePath);
            for (int i = 0; i < Parts.Length; i++)
            {
                if (!TryFindSubKey(KeyRel, Parts[i], out KeyRel))
                    return false;
            }

            return true;
        }

        // A hive with no Wow6432Node answers the 32-bit view from its root.
        private string[] SplitWithWow64Fallback(int RootRel, string RelativePath)
        {
            string[] Parts = SplitPath(RelativePath);

            if (Parts.Length != 0
                && Parts[0].Equals("Wow6432Node", StringComparison.OrdinalIgnoreCase)
                && !TryFindSubKey(RootRel, Parts[0], out _))
                return Parts[1..];

            return Parts;
        }

        private bool TryFindSubKey(int ParentRel, string Name, out int ChildRel)
        {
            return TryFindInList(ReadI32(RootOffset + ParentRel + 0x20), Name, 0, out ChildRel);
        }

        private bool TryFindInList(int ListRel, string Name, int Depth, out int ChildRel)
        {
            ChildRel = 0;

            if (ListRel <= 0 || Depth > 4)
                return false;

            long ListAbs = RootOffset + ListRel;
            if (!TryReadListHeader(ListAbs, out ushort Kind, out int Count, out int EntrySize))
                return false;

            long EntriesAbs = ListAbs + 8;

            if (Kind == RegistryHiveReader.ListIndex)
            {
                for (int i = 0; i < Count; i++)
                {
                    if (TryFindInList(ReadI32(EntriesAbs + (i * EntrySize)), Name, Depth + 1, out ChildRel))
                        return true;
                }

                return false;
            }

            if (EntrySize == 8 && IsSearchable(Name))
            {
                int Low = 0;
                int High = Count - 1;

                while (Low <= High)
                {
                    int Middle = (Low + High) / 2;
                    int Candidate = ReadI32(EntriesAbs + (Middle * 8));
                    int Order = string.Compare(ReadKeyName(Candidate), Name, StringComparison.OrdinalIgnoreCase);

                    if (Order == 0)
                    {
                        ChildRel = Candidate;
                        return true;
                    }

                    if (Order < 0)
                        Low = Middle + 1;
                    else
                        High = Middle - 1;
                }

                return false;
            }

            for (int i = 0; i < Count; i++)
            {
                int Offset = ReadI32(EntriesAbs + (i * EntrySize));

                if (string.Equals(ReadKeyName(Offset), Name, StringComparison.OrdinalIgnoreCase))
                {
                    ChildRel = Offset;
                    return true;
                }
            }

            return false;
        }

        private static bool IsSearchable(string Name)
        {
            for (int i = 0; i < Name.Length; i++)
            {
                if (Name[i] > 0x7F)
                    return false;
            }

            return true;
        }

        private bool TryReadListHeader(long ListAbs, out ushort Kind, out int Count, out int EntrySize)
        {
            Kind = 0;
            Count = 0;
            EntrySize = 0;

            if (ListAbs + 8 > Length)
                return false;

            Kind = (ushort)ReadI16(ListAbs + 4);

            bool Hashed = Kind == RegistryHiveReader.ListFast || Kind == RegistryHiveReader.ListHashed;
            if (!Hashed && Kind != RegistryHiveReader.ListPlain && Kind != RegistryHiveReader.ListIndex)
                return false;

            Count = (ushort)ReadI16(ListAbs + 6);
            EntrySize = Hashed ? 8 : 4;
            return true;
        }

        private bool TryAddSubKey(int ParentRel, string Name, out int ChildRel)
        {
            long ParentAbs = RootOffset + ParentRel;
            int Security = ReadI32(ParentAbs + 0x30);

            ChildRel = CreateKeyCell(Name, ParentRel, Security);

            if (!TryInsertSubKey(ParentRel, Name, ChildRel, out int Detached))
            {
                ReleaseCell(ChildRel);
                ChildRel = 0;
                return false;
            }

            AddSecurityReference(Security);

            WriteI32(ParentAbs + 0x18, ReadI32(ParentAbs + 0x18) + 1);

            int NameBytes = Encoding.Unicode.GetByteCount(Name);
            if (NameBytes > ReadSubKeyNameSize(ParentRel))
                WriteSubKeyNameSize(ParentRel, Math.Min(NameBytes, 0xFFFF));

            WriteI64(ParentAbs + 0x08, DateTime.UtcNow.ToFileTimeUtc());
            ReleaseCell(Detached);
            return true;
        }

        // Detached is a list the insert replaced, released by the caller once the parent is complete.
        private bool TryInsertSubKey(int ParentRel, string Name, int ChildRel, out int Detached)
        {
            Detached = 0;
            long ParentAbs = RootOffset + ParentRel;
            int ListRel = ReadI32(ParentAbs + 0x20);

            if (ListRel <= 0)
            {
                WriteI32(ParentAbs + 0x20, CreateLeafList(Name, ChildRel));
                return true;
            }

            if (!TryReadListHeader(RootOffset + ListRel, out ushort Kind, out int Count, out _))
                return false;

            if (Kind != RegistryHiveReader.ListIndex)
            {
                int Updated = InsertIntoLeaf(ListRel, Name, ChildRel);
                if (Updated != ListRel)
                {
                    WriteI32(ParentAbs + 0x20, Updated);
                    Detached = ListRel;
                }

                return true;
            }

            if (Count <= 0)
                return false;

            long EntriesAbs = RootOffset + ListRel + 8;
            int Target = Count - 1;

            for (int i = 0; i < Count; i++)
            {
                int SubList = ReadI32(EntriesAbs + (i * 4));
                if (!TryReadListHeader(RootOffset + SubList, out _, out int SubCount, out int SubEntrySize) || SubCount == 0)
                    continue;

                int Last = ReadI32(RootOffset + SubList + 8 + ((SubCount - 1) * SubEntrySize));
                if (string.Compare(ReadKeyName(Last), Name, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Target = i;
                    break;
                }
            }

            int TargetList = ReadI32(EntriesAbs + (Target * 4));
            int Moved = InsertIntoLeaf(TargetList, Name, ChildRel);
            if (Moved != TargetList)
            {
                WriteI32(EntriesAbs + (Target * 4), Moved);
                Detached = TargetList;
            }

            return true;
        }

        private int CreateLeafList(string Name, int ChildRel)
        {
            bool Hashed = ReadI32(0x18) >= 5;
            int EntrySize = Hashed ? 8 : 4;
            int ListRel = AllocateCell(4 + EntrySize);

            long Abs = RootOffset + ListRel;
            // "lf" and "lh" carry an 8 byte entry. The 4 byte entry without a hash is "li".
            WriteAscii(Abs + 4, Hashed ? "lh" : "li");
            WriteI16(Abs + 6, 1);
            WriteEntry(Abs + 8, Hashed, Name, ChildRel);
            return ListRel;
        }

        private int InsertIntoLeaf(int ListRel, string Name, int ChildRel)
        {
            long ListAbs = RootOffset + ListRel;
            if (!TryReadListHeader(ListAbs, out ushort Kind, out int Count, out int EntrySize))
                return ListRel;

            bool Hashed = EntrySize == 8;
            int Position = FindInsertPosition(ListAbs, Count, EntrySize, Name);

            int Needed = 4 + ((Count + 1) * EntrySize);
            int CellSize = -ReadI32(ListAbs);

            int TargetRel = ListRel;
            if (CellSize - 4 < Needed)
            {
                TargetRel = AllocateCell(4 + (GrownCapacity(Count + 1) * EntrySize));
                long TargetAbs = RootOffset + TargetRel;
                WriteI16(TargetAbs + 4, (short)Kind);
                CopyEntries(ListAbs + 8, TargetAbs + 8, Position * EntrySize);
                CopyEntries(ListAbs + 8 + (Position * EntrySize), TargetAbs + 8 + ((Position + 1) * EntrySize), (Count - Position) * EntrySize);
            }
            else
            {
                CopyEntries(ListAbs + 8 + (Position * EntrySize), ListAbs + 8 + ((Position + 1) * EntrySize), (Count - Position) * EntrySize);
            }

            long FinalAbs = RootOffset + TargetRel;
            WriteI16(FinalAbs + 6, (short)(Count + 1));
            WriteEntry(FinalAbs + 8 + (Position * EntrySize), Hashed, Name, ChildRel);
            return TargetRel;
        }

        // Slack keeps the cell a list frees large enough for the next insert to take back.
        private static int GrownCapacity(int Entries)
        {
            int Slack = Entries / 2;

            if (Slack < 8)
                Slack = 8;
            else if (Slack > 1024)
                Slack = 1024;

            return Entries + Slack;
        }

        // Bisected only on a list this code can order, the same condition the lookup and the delete apply.
        private int FindInsertPosition(long ListAbs, int Count, int EntrySize, string Name)
        {
            if (EntrySize != 8 || !IsSearchable(Name))
            {
                for (int i = 0; i < Count; i++)
                {
                    int Entry = ReadI32(ListAbs + 8 + (i * EntrySize));

                    if (string.Compare(ReadKeyName(Entry), Name, StringComparison.OrdinalIgnoreCase) >= 0)
                        return i;
                }

                return Count;
            }

            int Low = 0;
            int High = Count;

            while (Low < High)
            {
                int Middle = (Low + High) / 2;
                int Offset = ReadI32(ListAbs + 8 + (Middle * EntrySize));

                if (string.Compare(ReadKeyName(Offset), Name, StringComparison.OrdinalIgnoreCase) < 0)
                    Low = Middle + 1;
                else
                    High = Middle;
            }

            return Low;
        }

        private bool TryRemoveSubKey(int ParentRel, string Name)
        {
            return TryRemoveFromList(ReadI32(RootOffset + ParentRel + 0x20), Name, 0);
        }

        private bool TryRemoveFromList(int ListRel, string Name, int Depth)
        {
            if (ListRel <= 0 || Depth > 4)
                return false;

            long ListAbs = RootOffset + ListRel;
            if (!TryReadListHeader(ListAbs, out ushort Kind, out int Count, out int EntrySize))
                return false;

            if (Kind == RegistryHiveReader.ListIndex)
            {
                for (int i = 0; i < Count; i++)
                {
                    if (TryRemoveFromList(ReadI32(ListAbs + 8 + (i * EntrySize)), Name, Depth + 1))
                        return true;
                }

                return false;
            }

            int Index = FindEntry(ListAbs, Count, EntrySize, Name);
            if (Index < 0)
                return false;

            CopyEntries(ListAbs + 8 + ((Index + 1) * EntrySize), ListAbs + 8 + (Index * EntrySize), (Count - 1 - Index) * EntrySize);
            WriteI16(ListAbs + 6, (short)(Count - 1));
            return true;
        }

        private int FindEntry(long ListAbs, int Count, int EntrySize, string Name)
        {
            if (EntrySize == 8 && IsSearchable(Name))
            {
                int Low = 0;
                int High = Count - 1;

                while (Low <= High)
                {
                    int Middle = (Low + High) / 2;
                    int Order = string.Compare(ReadKeyName(ReadI32(ListAbs + 8 + (Middle * 8))), Name, StringComparison.OrdinalIgnoreCase);

                    if (Order == 0)
                        return Middle;

                    if (Order < 0)
                        Low = Middle + 1;
                    else
                        High = Middle - 1;
                }

                return -1;
            }

            for (int i = 0; i < Count; i++)
            {
                if (string.Equals(ReadKeyName(ReadI32(ListAbs + 8 + (i * EntrySize))), Name, StringComparison.OrdinalIgnoreCase))
                    return i;
            }

            return -1;
        }

        private void WriteEntry(long Abs, bool Hashed, string Name, int ChildRel)
        {
            WriteI32(Abs, ChildRel);

            if (Hashed)
                WriteI32(Abs + 4, (int)NameHash(Name));
        }

        private static uint NameHash(string Name)
        {
            uint Hash = 0;

            for (int i = 0; i < Name.Length; i++)
                Hash = (Hash * 37) + char.ToUpperInvariant(Name[i]);

            return Hash;
        }

        private int CreateKeyCell(string Name, int ParentRel, int SecurityRel)
        {
            bool Compressed = IsCompressible(Name);
            byte[] NameBytes = Compressed ? Encoding.Latin1.GetBytes(Name) : Encoding.Unicode.GetBytes(Name);

            int CellRel = AllocateCell(KeyHeaderSize + NameBytes.Length);

            int RecordSize = KeyHeaderSize + NameBytes.Length;
            Span<byte> Scratch = stackalloc byte[MaxInlineRecord];
            byte[] Rented = RecordSize > MaxInlineRecord ? ArrayPool<byte>.Shared.Rent(RecordSize) : null;
            Span<byte> Record = Rented != null ? Rented.AsSpan(0, RecordSize) : Scratch.Slice(0, RecordSize);
            Record.Clear();
            Record[0] = (byte)'n';
            Record[1] = (byte)'k';
            BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x02), (ushort)(Compressed ? KeyNameCompressed : 0));
            BinaryPrimitives.WriteInt64LittleEndian(Record.Slice(0x04), DateTime.UtcNow.ToFileTimeUtc());
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x10), ParentRel);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x1C), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x20), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x28), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x2C), SecurityRel);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x30), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Record.Slice(0x44), Random.Shared.Next());
            BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x48), (ushort)NameBytes.Length);
            NameBytes.CopyTo(Record.Slice(KeyHeaderSize));

            WriteBytes(RootOffset + CellRel + 4, Record);

            if (Rented != null)
                ArrayPool<byte>.Shared.Return(Rented);

            return CellRel;
        }

        private int CreateValueCell(string Name, int Type, int SizeField, int OffsetField, byte[] Inline)
        {
            bool Compressed = IsCompressible(Name);
            byte[] NameBytes = Compressed ? Encoding.Latin1.GetBytes(Name) : Encoding.Unicode.GetBytes(Name);

            int CellRel = AllocateCell(ValueHeaderSize + NameBytes.Length);

            int RecordSize = ValueHeaderSize + NameBytes.Length;
            Span<byte> Scratch = stackalloc byte[MaxInlineRecord];
            byte[] Rented = RecordSize > MaxInlineRecord ? ArrayPool<byte>.Shared.Rent(RecordSize) : null;
            Span<byte> Record = Rented != null ? Rented.AsSpan(0, RecordSize) : Scratch.Slice(0, RecordSize);
            Record.Clear();
            Record[0] = (byte)'v';
            Record[1] = (byte)'k';
            BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x02), (ushort)NameBytes.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(0x10), (ushort)(Compressed ? ValueNameCompressed : 0));
            NameBytes.CopyTo(Record.Slice(ValueHeaderSize));

            WriteBytes(RootOffset + CellRel + 4, Record);

            if (Rented != null)
                ArrayPool<byte>.Shared.Return(Rented);

            StoreValueFields(CellRel, SizeField, OffsetField, Inline, Type);
            return CellRel;
        }

        private void StoreValueFields(int ValueRel, int SizeField, int OffsetField, byte[] Inline, int Type)
        {
            long Abs = RootOffset + ValueRel;
            WriteI32(Abs + 0x08, SizeField);

            if (Inline != null)
                WriteBytes(Abs + 0x0C, Inline);
            else
                WriteI32(Abs + 0x0C, OffsetField);

            WriteI32(Abs + 0x10, Type);
        }

        // Four bytes or less live in the offset field itself, past 16344 they need a segmented "db" record.
        private void WriteValueData(byte[] Data, out int SizeField, out int OffsetField, out byte[] Inline)
        {
            OffsetField = -1;
            Inline = null;

            if (Data.Length <= 4)
            {
                SizeField = Data.Length | int.MinValue;
                Inline = new byte[4];
                Data.CopyTo(Inline, 0);
                return;
            }

            SizeField = Data.Length;

            if (Data.Length <= MaxSegment)
            {
                OffsetField = AllocateCell(Data.Length);
                WriteBytes(RootOffset + OffsetField + 4, Data);
                return;
            }

            int Segments = (Data.Length + MaxSegment - 1) / MaxSegment;
            int ListRel = AllocateCell(Segments * 4);
            int DbRel = AllocateCell(8);

            for (int i = 0; i < Segments; i++)
            {
                int Taken = Math.Min(MaxSegment, Data.Length - (i * MaxSegment));
                int SegmentRel = AllocateCell(MaxSegment);
                WriteBytes(RootOffset + SegmentRel + 4, Data.AsSpan(i * MaxSegment, Taken));
                WriteI32(RootOffset + ListRel + 4 + (i * 4), SegmentRel);
            }

            long DbAbs = RootOffset + DbRel;
            WriteAscii(DbAbs + 4, "db");
            WriteI16(DbAbs + 6, (short)Segments);
            WriteI32(DbAbs + 8, ListRel);

            OffsetField = DbRel;
        }

        private void ReleaseValueData(int ValueRel)
        {
            long Abs = RootOffset + ValueRel;
            ReleaseValueData(ReadI32(Abs + 0x08), ReadI32(Abs + 0x0C));
        }

        private void ReleaseValueData(int SizeField, int DataRel)
        {
            if ((SizeField & int.MinValue) != 0 || DataRel <= 0)
                return;

            if ((SizeField & 0x7FFFFFFF) > MaxSegment && IsSignature(RootOffset + DataRel + 4, (byte)'d', (byte)'b'))
            {
                int Segments = (ushort)ReadI16(RootOffset + DataRel + 6);
                int ListRel = ReadI32(RootOffset + DataRel + 8);

                for (int i = 0; i < Segments && ListRel > 0; i++)
                    ReleaseCell(ReadI32(RootOffset + ListRel + 4 + (i * 4)));

                ReleaseCell(ListRel);
            }

            ReleaseCell(DataRel);
        }

        private void ReleaseKeyContents(int KeyRel)
        {
            long Abs = RootOffset + KeyRel;
            int Count = ReadI32(Abs + 0x28);
            int ListRel = ReadI32(Abs + 0x2C);

            if (ListRel > 0)
            {
                for (int i = 0; i < Count; i++)
                {
                    int ValueRel = ReadI32(RootOffset + ListRel + 4 + (i * 4));
                    if (ValueRel <= 0)
                        continue;

                    ReleaseValueData(ValueRel);
                    ReleaseCell(ValueRel);
                }

                ReleaseCell(ListRel);
            }

            ReleaseCell(ReadI32(Abs + 0x20));
        }

        private bool TryFindValue(int KeyRel, string Name, out int Index, out int ValueRel)
        {
            Index = -1;
            ValueRel = 0;

            long Abs = RootOffset + KeyRel;
            int Count = ReadI32(Abs + 0x28);
            int ListRel = ReadI32(Abs + 0x2C);

            if (Count <= 0 || ListRel <= 0)
                return false;

            long EntriesAbs = RootOffset + ListRel + 4;

            for (int i = 0; i < Count; i++)
            {
                int Candidate = ReadI32(EntriesAbs + (i * 4));
                if (Candidate <= 0 || !IsSignature(RootOffset + Candidate + 4, (byte)'v', (byte)'k'))
                    continue;

                if (!ValueNameMatches(Candidate, Name))
                    continue;

                Index = i;
                ValueRel = Candidate;
                return true;
            }

            return false;
        }

        // Values are stored in insertion order, so finding one means walking them.
        private bool ValueNameMatches(int CellRel, string Name)
        {
            long Abs = RootOffset + CellRel;
            int NameLen = (ushort)ReadI16(Abs + 0x06);
            bool Compressed = ((ushort)ReadI16(Abs + 0x14) & ValueNameCompressed) != 0;

            if (NameLen != (Compressed ? Name.Length : Name.Length * 2))
                return false;

            if (NameLen == 0)
                return true;

            if (NameLen > MaxInlineRecord)
                return string.Equals(ReadValueName(CellRel), Name, StringComparison.OrdinalIgnoreCase);

            if (Map != null && Map.Covers(Abs + 0x18, NameLen))
                return NameEquals(Map.Read(Abs + 0x18, NameLen), Name, Compressed);

            Span<byte> Scratch = stackalloc byte[MaxInlineRecord];
            Span<byte> Local = Scratch.Slice(0, NameLen);
            ReadInto(Abs + 0x18, Local);
            return NameEquals(Local, Name, Compressed);
        }

        internal static bool NameEquals(ReadOnlySpan<byte> Bytes, string Name, bool Compressed)
        {
            for (int i = 0; i < Name.Length; i++)
            {
                char Candidate = Compressed ? (char)Bytes[i] : (char)(Bytes[i * 2] | (Bytes[(i * 2) + 1] << 8));
                char Wanted = Name[i];

                if (Candidate == Wanted)
                    continue;

                if (Candidate < 0x80 && Wanted < 0x80)
                {
                    // Only letters differ by that bit.
                    if ((Candidate | 0x20) != (Wanted | 0x20) || (uint)((Candidate | 0x20) - 'a') > 'z' - 'a')
                        return false;

                    continue;
                }

                if (char.ToUpperInvariant(Candidate) != char.ToUpperInvariant(Wanted))
                    return false;
            }

            return true;
        }

        private bool TryAppendValue(int KeyRel, int ValueRel)
        {
            long Abs = RootOffset + KeyRel;
            int Count = ReadI32(Abs + 0x28);
            int ListRel = ReadI32(Abs + 0x2C);

            if (Count < 0)
                Count = 0;

            int Needed = (Count + 1) * 4;

            if (ListRel <= 0)
            {
                ListRel = AllocateCell(Needed);
                WriteI32(Abs + 0x2C, ListRel);
            }
            else if (-ReadI32(RootOffset + ListRel) - 4 < Needed)
            {
                int Grown = AllocateCell(GrownCapacity(Count + 1) * 4);
                CopyEntries(RootOffset + ListRel + 4, RootOffset + Grown + 4, Count * 4);
                WriteI32(Abs + 0x2C, Grown);
                ReleaseCell(ListRel);
                ListRel = Grown;
            }

            WriteI32(RootOffset + ListRel + 4 + (Count * 4), ValueRel);
            WriteI32(Abs + 0x28, Count + 1);
            return true;
        }

        private void AddSecurityReference(int SecurityRel)
        {
            if (SecurityRel <= 0 || !IsSignature(RootOffset + SecurityRel + 4, (byte)'s', (byte)'k'))
                return;

            WriteI32(RootOffset + SecurityRel + 0x10, ReadI32(RootOffset + SecurityRel + 0x10) + 1);
        }

        private void ReleaseSecurity(int SecurityRel)
        {
            if (SecurityRel <= 0 || !IsSignature(RootOffset + SecurityRel + 4, (byte)'s', (byte)'k'))
                return;

            int Count = ReadI32(RootOffset + SecurityRel + 0x10);
            if (Count > 0)
                WriteI32(RootOffset + SecurityRel + 0x10, Count - 1);
        }

        private static bool IsCompressible(string Text)
        {
            for (int i = 0; i < Text.Length; i++)
            {
                if (Text[i] > 0xFF)
                    return false;
            }

            return true;
        }

        private string ReadKeyName(int CellRel)
        {
            long Abs = RootOffset + CellRel;
            int Flags = (ushort)ReadI16(Abs + 0x06);
            int NameLen = (ushort)ReadI16(Abs + 0x4C);
            return ReadName(Abs + 0x50, NameLen, (Flags & KeyNameCompressed) != 0);
        }

        private string ReadValueName(int CellRel)
        {
            long Abs = RootOffset + CellRel;
            int Flags = (ushort)ReadI16(Abs + 0x14);
            int NameLen = (ushort)ReadI16(Abs + 0x06);
            return ReadName(Abs + 0x18, NameLen, (Flags & ValueNameCompressed) != 0);
        }

        private string ReadName(long Abs, int NameLen, bool Compressed)
        {
            if (NameLen <= 0)
                return string.Empty;

            byte[] Rented = ArrayPool<byte>.Shared.Rent(NameLen);
            try
            {
                Span<byte> Buffer = Rented.AsSpan(0, NameLen);
                ReadInto(Abs, Buffer);

                if (Compressed)
                {
                    int Actual = Buffer.Length;
                    while (Actual > 0 && Buffer[Actual - 1] == 0)
                        Actual--;

                    return Actual == 0 ? string.Empty : Encoding.Latin1.GetString(Buffer.Slice(0, Actual));
                }

                return Encoding.Unicode.GetString(Buffer.Slice(0, NameLen & ~1)).TrimEnd('\0');
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private int AllocateCell(int PayloadBytes)
        {
            int CellSize = (PayloadBytes + 4 + 7) & ~7;

            int Taken = TakeFreeCell(CellSize);
            if (Taken < 0 && ScanFreeCells())
                Taken = TakeFreeCell(CellSize);

            if (Taken >= 0)
                return Taken;

            int BinSize = Math.Max(HbinGrowth, ((HbinHeaderSize + CellSize + HbinAlignment - 1) / HbinAlignment) * HbinAlignment);
            if ((long)BinsSize + BinSize > int.MaxValue)
                throw new InvalidDataException("The hive has no room left for another bin.");

            int BinRel = BinsSize;
            long BinAbs = RootOffset + (long)BinRel;

            // Writing the last byte extends the file, and the bytes in between read back as zero.
            Span<byte> Tail = stackalloc byte[1];
            WriteBytes(BinAbs + BinSize - 1, Tail);

            Span<byte> Header = stackalloc byte[HbinHeaderSize + 4];
            Header.Clear();
            Header[0] = (byte)'h';
            Header[1] = (byte)'b';
            Header[2] = (byte)'i';
            Header[3] = (byte)'n';
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x04), BinRel);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x08), BinSize);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(HbinHeaderSize), BinSize - HbinHeaderSize);
            WriteBytes(BinAbs, Header);

            BinsSize += BinSize;
            Length = RootOffset + (long)BinsSize;

            // Publish bin growth before linking cells so they remain in bounds after an interrupted write.
            WriteI32(0x28, BinsSize);
            WriteChecksum((uint)ReadI32(0x08));

            return CarveCell(BinRel + HbinHeaderSize, BinSize - HbinHeaderSize, CellSize);
        }

        // Another process with the hive open may have taken or split a listed cell, so its header decides. A cell is
        // never merged with its neighbour, so a listed offset stays the start of a cell.
        private int TakeFreeCell(int CellSize)
        {
            for (int Class = FreeCellClass(CellSize); Class < FreeCellClasses; Class++)
            {
                List<FreeCell> Cells = FreeCells[Class];
                if (Cells == null)
                    continue;

                for (int i = Cells.Count - 1; i >= 0; i--)
                {
                    FreeCell Cell = Cells[i];
                    if (Cell.Size < CellSize)
                        continue;

                    RemoveFreeCell(Cells, i);
                    int Size = ReadI32(RootOffset + Cell.Offset);
                    if (Size < 8 || (Size & 7) != 0 || Size > Cell.Size || (long)Cell.Offset + Size > BinsSize)
                        continue;

                    if (Size < CellSize)
                    {
                        AddFreeCell(Cell.Offset, Size);
                        continue;
                    }

                    return CarveCell(Cell.Offset, Size, CellSize);
                }
            }

            return -1;
        }

        // NT builds its free lists by walking the bins. This walks at most one step of them per call, so a large hive
        // does not stall the first write, and starts again once it has seen every bin, because other processes free
        // cells too. Returns true when the walk listed a cell.
        private bool ScanFreeCells()
        {
            if (ScanCursor == ScanDamaged)
                return false;

            if (ScanCursor < 0)
            {
                ScanCursor = 0;
                Array.Clear(FreeCells);
                FreeCellCount = 0;
            }

            int Before = FreeCellsListed;
            long Limit = ScanCursor + FreeCellScanStep;
            try
            {
                while (ScanCursor + HbinHeaderSize <= BinsSize && ScanCursor < Limit)
                {
                    long BinAbs = RootOffset + ScanCursor;
                    int BinSize = ReadI32(BinAbs + 8);
                    if (ReadI32(BinAbs) != HbinSignature || ReadI32(BinAbs + 4) != ScanCursor || BinSize < HbinAlignment ||
                        (BinSize % HbinAlignment) != 0 || ScanCursor + BinSize > BinsSize)
                    {
                        ScanCursor = ScanDamaged;
                        break;
                    }

                    long End = ScanCursor + BinSize;
                    for (long Cell = ScanCursor + HbinHeaderSize; Cell + 4 <= End;)
                    {
                        int Size = ReadI32(RootOffset + Cell);
                        long Extent = Math.Abs((long)Size);
                        if (Extent < 8 || (Extent & 7) != 0 || Cell + Extent > End)
                            break;

                        if (Size > 0)
                            AddFreeCell((int)Cell, Size);

                        Cell += Extent;
                    }

                    ScanCursor = End;
                }
            }
            catch (InvalidDataException)
            {
                // The header claims bins past the end of the file.
                ScanCursor = ScanDamaged;
            }

            if (ScanCursor >= 0 && ScanCursor + HbinHeaderSize > BinsSize)
                ScanCursor = -1;

            return FreeCellsListed != Before;
        }

        private static int FreeCellClass(int Size) => Math.Min(BitOperations.Log2((uint)Size >> 3), FreeCellClasses - 1);

        // A full set gives up its smallest class's last cell for a larger one, so the rest of a new bin always fits.
        private void AddFreeCell(int Offset, int Size)
        {
            int Class = FreeCellClass(Size);
            if (FreeCellCount >= Settings.MemoryBudget.HiveFreeCells)
            {
                int Smallest = 0;
                while (Smallest < Class && (FreeCells[Smallest] == null || FreeCells[Smallest].Count == 0))
                    Smallest++;

                List<FreeCell> Victims = FreeCells[Smallest];
                if (Victims == null || Victims.Count == 0 || (Smallest == Class && Victims[Victims.Count - 1].Size >= Size))
                    return;

                RemoveFreeCell(Victims, Victims.Count - 1);
            }

            (FreeCells[Class] ??= new List<FreeCell>()).Add(new FreeCell { Offset = Offset, Size = Size });
            FreeCellCount++;
            FreeCellsListed++;
        }

        private void RemoveFreeCell(List<FreeCell> Cells, int Index)
        {
            int Last = Cells.Count - 1;
            Cells[Index] = Cells[Last];
            Cells.RemoveAt(Last);
            FreeCellCount--;
        }

        private int CarveCell(int Offset, int Available, int CellSize)
        {
            int Leftover = Available - CellSize;

            if (Leftover >= 8)
            {
                WriteI32(RootOffset + Offset + CellSize, Leftover);
                AddFreeCell(Offset + CellSize, Leftover);
            }
            else
            {
                CellSize = Available;
            }

            WriteI32(RootOffset + Offset, -CellSize);
            return Offset;
        }

        private void ReleaseCell(int CellRel)
        {
            if (CellRel <= 0)
                return;

            int Size = ReadI32(RootOffset + CellRel);
            if (Size >= 0)
                return;

            Size = -Size;
            WriteI32(RootOffset + CellRel, Size);

            // A reader tells a live cell from a dead one by the record signature.
            if (Size >= 6)
                WriteI16(RootOffset + CellRel + 4, 0);

            AddFreeCell(CellRel, Size);
        }

        private void CopyEntries(long From, long To, int Bytes)
        {
            if (Bytes <= 0)
                return;

            byte[] Rented = ArrayPool<byte>.Shared.Rent(Bytes);
            try
            {
                Span<byte> Buffer = Rented.AsSpan(0, Bytes);
                ReadInto(From, Buffer);
                WriteBytes(To, Buffer);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private void WriteAscii(long Offset, string Text)
        {
            Span<byte> Buffer = stackalloc byte[Text.Length];
            Encoding.ASCII.GetBytes(Text, Buffer);
            WriteBytes(Offset, Buffer);
        }

        private int ReadI32(long Offset)
        {
            if (Map != null && Map.Covers(Offset, 4))
                return Map.ReadInt32(Offset);

            Span<byte> Buffer = stackalloc byte[4];
            ReadInto(Offset, Buffer);
            return BinaryPrimitives.ReadInt32LittleEndian(Buffer);
        }

        private short ReadI16(long Offset)
        {
            if (Map != null && Map.Covers(Offset, 2))
                return Map.ReadInt16(Offset);

            Span<byte> Buffer = stackalloc byte[2];
            ReadInto(Offset, Buffer);
            return BinaryPrimitives.ReadInt16LittleEndian(Buffer);
        }

        private bool IsSignature(long Abs, byte First, byte Second)
        {
            if (Map != null && Map.Covers(Abs, 2))
                return Map.Matches(Abs, First, Second);

            Span<byte> Buffer = stackalloc byte[2];
            ReadInto(Abs, Buffer);
            return Buffer[0] == First && Buffer[1] == Second;
        }

        private void WriteI32(long Offset, int Value)
        {
            Span<byte> Buffer = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, Value);
            WriteBytes(Offset, Buffer);
        }

        private void WriteI16(long Offset, short Value)
        {
            Span<byte> Buffer = stackalloc byte[2];
            BinaryPrimitives.WriteInt16LittleEndian(Buffer, Value);
            WriteBytes(Offset, Buffer);
        }

        private void WriteI64(long Offset, long Value)
        {
            Span<byte> Buffer = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(Buffer, Value);
            WriteBytes(Offset, Buffer);
        }

        private void ReadInto(long Offset, Span<byte> Buffer)
        {
            if (Map != null && Map.Covers(Offset, Buffer.Length))
            {
                Map.Read(Offset, Buffer.Length).CopyTo(Buffer);
                return;
            }

            int Total = 0;

            while (Total < Buffer.Length)
            {
                int Read = RandomAccess.Read(Handle, Buffer.Slice(Total), Offset + Total);
                if (Read <= 0)
                    throw new InvalidDataException("Failed to read hive data");

                Total += Read;
            }
        }

        private void WriteBytes(long Offset, ReadOnlySpan<byte> Data)
        {
            if (!Dirty)
                BeginWrite();

            if (Map != null && Map.Covers(Offset, Data.Length))
            {
                Map.Write(Offset, Data);
                return;
            }

            RandomAccess.Write(Handle, Data, Offset);
        }
    }

    // NT unloads an application hive when the last key opened in it closes.
    public sealed class AppHive
    {
        internal string FileKey;
        internal Hive Hive;
        internal bool Private;
        internal int LiveKeys;
        internal object FileRecord;

        internal string MountName => Hive.NtMountPoint;

        internal bool ReadOnly => !Hive.Writable;
    }

    public class RegistryManager : IDisposable
    {
        internal const string AppHiveRoot = @"\REGISTRY\A";

        private readonly string RootPath;
        private Hive[] BootHives = Array.Empty<Hive>();
        private readonly Dictionary<string, AppHive> AppHivesByFile = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, AppHive> AppHivesByMount = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, AppHive>.AlternateLookup<ReadOnlySpan<char>> AppHivesByMountSpan;

        public RegistryManager(string RootPath)
        {
            this.RootPath = RootPath;
            AppHivesByMountSpan = AppHivesByMount.GetAlternateLookup<ReadOnlySpan<char>>();
        }

        internal ReadOnlySpan<Hive> MachineHives => BootHives;

        internal Hive DefaultHive => BootHives.Length != 0 ? BootHives[0] : null;

        public void LoadBootHives()
        {
            if (!Directory.Exists(RootPath))
                return;

            EnsureUserHive("NTUSER.DAT");

            List<Hive> Hives = new List<Hive>();
            foreach (string HiveFile in Directory.GetFiles(RootPath))
            {
                Hive Loaded = LoadHive(Path.GetFileName(HiveFile));
                if (Loaded != null)
                    Hives.Add(Loaded);
            }

            BootHives = Hives.ToArray();
        }

        public Hive LoadHive(string HiveFileName)
        {
            if (string.IsNullOrEmpty(HiveFileName))
                return null;

            string NtMountPoint = ResolveNtMountPoint(HiveFileName);
            if (string.IsNullOrEmpty(NtMountPoint))
                return null;

            string HivePath = Path.Combine(RootPath, HiveFileName);
            if (!File.Exists(HivePath))
                return null;

            return OpenHive(HivePath, NtMountPoint, true, true, FileShare.ReadWrite, LockDirectoryOf(RootPath));
        }

        // A second view of a shared boot hive with the same lock, for a reader and writer that runs off the mounted view.
        internal static Hive OpenSharedView(Hive Mounted)
        {
            if (Mounted?.HostPath == null || Mounted.LockDirectory == null || !Mounted.Writable)
                return null;

            return OpenHive(Mounted.HostPath, Mounted.NtMountPoint, true, false, FileShare.ReadWrite, Mounted.LockDirectory);
        }

        // The base directory, because the importer replaces the registry directory as a whole and tests whether it exists.
        private static string LockDirectoryOf(string RegistryRoot) => Path.GetDirectoryName(Path.GetFullPath(RegistryRoot));

        private static string BootHiveLockDirectory(string HivePath) => LockDirectoryOf(Path.GetDirectoryName(Path.GetFullPath(HivePath)));

        internal static bool ReadBootHive(string HivePath, Func<RegistryHiveReader, bool> Read, Action<string> ReportIssue)
        {
            if (ResolveNtMountPoint(Path.GetFileName(HivePath)) == null)
                return false;

            using CrossProcessLock Lock = CrossProcessLock.OpenForBase(HiveLockName(HivePath), BootHiveLockDirectory(HivePath));
            bool Complete = false;
            if (Lock == null)
            {
                ReportIssue($"[Issues] Cannot lock registry hive {HivePath}.");
            }
            else
            {
                CrossProcessLockResult Entered = Lock.Enter(Hive.LockTimeoutMilliseconds);
                if (!Entered.IsAcquired())
                    return false;

                // A writer that died holding the lock may have left a change half written.
                Complete = Entered == CrossProcessLockResult.Held;
            }

            try
            {
                FileStream Stream;
                try
                {
                    Stream = new FileStream(HivePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                        4096, FileOptions.RandomAccess);
                }
                catch (Exception Error) when (Error is FileNotFoundException or DirectoryNotFoundException)
                {
                    return Complete;
                }

                using (Stream)
                {
                    long Length = Stream.Length;
                    if (Length < RegistryHiveReader.MainRootOffset + 4)
                        return false;

                    RegistryHiveReader Reader = new(Stream.SafeFileHandle, Length);
                    using RegistryHiveMap Map = RegistryHiveMap.TryCreate(Stream, Length, false);
                    Reader.UseMap(Map);
                    if (!Reader.TryReadSequence(out uint First, out uint Second))
                        return false;

                    // With the hive locked, an unfinished header marks a past write. Entries can still be read.
                    bool Unfinished = Reader.HoldsUnfinishedWrite();
                    if (Complete && Unfinished)
                        ReportIssue($"[Issues] Registry hive {HivePath} holds a write that did not finish.");

                    bool ReadComplete = Read(Reader);
                    return ReadComplete && Complete && Map != null && !Unfinished &&
                        Reader.TryReadSequence(out uint AfterFirst, out uint AfterSecond) &&
                        First == AfterFirst && Second == AfterSecond && Stream.Length == Length;
                }
            }
            catch (Exception Error) when (Error is InvalidDataException || InstalledProgramsFingerprint.IsFileError(Error))
            {
                ReportIssue($"[Issues] Cannot read registry hive {HivePath}: {Error.Message}");
                return false;
            }
            finally
            {
                Lock?.Exit();
            }
        }

        // Uses the same lock as a mounted hive.
        internal static bool UpdateBootHive(string HivePath, Func<HiveUpdate, bool> Update)
        {
            string NtMountPoint = ResolveNtMountPoint(Path.GetFileName(HivePath));
            if (NtMountPoint == null || !File.Exists(HivePath))
                return false;

            using Hive Target = OpenHive(HivePath, NtMountPoint, true, false, FileShare.ReadWrite, BootHiveLockDirectory(HivePath));
            return Target != null && Target.TryUpdate(Update, new List<HiveChange>());
        }

        internal static Hive OpenOffline(string HivePath)
        {
            if (!File.Exists(HivePath))
                return null;

            return OpenHive(HivePath, "\\Registry\\Offline", true, false, FileShare.None, null);
        }

        internal static bool IsAppHivePath(string NtPath)
        {
            return IsUnderKey(NtPath, AppHiveRoot);
        }

        internal static bool IsUnderKey(string NtPath, string KeyPath)
        {
            return NtPath != null && NtPath.StartsWith(KeyPath, StringComparison.OrdinalIgnoreCase)
                && (NtPath.Length == KeyPath.Length || NtPath[KeyPath.Length] == '\\');
        }

        internal static int AppHiveMountLength(string NtPath) => IsAppHivePath(NtPath) ? MountLengthUnderAppHiveRoot(NtPath) : -1;

        private static int MountLengthUnderAppHiveRoot(string NtPath)
        {
            if (NtPath.Length <= AppHiveRoot.Length + 1)
                return -1;

            int End = NtPath.IndexOf('\\', AppHiveRoot.Length + 1);
            return End < 0 ? NtPath.Length : End;
        }

        internal AppHive FindAppHiveByFile(string FileKey)
        {
            return AppHivesByFile.TryGetValue(FileKey, out AppHive Entry) ? Entry : null;
        }

        internal bool IsAppHiveMounted(string MountName) => AppHivesByMount.ContainsKey(MountName);

        internal bool TryMount(string HostPath, string MountName, string FileKey, bool ReadOnly, bool Private, out AppHive Entry, out bool Full)
        {
            Entry = null;
            Full = AppHivesByMount.Count >= Settings.MemoryBudget.AppHives;
            if (Full || AppHivesByMount.ContainsKey(MountName) || AppHivesByFile.ContainsKey(FileKey))
                return false;

            Hive Loaded = OpenHive(HostPath, MountName, !ReadOnly, false, FileShare.ReadWrite | FileShare.Delete, LockDirectoryOf(RootPath));
            if (Loaded == null)
                return false;

            Entry = new AppHive { FileKey = FileKey, Hive = Loaded, Private = Private };
            Loaded.App = Entry;
            AppHivesByMount[Entry.MountName] = Entry;
            AppHivesByFile[FileKey] = Entry;
            return true;
        }

        // Dictionary.Remove keeps an enumerator valid, so an unload during a walk of this collection is safe.
        internal Dictionary<string, AppHive>.ValueCollection MountedAppHives => AppHivesByMount.Values;

        internal bool Unmount(AppHive Entry)
        {
            if (Entry == null || !AppHivesByMount.Remove(Entry.MountName))
                return false;

            AppHivesByFile.Remove(Entry.FileKey);
            Entry.Hive.App = null;
            Entry.Hive.Dispose();
            return true;
        }

        public void Dispose()
        {
            foreach (AppHive Entry in AppHivesByMount.Values)
                Entry.Hive.Dispose();

            AppHivesByMount.Clear();
            AppHivesByFile.Clear();

            foreach (Hive Loaded in BootHives)
                Loaded.Dispose();

            BootHives = Array.Empty<Hive>();
        }

        // A null LockDirectory is for a hive opened exclusively, which no other process can write.
        private static Hive OpenHive(string HivePath, string NtMountPoint, bool Writable, bool FallBackToRead, FileShare Share, string LockDirectory)
        {
            FileStream Stream = null;

            try
            {
                try
                {
                    Stream = new FileStream(HivePath, FileMode.Open, Writable ? FileAccess.ReadWrite : FileAccess.Read, Share, 4096, FileOptions.RandomAccess);
                }
                catch (Exception) when (Writable && FallBackToRead)
                {
                    Writable = false;
                    Stream = new FileStream(HivePath, FileMode.Open, FileAccess.Read, Share, 4096, FileOptions.RandomAccess);
                }

                Hive Loaded = new Hive
                {
                    NtMountPoint = NtMountPoint.TrimEnd('\\'),
                    HostPath = HivePath,
                    LockDirectory = LockDirectory,
                    Stream = Stream,
                    Handle = Stream.SafeFileHandle,
                    Length = Stream.Length
                };

                Loaded.Reader = new RegistryHiveReader(Loaded.Handle, Loaded.Length);
                Loaded.Map = RegistryHiveMap.TryCreate(Stream, Loaded.Length, Writable);
                Loaded.Reader.UseMap(Loaded.Map);
                Loaded.NoteCurrentSequence();

                if (Writable)
                {
                    Loaded.Writer = new RegistryHiveWriter(Loaded.Handle);
                    Loaded.Writer.UseMap(Loaded.Map);

                    // Without its lock the hive stays writable, so a write fails instead of landing in the volatile shadow.
                    Loaded.LockRequired = LockDirectory != null;
                    if (Loaded.LockRequired)
                        Loaded.WriteLock = CrossProcessLock.OpenForBase(HiveLockName(HivePath), LockDirectory);
                }

                return Loaded;
            }
            catch
            {
                try { Stream?.Dispose(); } catch { }
                return null;
            }
        }

        // A hive set dumped from Windows has no per user hive, so HKCU is built here.
        public bool EnsureUserHive(string HiveFileName)
        {
            if (string.IsNullOrEmpty(HiveFileName))
                return false;

            string HivePath = Path.Combine(RootPath, HiveFileName);
            if (File.Exists(HivePath))
                return true;

            try
            {
                Directory.CreateDirectory(RootPath);
                File.WriteAllBytes(HivePath, BuildEmptyHive(Path.GetFileName(HiveFileName), "CMI-CreateHive{00000000-0000-0000-0000-000000000000}", 5));
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // NT names the root of a new application hive after its mount and writes format 1.3.
        internal static byte[] BuildAppHive(string FileName, string MountName)
        {
            return BuildEmptyHive(FileName, MountName.Substring(MountName.LastIndexOf('\\') + 1), 3);
        }

        private static byte[] BuildEmptyHive(string Label, string RootName, int MinorVersion)
        {
            const int HeaderSize = 0x1000;
            const int BinSize = 0x1000;
            const int RootCell = 0x20;

            byte[] Hive = new byte[HeaderSize + BinSize];
            Span<byte> Header = Hive.AsSpan(0, HeaderSize);

            Encoding.ASCII.GetBytes("regf", Header);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x04), 1);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x08), 1);
            BinaryPrimitives.WriteInt64LittleEndian(Header.Slice(0x0C), DateTime.UtcNow.ToFileTimeUtc());
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x14), 1);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x18), MinorVersion);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x1C), 0);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x20), 1);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x24), RootCell);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x28), BinSize);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x2C), 1);

            Encoding.Unicode.GetBytes(Label.Length > 31 ? Label.Substring(0, 31) : Label, Header.Slice(0x30, 64));

            Span<byte> Bin = Hive.AsSpan(HeaderSize, BinSize);
            Encoding.ASCII.GetBytes("hbin", Bin);
            BinaryPrimitives.WriteInt32LittleEndian(Bin.Slice(0x04), 0);
            BinaryPrimitives.WriteInt32LittleEndian(Bin.Slice(0x08), BinSize);
            BinaryPrimitives.WriteInt64LittleEndian(Bin.Slice(0x14), DateTime.UtcNow.ToFileTimeUtc());

            int RootPayload = 0x4C + RootName.Length;
            int RootSize = (RootPayload + 4 + 7) & ~7;
            int SecurityCell = RootCell + RootSize;
            int SecuritySize = 0x30;

            Span<byte> Root = Bin.Slice(RootCell);
            BinaryPrimitives.WriteInt32LittleEndian(Root, -RootSize);
            Encoding.ASCII.GetBytes("nk", Root.Slice(0x04));
            BinaryPrimitives.WriteUInt16LittleEndian(Root.Slice(0x06), 0x002C);
            BinaryPrimitives.WriteInt64LittleEndian(Root.Slice(0x08), DateTime.UtcNow.ToFileTimeUtc());
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x14), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x20), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x24), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x2C), -1);
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x30), SecurityCell);
            BinaryPrimitives.WriteInt32LittleEndian(Root.Slice(0x34), -1);
            BinaryPrimitives.WriteUInt16LittleEndian(Root.Slice(0x4C), (ushort)RootName.Length);
            Encoding.Latin1.GetBytes(RootName, Root.Slice(0x50));

            Span<byte> Security = Bin.Slice(SecurityCell);
            BinaryPrimitives.WriteInt32LittleEndian(Security, -SecuritySize);
            Encoding.ASCII.GetBytes("sk", Security.Slice(0x04));
            BinaryPrimitives.WriteInt32LittleEndian(Security.Slice(0x08), SecurityCell);
            BinaryPrimitives.WriteInt32LittleEndian(Security.Slice(0x0C), SecurityCell);
            BinaryPrimitives.WriteInt32LittleEndian(Security.Slice(0x10), 1);
            BinaryPrimitives.WriteInt32LittleEndian(Security.Slice(0x14), 20);
            Security[0x18] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(Security.Slice(0x1A), 0x8004);

            int FreeCell = SecurityCell + SecuritySize;
            BinaryPrimitives.WriteInt32LittleEndian(Bin.Slice(FreeCell), BinSize - FreeCell);

            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(RegistryHiveReader.HeaderChecksumOffset),
                RegistryHiveReader.HeaderChecksum(Header));
            return Hive;
        }

        private static string HiveLockName(string HivePath)
        {
            ulong Hash = 14695981039346656037UL;

            foreach (char Character in Path.GetFullPath(HivePath).ToLowerInvariant())
            {
                Hash ^= Character;
                Hash *= 1099511628211UL;
            }

            return "BrovanHive_" + Hash.ToString("x16");
        }

        internal Hive GetHiveByNtPath(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return null;

            NtPath = NtPath.TrimEnd('\0');

            if (IsAppHivePath(NtPath))
            {
                int MountLength = MountLengthUnderAppHiveRoot(NtPath);
                return MountLength > 0 && AppHivesByMountSpan.TryGetValue(NtPath.AsSpan(0, MountLength), out AppHive Entry) ? Entry.Hive : null;
            }

            Hive BestHive = null;
            int BestLen = -1;

            foreach (Hive h in BootHives)
            {
                if (h == null || h.Reader == null)
                    continue;

                if (string.IsNullOrEmpty(h.NtMountPoint))
                    continue;

                string Mount = h.NtMountPoint.TrimEnd('\\');

                if (IsUnderKey(NtPath, Mount))
                {
                    if (Mount.Length > BestLen)
                    {
                        BestLen = Mount.Length;
                        BestHive = h;
                    }
                }
            }

            return BestHive;
        }

        internal string NormalizeNtRegistryPath(Hive Hive, string NtPath)
        {
            if (Hive == null || string.IsNullOrEmpty(Hive.NtMountPoint) || string.IsNullOrEmpty(NtPath))
                return null;

            NtPath = NtPath.TrimEnd('\0');

            string Mount = Hive.NtMountPoint.TrimEnd('\\');

            if (NtPath.Equals(Mount, StringComparison.OrdinalIgnoreCase))
                return "\\";

            if (!NtPath.StartsWith(Mount + "\\", StringComparison.OrdinalIgnoreCase))
                return null;

            string Rel = NtPath.Substring(Mount.Length);
            return NormalizeKeyPath(Rel);
        }

        internal static string NormalizeKeyPath(string Path)
        {
            if (string.IsNullOrEmpty(Path))
                return "\\";

            if (IsNormalizedKeyPath(Path))
                return Path;

            Path = Path.TrimEnd('\0');

            if (!Path.StartsWith("\\", StringComparison.Ordinal))
                Path = "\\" + Path;

            while (Path.Contains("\\\\", StringComparison.Ordinal))
                Path = Path.Replace("\\\\", "\\", StringComparison.Ordinal);

            if (Path.Length > 1 && Path.EndsWith("\\", StringComparison.Ordinal))
                Path = Path.TrimEnd('\\');

            return Path;
        }

        private static bool IsNormalizedKeyPath(string Path)
        {
            if (Path[0] != '\\' || (Path.Length > 1 && Path[Path.Length - 1] == '\\'))
                return false;

            for (int i = 1; i < Path.Length; i++)
            {
                char Current = Path[i];

                if (Current == '\0' || (Current == '\\' && Path[i - 1] == '\\'))
                    return false;
            }

            return true;
        }

        private static string ResolveNtMountPoint(string HiveFileName)
        {
            string Name = Path.GetFileName(HiveFileName);

            if (string.IsNullOrEmpty(Name))
                return null;

            if (Name.Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\Machine\SOFTWARE";

            if (Name.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\Machine\SYSTEM";

            if (Name.Equals("SAM", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\Machine\SAM";

            if (Name.Equals("SECURITY", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\Machine\SECURITY";

            if (Name.Equals("HARDWARE", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\Machine\HARDWARE";

            if (Name.Equals("NTUSER.DAT", StringComparison.OrdinalIgnoreCase))
                return @"\Registry\User\S-1-5-21-1000-1000-1000-1001";

            return null;
        }
    }
}