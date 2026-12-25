using System.Buffers.Binary;
using System.Numerics;
using System.IO.MemoryMappedFiles;
using System.Runtime.CompilerServices;
using Brovan.Core.Helpers;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class SessionMapping : IDisposable
    {
        private FileStream Stream;
        private MemoryMappedFile Map;
        private MemoryMappedViewAccessor View;
        private WinImageLayoutCache.View PrivateView;

        internal byte* Base { get; private set; }

        internal long Length { get; }

        internal SafeFileHandle BackingFile => Stream?.SafeFileHandle;

        internal ushort ReadUInt16(int Offset) => Volatile.Read(ref *(ushort*)(Base + Offset));

        internal void WriteUInt16(int Offset, ushort Value) => Volatile.Write(ref *(ushort*)(Base + Offset), Value);

        internal uint ReadUInt32(int Offset) => Volatile.Read(ref *(uint*)(Base + Offset));

        internal ulong ReadUInt64(int Offset) => Volatile.Read(ref *(ulong*)(Base + Offset));

        internal void WriteUInt32(int Offset, uint Value) => Volatile.Write(ref *(uint*)(Base + Offset), Value);

        internal void WriteUInt64(int Offset, ulong Value) => Volatile.Write(ref *(ulong*)(Base + Offset), Value);

        internal ref ulong UInt64At(int Offset) => ref *(ulong*)(Base + Offset);

        internal void ReadBytes(int Offset, Span<byte> Destination) => new ReadOnlySpan<byte>(Base + Offset, Destination.Length).CopyTo(Destination);

        internal void WriteBytes(int Offset, ReadOnlySpan<byte> Source) => Source.CopyTo(new Span<byte>(Base + Offset, Source.Length));

        internal void Flush()
        {
            // Windows keeps mapped views coherent with each other, not with ReadFile on the same file. Linux does both.
            if (OperatingSystem.IsWindows())
                View.Flush();
        }

        internal void FlushToDisk() => View.Flush();

        // A page follows the file until the first write through this view, and that write stays in this process.
        internal IntPtr TryAddPrivateView(long Bytes)
        {
            try
            {
                PrivateView = WinImageLayoutCache.View.Create(Map, Bytes, MemoryMappedFileAccess.CopyOnWrite, OwnsMapping: false);
                return PrivateView.Pointer;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[SessionMapping] No private view of {Bytes} bytes: {Error.Message}");
                return IntPtr.Zero;
            }
        }

        private SessionMapping(FileStream Stream, MemoryMappedFile Map, MemoryMappedViewAccessor View, byte* Base, long Length)
        {
            this.Stream = Stream;
            this.Map = Map;
            this.View = View;
            this.Base = Base;
            this.Length = Length;
        }

        internal static SessionMapping OpenFile(string Location, FileMode Mode, long Length)
        {
            FileStream Stream = null;
            try
            {
                Stream = new FileStream(Location, Mode, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                if (Stream.Length < Length)
                    Stream.SetLength(Length);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[SessionMapping] Cannot open {Location}: {Error.Message}");
                Stream?.Dispose();
                return null;
            }

            return MapFile(Stream, Length, Location);
        }

        // Owns Stream, even when it fails.
        internal static SessionMapping MapFile(FileStream Stream, long Length, string Location)
        {
            MemoryMappedFile Mapping;
            try
            {
                Mapping = MemoryMappedFile.CreateFromFile(Stream, null, Math.Max(Length, Stream.Length), MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, true);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[SessionMapping] Cannot map {Location}: {Error.Message}");
                Stream.Dispose();
                return null;
            }

            return Wrap(Stream, Mapping, Length, Location);
        }

        // Owns Stream and Mapping, even when it fails.
        internal static SessionMapping Wrap(FileStream Stream, MemoryMappedFile Mapping, long Length, string Location)
        {
            MemoryMappedViewAccessor Accessor = null;
            try
            {
                Accessor = Mapping.CreateViewAccessor(0, Length, MemoryMappedFileAccess.ReadWrite);

                byte* Pointer = null;
                Accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref Pointer);
                if (Pointer != null)
                    return new SessionMapping(Stream, Mapping, Accessor, Pointer + Accessor.PointerOffset, Length);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException || Error is ArgumentException)
            {
                Utils.LogError($"[SessionMapping] Cannot map a view of {Location}: {Error.Message}");
            }

            Accessor?.Dispose();
            Mapping.Dispose();
            Stream?.Dispose();
            return null;
        }

        public void Dispose()
        {
            if (Base == null)
                return;

            try
            {
                View.SafeMemoryMappedViewHandle.ReleasePointer();
            }
            catch (Exception Error)
            {
                Utils.LogError($"[SessionMapping] Releasing a view failed: {Error.Message}");
            }

            // .NET flushes a view that is still open.
            if (!OperatingSystem.IsWindows())
                View.SafeMemoryMappedViewHandle.Dispose();

            View.Dispose();
            PrivateView?.Dispose();
            Map.Dispose();
            Stream?.Dispose();
            View = null;
            PrivateView = null;
            Map = null;
            Stream = null;
            Base = null;
        }
    }

    internal sealed unsafe class SessionParts : IDisposable
    {
        private static readonly byte[] Zeros = new byte[0x10000];

        // Only host tests set it.
        internal static Func<SafeFileHandle, long, int, bool> WriteZeros = TryWriteZeros;

        internal readonly SessionMapping Mapping;
        private readonly string Location;
        private readonly long First;
        private readonly int PartBytes;
        private bool RefusalReported;

        private SessionParts(SessionMapping Mapping, string Location, long First, int PartBytes)
        {
            this.Mapping = Mapping;
            this.Location = Location;
            this.First = First;
            this.PartBytes = PartBytes;
        }

        // The head has one byte for each part, and behind them what the client keeps there.
        internal static SessionParts Open(string Location, int HeadBytes, int PartBytes, int Parts)
        {
            long Length = HeadBytes + (long)PartBytes * Parts;
            if (!File.Exists(Location) && !TryCreate(Location, HeadBytes, Length))
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.Open, Length);
            return Mapping == null ? null : new SessionParts(Mapping, Location, HeadBytes, PartBytes);
        }

        // The name appears with the whole head behind it, so nobody opens half a file.
        private static bool TryCreate(string Location, int HeadBytes, long Length)
        {
            string Temporary = Location + "." + Environment.ProcessId.ToString("X") + ".tmp";
            try
            {
                using (FileStream Stream = new FileStream(Temporary, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                {
                    if (!GeneralHelper.TryMakeSparse(Stream.SafeFileHandle))
                        Utils.LogError($"[SessionParts] {Path.GetFileName(Location)} takes {Length >> 20} MB, because this disk has no sparse files.");

                    Stream.SetLength(Length);
                    if (!TryWriteZeros(Stream.SafeFileHandle, 0, HeadBytes))
                        throw new IOException("There is no space on the disk.");
                }

                GeneralHelper.IO.MoveToFreeHostName(Temporary, Location);
                return true;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                bool Exists = File.Exists(Location);
                if (!Exists)
                    Utils.LogError($"[SessionParts] Cannot create {Location}: {Error.Message}");
                SessionNames.Delete(Temporary);
                return Exists;
            }
        }

        internal long OffsetOf(int Part) => First + (long)Part * PartBytes;

        internal bool IsPlaced(int Part) => Volatile.Read(ref Mapping.Base[Part]) != 0;

        // A write through a view has no answer for a full disk, so the zeros go through the file. One caller at a time for a part.
        internal bool TryPlace(int Part)
        {
            if (IsPlaced(Part))
                return true;

            if (!WriteZeros(Mapping.BackingFile, OffsetOf(Part), PartBytes))
            {
                if (!RefusalReported)
                    Utils.LogError($"[SessionParts] The disk has no space for {PartBytes >> 10} KB of {Path.GetFileName(Location)}.");
                RefusalReported = true;
                return false;
            }

            Volatile.Write(ref Mapping.Base[Part], 1);
            return true;
        }

        public void Dispose() => Mapping.Dispose();

        private static bool TryWriteZeros(SafeFileHandle File, long Offset, int Length)
        {
            try
            {
                for (int Done = 0; Done < Length; Done += Zeros.Length)
                    RandomAccess.Write(File, Zeros.AsSpan(0, Math.Min(Zeros.Length, Length - Done)), Offset + Done);

                return true;
            }
            catch (IOException)
            {
                return false;
            }
        }
    }

    // Who waits for a change in shared memory, as a mask of session slots. A waiter marks itself and then looks. A changer
    // publishes the change and then rings, so the waiter sees the change or the changer sees the mark. A ring takes the marks.
    internal static unsafe class SessionWaiters
    {
        // False when the mark was still there.
        internal static bool Mark(ulong* Waiters)
        {
            int Slot = GuestSession.OwnSlot;
            if (Slot < 0)
                return false;

            ulong Own = GuestSession.MaskOf(Slot);
            return (Volatile.Read(ref *Waiters) & Own) == 0 && (Interlocked.Or(ref *Waiters, Own) & Own) == 0;
        }

        internal static void Ring(ulong* Waiters)
        {
            Interlocked.MemoryBarrier();
            if (Volatile.Read(ref *Waiters) == 0)
                return;

            for (ulong Slots = Interlocked.Exchange(ref *Waiters, 0); Slots != 0; Slots &= Slots - 1)
                SessionPump.Ring(BitOperations.TrailingZeroCount(Slots));
        }
    }

    internal readonly unsafe struct SessionRing
    {
        internal const int FrameHeaderBytes = 4;

        internal const int WriteCursorField = 0x00;
        internal const int WriteFrameRemainingField = 0x08;
        internal const int ReadCursorField = 0x40;
        internal const int ReadFrameRemainingField = 0x48;
        internal const int PayloadField = 0x80;
        internal const int BrokenField = 0x84;

        private readonly byte* Base;
        internal readonly int Block;
        private readonly int Data;
        internal readonly int Capacity;

        internal SessionRing(byte* Base, int Block, int Data, int Capacity)
        {
            this.Base = Base;
            this.Block = Block;
            this.Data = Data;
            this.Capacity = Capacity;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal uint ReadField(int Field) => Volatile.Read(ref Unsafe.AsRef<uint>(Base + Block + Field));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal void WriteField(int Field, uint Value) => Volatile.Write(ref Unsafe.AsRef<uint>(Base + Block + Field), Value);

        internal bool IsBroken => ReadField(BrokenField) != 0;

        internal void MarkBroken() => WriteField(BrokenField, 1);

        internal void AddPayload(int Delta) => Interlocked.Add(ref Unsafe.AsRef<int>(Base + Block + PayloadField), Delta);

        internal int Free => Capacity - Used();

        internal int Used()
        {
            uint Written = ReadField(WriteCursorField);
            uint Consumed = ReadField(ReadCursorField);
            uint Count = unchecked(Written - Consumed);

            // A peer that died mid update must not turn into an out of range copy.
            if (Count > (uint)Capacity)
            {
                MarkBroken();
                return 0;
            }

            return (int)Count;
        }

        internal void CopyOut(uint Cursor, Span<byte> Destination)
        {
            int Start = (int)(Cursor & (uint)(Capacity - 1));
            int First = Math.Min(Destination.Length, Capacity - Start);

            new ReadOnlySpan<byte>(Base + Data + Start, First).CopyTo(Destination);
            if (Destination.Length > First)
                new ReadOnlySpan<byte>(Base + Data, Destination.Length - First).CopyTo(Destination.Slice(First));
        }

        internal void CopyIn(uint Cursor, ReadOnlySpan<byte> Source)
        {
            int Start = (int)(Cursor & (uint)(Capacity - 1));
            int First = Math.Min(Source.Length, Capacity - Start);

            Source.Slice(0, First).CopyTo(new Span<byte>(Base + Data + Start, First));
            if (Source.Length > First)
                Source.Slice(First).CopyTo(new Span<byte>(Base + Data, Source.Length - First));
        }

        internal uint ReadLength(uint Cursor)
        {
            Span<byte> Header = stackalloc byte[FrameHeaderBytes];
            CopyOut(Cursor, Header);
            return BinaryPrimitives.ReadUInt32LittleEndian(Header);
        }

        internal bool TryWriteFrame(ReadOnlySpan<byte> Payload)
        {
            if (IsBroken || Free < FrameHeaderBytes + (long)Payload.Length)
                return false;

            PublishFrame(Payload);
            return true;
        }

        internal void PublishFrame(ReadOnlySpan<byte> Payload)
        {
            uint Cursor = ReadField(WriteCursorField);
            Span<byte> Header = stackalloc byte[FrameHeaderBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Header, (uint)Payload.Length);
            CopyIn(Cursor, Header);
            CopyIn(unchecked(Cursor + FrameHeaderBytes), Payload);
            AddPayload(Payload.Length);

            // The cursor moves last, so a reader in another process sees the whole frame or none of it.
            WriteField(WriteCursorField, unchecked(Cursor + FrameHeaderBytes + (uint)Payload.Length));
        }

        // The writer moves its cursor only after a whole frame, so a length that does not fit means a broken peer.
        internal bool TryReadFrame(Span<byte> Destination, out int Length)
        {
            Length = 0;
            if (IsBroken)
                return false;

            int Written = Used();
            if (Written < FrameHeaderBytes)
                return false;

            uint Cursor = ReadField(ReadCursorField);
            uint FrameLength = ReadLength(Cursor);
            if (FrameLength > (uint)Destination.Length || FrameLength > (uint)(Written - FrameHeaderBytes))
            {
                MarkBroken();
                return false;
            }

            CopyOut(unchecked(Cursor + FrameHeaderBytes), Destination.Slice(0, (int)FrameLength));
            AddPayload(-(int)FrameLength);
            WriteField(ReadCursorField, unchecked(Cursor + FrameHeaderBytes + FrameLength));
            Length = (int)FrameLength;
            return true;
        }

        internal void Clear()
        {
            WriteField(WriteCursorField, 0);
            WriteField(WriteFrameRemainingField, 0);
            WriteField(ReadCursorField, 0);
            WriteField(ReadFrameRemainingField, 0);
            WriteField(PayloadField, 0);
            WriteField(BrokenField, 0);
        }
    }

    internal static class SessionNames
    {
        internal const string Pipes = "pipes";
        internal const string AlpcPorts = "alpc";
        internal const string AlpcChannels = "alpcchan";
        internal const string Clipboards = "clipboard";

        internal static string DirectoryOf(string Kind) => Path.Combine(GuestSession.Directory, Kind);

        internal static void EnsureDirectory(string Kind) => GuestSession.CreatePrivateDirectory(DirectoryOf(Kind));

        // Guest names compare without regard to case.
        internal static ulong Hash(string Name)
        {
            ulong Hash = 14695981039346656037UL;
            for (int i = 0; i < Name.Length; i++)
            {
                Hash ^= char.ToLowerInvariant(Name[i]);
                Hash *= 1099511628211UL;
            }

            return Hash;
        }

        internal static string InstancePath(string Kind, string Name, int Instance, string Extension)
            => Path.Combine(DirectoryOf(Kind), Hash(Name).ToString("x16") + "." + Instance.ToString() + Extension);

        // A closed instance leaves a gap in the numbers, so the files are listed, not counted.
        internal static string[] InstancePaths(string Kind, string Name, string Extension) => FindPaths(Kind, Hash(Name).ToString("x16") + ".*" + Extension);

        internal static string[] AllInstancePaths(string Kind, string Extension) => FindPaths(Kind, "*" + Extension);

        private static string[] FindPaths(string Kind, string Pattern)
        {
            try
            {
                return System.IO.Directory.GetFiles(DirectoryOf(Kind), Pattern);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                return Array.Empty<string>();
            }
        }

        internal static void PurgeAbandoned(string Kind, string Extension, Action<string> RemoveIfAbandoned)
        {
            string Directory = DirectoryOf(Kind);
            if (!System.IO.Directory.Exists(Directory))
                return;

            string[] Files;
            try
            {
                Files = System.IO.Directory.GetFiles(Directory, "*" + Extension);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[SessionNames] Cannot list the {Kind} directory: {Error.Message}");
                return;
            }

            foreach (string Location in Files)
                RemoveIfAbandoned(Location);
        }

        internal static void Delete(string Location)
        {
            try
            {
                File.Delete(Location);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[SessionNames] Cannot remove {Path.GetFileName(Location)}: {Error.Message}");
            }
        }
    }
}
