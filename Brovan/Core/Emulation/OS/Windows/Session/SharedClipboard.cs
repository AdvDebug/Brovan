using System.Runtime.InteropServices;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The first five are what NT keeps in place of a handle.
    internal enum ClipboardDataKind : uint
    {
        Delayed = 0,
        SynthesizedText = 1,
        SynthesizedBitmap = 2,
        SynthesizedMetafile = 3,
        SynthesizedFromMetafile = 4,

        // Value names a data file.
        Memory,
        Bitmap,

        // Value is what the guest gave, which means something only to the program or the process that set it.
        Raw,
    }

    /// <param name="Name">The name of a registered format, whose number is this process's own. Null for any other format.</param>
    /// <param name="Global">NT's fGlobalHandle, which user32 gives and reads.</param>
    /// <param name="Setter">The holder of the process that set the data.</param>
    internal readonly record struct ClipboardEntry(uint Format, string Name, ClipboardDataKind Kind, bool Global, ulong Value, uint Bytes, ulong Setter);

    /// <summary>
    /// The clipboard of one window station, for every guest process of the session. A file of the session folder holds the
    /// state NT keeps in the window station, and one more file holds each piece of data. The state is read and written
    /// between TryEnter and Exit, apart from the members that say otherwise.
    /// </summary>
    internal sealed unsafe class SharedClipboard : IDisposable
    {
        internal const int MaxEntries = 256;
        internal const int MaxNameChars = 255;

        private const uint ChangedFlag = 0x40;
        private const uint RenderingFlag = 0x80;

        private const int FlagsOffset = 0x00;
        private const int SequenceOffset = 0x04;
        private const int LastDataOffset = 0x08;
        private const int CountOffset = 0x0C;
        private const int DrawsOffset = 0x10;
        private const int ViewerDrawsOffset = 0x14;
        private const int CloserOffset = 0x18;
        private const int OpenOffset = 0x20;
        private const int OwnerOffset = OpenOffset + SessionWindow.Bytes;
        private const int ViewerOffset = OwnerOffset + SessionWindow.Bytes;
        private const int ListenersOffset = ViewerOffset + SessionWindow.Bytes;
        private const int DrawCountsOffset = ListenersOffset + GuestSession.SlotCount * sizeof(ulong);
        private const int EntriesOffset = DrawCountsOffset + KeptDraws * sizeof(uint);
        private const int RecordBytes = EntriesOffset + MaxEntries * EntryStride;

        // The format count of the latest draws, for the members that hear of a draw after the next one.
        internal const int KeptDraws = 16;

        [StructLayout(LayoutKind.Sequential)]
        private struct Slot
        {
            internal uint Format;
            internal ClipboardDataKind Kind;
            internal ulong Value;
            internal ulong Setter;
            internal uint Bytes;
            internal ushort NameChars;
            internal ushort Global;
            internal fixed char Name[MaxNameChars + 1];
        }

        private const int EntryStride = 32 + (MaxNameChars + 1) * sizeof(char);

        private const uint DataIndexBase = WinSysHelper.ClipboardDataIndexBase;
        private const uint DataIndexMask = 0x3FFF;
        private const int DataIndexBits = 14;
        private const uint DataUniqs = 0x7FFE;

        private const uint DataMagic = 0x44435642;
        private const int DataHeaderBytes = 8;

        private readonly SessionMapping Mapping;
        private readonly byte* Base;

        // A leaf. It is never held across a wait or a guest callback.
        private readonly CrossProcessLock Lock;
        private readonly string DataPrefix;

        private SharedClipboard(SessionMapping Mapping, CrossProcessLock Lock, string DataPrefix)
        {
            this.Mapping = Mapping;
            this.Lock = Lock;
            this.DataPrefix = DataPrefix;
            Base = Mapping.Base;
        }

        /// <param name="Station">The full name of the window station.</param>
        internal static SharedClipboard Open(string Station)
        {
            if (GuestSession.OpenDirectory == null)
                return null;

            string Folder = SessionNames.DirectoryOf(SessionNames.Clipboards);
            string Name = SessionNames.Hash(Station).ToString("x16");
            try
            {
                SessionNames.EnsureDirectory(SessionNames.Clipboards);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[SharedClipboard] Cannot make {Folder}: {Error.Message}");
                return null;
            }

            CrossProcessLock Lock = CrossProcessLock.Open($"BrovanClipboard_{GuestSession.ScopedId}_{Name}", Folder);
            if (Lock == null)
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(Path.Combine(Folder, Name + ".clip"), FileMode.OpenOrCreate, RecordBytes);
            if (Mapping != null)
                return new SharedClipboard(Mapping, Lock, Path.Combine(Folder, Name + "-"));

            Lock.Dispose();
            return null;
        }

        internal bool TryEnter()
        {
            if (Lock.Enter(GuestSession.LockTimeoutMilliseconds).IsAcquired())
                return true;

            Utils.LogError("[SharedClipboard] The lock of the clipboard was not taken.");
            return false;
        }

        internal void Exit() => Lock.Exit();

        private ref uint Field(int Offset) => ref *(uint*)(Base + Offset);

        private ref ulong WideField(int Offset) => ref *(ulong*)(Base + Offset);

        private ref Slot EntryAt(int Index) => ref *(Slot*)(Base + EntriesOffset + Index * EntryStride);

        // What GetClipboardSequenceNumber answers. Read without the lock.
        internal uint Sequence => Volatile.Read(ref Field(SequenceOffset));

        internal void RaiseSequence() => Volatile.Write(ref Field(SequenceOffset), Field(SequenceOffset) + 1);

        internal bool Changed
        {
            get => (Field(FlagsOffset) & ChangedFlag) != 0;
            set => SetFlag(ChangedFlag, value);
        }

        internal bool Rendering
        {
            get => (Field(FlagsOffset) & RenderingFlag) != 0;
            set => SetFlag(RenderingFlag, value);
        }

        private void SetFlag(uint Flag, bool On)
        {
            if (On)
                Field(FlagsOffset) |= Flag;
            else
                Field(FlagsOffset) &= ~Flag;
        }

        // The holder of the process whose close changed the clipboard last, or 0 when that left it empty.
        internal ulong Closer
        {
            get => WideField(CloserOffset);
            set => WideField(CloserOffset) = value;
        }

        // The thread that has it open, with the window it gave, which can be none.
        internal SessionWindow Opener
        {
            get => SessionWindow.Read(Base + OpenOffset);
            set => value.Write(Base + OpenOffset);
        }

        internal SessionWindow Owner
        {
            get => SessionWindow.Read(Base + OwnerOffset);
            set => value.Write(Base + OwnerOffset);
        }

        internal SessionWindow Viewer
        {
            get => SessionWindow.Read(Base + ViewerOffset);
            set => value.Write(Base + ViewerOffset);
        }

        // How often the viewer and the listeners were due a message. The count alone is read without the lock.
        internal uint Draws => Volatile.Read(ref Field(DrawsOffset));

        // The draw the viewer has heard of.
        internal uint ViewerDraws
        {
            get => Field(ViewerDrawsOffset);
            set => Field(ViewerDrawsOffset) = value;
        }

        internal void AddDraw()
        {
            uint Next = Field(DrawsOffset) + 1;
            Field(DrawCountsOffset + (int)(Next % KeptDraws) * sizeof(uint)) = (uint)Count;
            Volatile.Write(ref Field(DrawsOffset), Next);
        }

        internal uint CountAtDraw(uint Draw) => Field(DrawCountsOffset + (int)(Draw % KeptDraws) * sizeof(uint));

        // Each member that listens has its holder in its slot.
        internal void SetListening(int Member, bool On)
        {
            if ((uint)Member < GuestSession.SlotCount)
                WideField(ListenersOffset + Member * sizeof(ulong)) = On ? GuestSession.OwnHolder : 0;
        }

        internal bool IsListening(int Member)
        {
            ulong Holder = WideField(ListenersOffset + Member * sizeof(ulong));
            return Holder != 0 && GuestSession.IsHolderAliveCached(Holder);
        }

        internal int Count => (int)Math.Min(Field(CountOffset), MaxEntries);

        internal ClipboardEntry this[int Index]
        {
            get
            {
                ref Slot From = ref EntryAt(Index);
                string Name = null;
                if (From.NameChars != 0)
                {
                    fixed (char* Chars = From.Name)
                        Name = new string(Chars, 0, Math.Min((int)From.NameChars, MaxNameChars));
                }

                return new ClipboardEntry(From.Format, Name, From.Kind, From.Global != 0, From.Value, From.Bytes, From.Setter);
            }
        }

        internal ClipboardDataKind KindAt(int Index) => EntryAt(Index).Kind;

        /// <param name="Name">The name of a registered format, or null for any other format.</param>
        internal int Find(uint Format, string Name)
        {
            for (int Index = 0; Index < Count; Index++)
            {
                ref Slot At = ref EntryAt(Index);
                if (Name == null ? At.NameChars == 0 && At.Format == Format : At.Format >> 16 == Format >> 16 && IsNamed(ref At, Name))
                    return Index;
            }

            return -1;
        }

        // Atom names compare without regard to case.
        private static bool IsNamed(ref Slot At, string Name)
        {
            if (At.NameChars != Name.Length)
                return false;

            fixed (char* Chars = At.Name)
                return Name.AsSpan().Equals(new ReadOnlySpan<char>(Chars, Name.Length), StringComparison.OrdinalIgnoreCase);
        }

        // False when the table is full or the name does not fit.
        internal bool TryAdd(in ClipboardEntry Entry)
        {
            int Index = Count;
            if (Index == MaxEntries || Entry.Name?.Length > MaxNameChars)
                return false;

            ref Slot To = ref EntryAt(Index);
            To.Format = Entry.Format;
            To.NameChars = (ushort)(Entry.Name?.Length ?? 0);
            if (Entry.Name != null)
            {
                fixed (char* Chars = To.Name)
                    Entry.Name.AsSpan().CopyTo(new Span<char>(Chars, MaxNameChars));
            }

            Write(ref To, Entry);
            Field(CountOffset) = (uint)Index + 1;
            return true;
        }

        internal void SetData(int Index, in ClipboardEntry Entry) => Write(ref EntryAt(Index), Entry);

        private static void Write(ref Slot To, in ClipboardEntry Entry)
        {
            To.Kind = Entry.Kind;
            To.Global = Entry.Global ? (ushort)1 : (ushort)0;
            To.Value = Entry.Value;
            To.Bytes = Entry.Bytes;
            To.Setter = Entry.Setter;
        }

        internal void Clear() => Field(CountOffset) = 0;

        internal void Keep(ReadOnlySpan<bool> Kept)
        {
            int To = 0;
            for (int From = 0; From < Kept.Length; From++)
            {
                if (!Kept[From])
                    continue;

                if (To != From)
                    EntryAt(To) = EntryAt(From);
                To++;
            }

            Field(CountOffset) = (uint)To;
        }

        internal ulong DataBytes
        {
            get
            {
                ulong Total = 0;
                for (int Index = 0; Index < Count; Index++)
                    Total += EntryAt(Index).Bytes;
                return Total;
            }
        }

        // The value of a memory handle, which names one piece of data in every process of the session.
        internal static bool IsDataId(ulong Value) => Value <= uint.MaxValue && ((uint)Value & (DataIndexBase | (DataIndexMask + 1))) == DataIndexBase;

        /// <summary>
        /// Makes the file of a new piece of data. No lock is needed, because nobody else knows its value yet.
        /// </summary>
        /// <returns>null when the host refuses the file, which is logged.</returns>
        internal ClipboardData CreateData(uint Bytes)
        {
            uint Number = (uint)Interlocked.Increment(ref *(int*)(Base + LastDataOffset));
            uint Id = ((Number >> DataIndexBits) % DataUniqs + 1) << 16 | DataIndexBase | (Number & DataIndexMask);
            SessionMapping Data = SessionMapping.OpenFile(DataPath(Id), FileMode.Create, DataHeaderBytes + (long)Bytes);
            if (Data == null)
                return null;

            Data.WriteUInt32(4, Bytes);
            Data.WriteUInt32(0, DataMagic);
            return new ClipboardData(Data, Id, Data.Base + DataHeaderBytes, Bytes);
        }

        // Null for a value that names no data. The lock keeps the file, because a removal holds it too.
        internal ClipboardData OpenData(ulong Id)
        {
            if (!IsDataId(Id))
                return null;

            FileInfo Info = new FileInfo(DataPath((uint)Id));
            if (!Info.Exists || Info.Length < DataHeaderBytes)
                return null;

            SessionMapping Data = SessionMapping.OpenFile(Info.FullName, FileMode.Open, Info.Length);
            if (Data == null)
                return null;

            uint Bytes = Data.ReadUInt32(4);
            if (Data.ReadUInt32(0) == DataMagic && Bytes <= Data.Length - DataHeaderBytes)
                return new ClipboardData(Data, (uint)Id, Data.Base + DataHeaderBytes, Bytes);

            Data.Dispose();
            return null;
        }

        internal void RemoveData(ulong Id)
        {
            if (IsDataId(Id))
                SessionNames.Delete(DataPath((uint)Id));
        }

        private string DataPath(uint Id) => DataPrefix + Id.ToString("x8") + ".data";

        public void Dispose()
        {
            Mapping.Dispose();
            Lock.Dispose();
        }
    }

    internal sealed unsafe class ClipboardData : IDisposable
    {
        private readonly SessionMapping Mapping;
        private readonly byte* Start;

        internal readonly uint Id;
        internal readonly uint Length;

        internal ClipboardData(SessionMapping Mapping, uint Id, byte* Start, uint Length)
        {
            this.Mapping = Mapping;
            this.Id = Id;
            this.Start = Start;
            this.Length = Length;
        }

        // Valid until Dispose. Every length is within MemoryBudget.ClipboardBytes, which is below 2 GB.
        internal Span<byte> Bytes => new Span<byte>(Start, (int)Length);

        public void Dispose() => Mapping.Dispose();
    }
}
