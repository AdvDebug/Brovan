using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Words of the session behind the rows. Every process changes them with one interlocked operation.
    internal enum SessionWord
    {
        WindowChanges,
        HighestRank,
        LowestRank,
        Foreground,
        FrontDrew,
    }

    /// <summary>
    /// The USER handle table that user32 reads. Every guest process of the session maps the same one read only, and a process
    /// writes the entries of the blocks it claimed. No lock is needed, because each block has one writer.
    /// </summary>
    internal sealed unsafe class UserHandleTable
    {
        internal const uint EntryBytes = 0x20;
        private const int EntryWords = (int)EntryBytes / sizeof(ulong);
        private const uint Bytes = UserHandles.IndexCount * EntryBytes;

        // The objects that every process has under one value, each with an address of its own.
        private const uint OwnBytes = 0x1000;
        internal const int OwnEntries = (int)(OwnBytes / EntryBytes);

        // The file has the member of each block in the place of those entries, and behind the table one row for each slot.
        private const int RowWords = 4;
        private const uint WordsOffset = Bytes + 0x800;
        internal const uint FileBytes = Bytes + 0x1000;
        private const string FileName = "userhandles.bin";

        private const int ObjectField = 0;
        private const int ThreadField = 1;
        private const int DesktopField = 2;
        private const int StateField = 3;
        private const int DestroyedShift = 8;
        private const int UniqShift = 16;

        private const int RowMember = 0;
        private const int RowHolder = 1;
        private const int RowProcess = 2;

        // Until when a process that this one starts gets its right to the foreground, in the milliseconds of the host.
        private const int RowForegroundRight = 3;

        // A member word is the slot and the epoch. The flag says that this member clears the block of one that ended.
        private const int SlotShift = 56;
        private const ulong ClearingFlag = 1UL << 55;

        private readonly ulong* Own;
        private readonly ulong* Rest;
        private readonly ulong* Shared;
        internal readonly ulong Member;
        private readonly Func<ulong, bool> IsHolderAlive;
        private readonly Func<ulong, bool> IsHolderGone;
        private bool Closed;

        internal readonly ulong Address;

        /// <param name="Own">The entries that stay with the process, or all of them when it has no session.</param>
        /// <param name="Shared">The file of the session, or null.</param>
        internal UserHandleTable(IntPtr Own, IntPtr Shared, ulong Address, in MemberIncarnation Owner, uint ProcessId, Func<ulong, bool> IsHolderAlive,
            Func<ulong, bool> IsHolderGone)
        {
            this.Own = (ulong*)Own;
            this.Shared = (ulong*)Shared;
            Rest = Shared == IntPtr.Zero ? this.Own : this.Shared;
            this.Address = Address;
            this.IsHolderAlive = IsHolderAlive;
            this.IsHolderGone = IsHolderGone;
            if (Shared == IntPtr.Zero)
                return;

            Member = (ulong)(uint)Owner.Slot << SlotShift | Owner.Epoch;
            ulong* Row = RowOf(Member);
            Interlocked.Exchange(ref Row[RowMember], 0);
            Volatile.Write(ref Row[RowHolder], Owner.Holder);
            Volatile.Write(ref Row[RowProcess], ProcessId);
            Volatile.Write(ref Row[RowForegroundRight], 0);
            Volatile.Write(ref Row[RowMember], Member);
            ClearEnded();
        }

        internal static UserHandleTable Create(BinaryEmulator Instance)
        {
            MemberIncarnation Member = GuestSession.OwnIncarnation;
            string Folder = Member.Slot < 0 ? null : GuestSession.OpenDirectory;
            SessionMapping File = Folder == null ? null : SessionMapping.OpenFile(Path.Combine(Folder, FileName), FileMode.OpenOrCreate, FileBytes);
            IntPtr Own = Instance._emulator.AllocateSharedStorage(File == null ? Bytes : OwnBytes);
            if (Own == IntPtr.Zero)
            {
                File?.Dispose();
                return null;
            }

            // A system call writes to an address of the guest whatever its protection is, and such a write must not reach the other processes.
            IntPtr Shown = Own;
            if (File != null)
            {
                Shown = File.TryAddPrivateView(Bytes);
                if (Shown == IntPtr.Zero || Instance._emulator.AdoptSharedStorage(Shown, Bytes, File, File.BackingFile, 0) == IntPtr.Zero)
                {
                    File.Dispose();
                    return null;
                }
            }

            return TryMap(Instance, Own, Shown, out ulong Address)
                ? new UserHandleTable(Own, File == null ? IntPtr.Zero : (IntPtr)File.Base, Address, Member, Instance.WinHelper.PID, GuestSession.IsHolderAliveCached, GuestSession.IsHolderGone)
                : null;
        }

        private static bool TryMap(BinaryEmulator Instance, IntPtr Own, IntPtr Rest, out ulong Address)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            if (!Instance.TryFindFreeBaseAddress(Bytes, WinSysHelper.AllocationGranularity, Instance.BaseAddress, Instance.MaxAddress, out Address)
                || !Instance.MapSharedMemoryRegion(Address, OwnBytes, MemoryProtection.Read, Own, 0, Address)
                || !Instance.MapSharedMemoryRegion(Address + OwnBytes, Bytes - OwnBytes, MemoryProtection.Read, Rest + (int)OwnBytes, 0, Address))
                return false;

            Instance.WinHelper.TrackSectionRange(Address, Bytes, WinSysHelper.SectionRangeKind.System);
            Instance.MarkNoChangeView(Address);
            return true;
        }

        private ulong* EntryAt(int Index) => (Index < OwnEntries ? Own : Rest) + Index * EntryWords;

        private ref ulong BlockWord(int Block) => ref Shared[Block];

        private ulong* RowOf(ulong Member) => Shared + Bytes / sizeof(ulong) + (int)(Member >> SlotShift) * RowWords;

        internal bool IsShared => Shared != null;

        internal ref ulong Word(SessionWord Name) => ref Shared[WordsOffset / sizeof(ulong) + (int)Name];

        /// <returns>0 when no block is free.</returns>
        internal int ClaimBlock()
        {
            int Taken = TryClaimBlock();
            if (Taken != 0 || Closed)
                return Taken;

            ClearEnded();
            return TryClaimBlock();
        }

        private int TryClaimBlock()
        {
            for (int Block = UserHandles.FirstClaimedBlock; !Closed && Block < UserHandles.BlockCount; Block++)
            {
                if (Volatile.Read(ref BlockWord(Block)) == 0 && Interlocked.CompareExchange(ref BlockWord(Block), Member, 0) == 0)
                    return Block;
            }

            return 0;
        }

        // The process that has a handle value, also when it freed the object since.
        internal bool TryFindOwner(int Block, out ulong Word, out MemberIncarnation Owner, out uint ProcessId)
        {
            Word = 0;
            Owner = default;
            ProcessId = 0;
            if (Shared == null || Block < UserHandles.FirstClaimedBlock || Block >= UserHandles.BlockCount)
                return false;

            Word = Volatile.Read(ref BlockWord(Block));
            if (Word == 0 || (Word & ClearingFlag) != 0)
                return false;

            ulong* Row = RowOf(Word);
            ulong Holder = Volatile.Read(ref Row[RowHolder]);
            ProcessId = (uint)Volatile.Read(ref Row[RowProcess]);
            if (Volatile.Read(ref Row[RowMember]) != Word || IsGone(Holder))
                return false;

            Owner = new MemberIncarnation((int)(Word >> SlotShift), Holder, Word & (ClearingFlag - 1));
            return true;
        }

        internal bool IsOwn(int Block)
            => Block >= UserHandles.FirstClaimedBlock && Block < UserHandles.BlockCount && Volatile.Read(ref BlockWord(Block)) == Member;

        internal bool IsForeign(int Block) => Volatile.Read(ref BlockWord(Block)) is var Word && Word != 0 && Word != Member && (Word & ClearingFlag) == 0;

        /// <param name="Hwnd">The whole value of the window with this index.</param>
        internal bool TryFindWindow(int Index, out uint Hwnd)
        {
            ulong State = Volatile.Read(ref EntryAt(Index)[StateField]);
            Hwnd = (uint)(State >> UniqShift & 0xFFFF) << 16 | (uint)Index;
            return (byte)State == WinSysHelper.UserHandleTypeWindow && (State >> DestroyedShift & 1) == 0;
        }

        // Certain, unlike a search that finds no window, which can also be a process that could not be read.
        internal bool IsWindowGone(uint Hwnd)
        {
            int Index = (ushort)Hwnd;
            if (!TryFindWindow(Index, out uint Whole) || Whole != Hwnd)
                return true;

            ulong Word = Volatile.Read(ref BlockWord(Index / UserHandles.BlockIndexes));
            return Word == 0 || (Word & ClearingFlag) != 0 || (Word != Member && HasEnded(Word));
        }

        // The other members have a doorbell each. Nobody is rung when this process is alone.
        internal void RingOthers()
        {
            for (int Slot = 0; Slot < GuestSession.SlotCount; Slot++)
            {
                ulong Word = Volatile.Read(ref RowOf((ulong)Slot << SlotShift)[RowMember]);
                if (Word != 0 && Word != Member)
                    SessionPump.Ring(Slot);
            }
        }

        internal void SetForegroundRight(long Until) => Volatile.Write(ref RowOf(Member)[RowForegroundRight], (ulong)Until);

        // Also of a process that ended, until another one takes its slot.
        internal bool HasForegroundRight(uint ProcessId, long Now)
        {
            for (int Slot = 0; Slot < GuestSession.SlotCount; Slot++)
            {
                ulong* Row = RowOf((ulong)Slot << SlotShift);
                if ((uint)Volatile.Read(ref Row[RowProcess]) == ProcessId && (long)Volatile.Read(ref Row[RowForegroundRight]) > Now)
                    return true;
            }

            return false;
        }

        // user32 of another process can read the entry while it changes, and it reads the state first.
        internal void Write(ushort Index, ulong Object, ulong Thread, ulong Desktop, byte Type, ushort Uniq, bool Destroyed)
        {
            if (Closed)
                return;

            ulong* Entry = EntryAt(Index);
            Volatile.Write(ref Entry[ObjectField], Object);
            Volatile.Write(ref Entry[ThreadField], Thread);
            Volatile.Write(ref Entry[DesktopField], Desktop);
            Volatile.Write(ref Entry[StateField], Type | (Destroyed ? 1UL : 0UL) << DestroyedShift | (ulong)Uniq << UniqShift);
        }

        internal void MarkDestroyed(ushort Index)
        {
            ulong* Entry = EntryAt(Index);
            if (!Closed && Entry[StateField] != 0)
                Volatile.Write(ref Entry[StateField], Entry[StateField] | 1UL << DestroyedShift);
        }

        internal void Clear(ushort Index)
        {
            if (!Closed)
                ClearAt(Index);
        }

        private void ClearAt(int Index)
        {
            ulong* Entry = EntryAt(Index);
            Volatile.Write(ref Entry[StateField], 0);
            Volatile.Write(ref Entry[ObjectField], 0);
            Volatile.Write(ref Entry[ThreadField], 0);
            Volatile.Write(ref Entry[DesktopField], 0);
        }

        private void ClearBlock(int Block)
        {
            for (int Place = 0; Place < UserHandles.BlockIndexes; Place++)
                ClearAt(Block * UserHandles.BlockIndexes + Place);

            Volatile.Write(ref BlockWord(Block), 0);
            Interlocked.Increment(ref Word(SessionWord.WindowChanges));
        }

        // A host process that cannot be read is not gone, and it still writes its entries.
        private bool IsGone(ulong Holder) => !IsHolderAlive(Holder) && IsHolderGone(Holder);

        // A slot passes on only after the host of its last member ended, so a member that has no row any more is gone.
        private bool HasEnded(ulong Word)
        {
            ulong Member = Word & ~ClearingFlag;
            ulong* Row = RowOf(Member);
            ulong Holder = Volatile.Read(ref Row[RowHolder]);
            return Volatile.Read(ref Row[RowMember]) != Member || IsGone(Holder);
        }

        // The entries of a member that was killed stay until here, and its blocks stay taken. One that dies while it clears
        // leaves its own word, so the next one begins again.
        internal void ClearEnded()
        {
            if (Shared == null || Closed)
                return;

            bool Cleared = false;
            for (int Block = UserHandles.FirstClaimedBlock; Block < UserHandles.BlockCount; Block++)
            {
                ulong Word = Volatile.Read(ref BlockWord(Block));
                if (Word != 0 && (Word & ~ClearingFlag) != Member && HasEnded(Word)
                    && Interlocked.CompareExchange(ref BlockWord(Block), Member | ClearingFlag, Word) == Word)
                {
                    ClearBlock(Block);
                    Cleared = true;
                }
            }

            // Another process can have looked at the end of that member too early.
            if (Cleared)
                RingOthers();
        }

        // When the guest ended. Nothing of this process is written afterwards.
        internal void Close()
        {
            if (Closed)
                return;

            Closed = true;
            if (Shared == null)
                return;

            for (int Block = UserHandles.FirstClaimedBlock; Block < UserHandles.BlockCount; Block++)
            {
                if (Volatile.Read(ref BlockWord(Block)) == Member)
                    ClearBlock(Block);
            }

            Volatile.Write(ref RowOf(Member)[RowMember], 0);
        }
    }
}
