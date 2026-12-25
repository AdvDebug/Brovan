using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// The USER handle values of this process. NT has one handle table per session, so a process takes its indexes in
    /// blocks that no other process of the session has, and a value names one object in all of them.
    /// </summary>
    internal sealed class UserHandles
    {
        // The indexes above are those of clipboard data.
        internal const int IndexCount = 0x8000;
        internal const int BlockCount = IndexCount / BlockIndexes;
        internal const int BlockIndexes = 64;

        // Objects that every process has under one value. No process claims a block with an entry of its own table page.
        private const int CommonBlock = 0;
        internal const int FirstClaimedBlock = UserHandleTable.OwnEntries / BlockIndexes;
        internal const ushort MonitorIndex = 1;
        internal const ushort DesktopIndex = 2;
        internal const ushort TaskbarIndex = 3;
        private const ushort CommonUniq = 1;

        // NT: user32 takes this uniq for any.
        private const ushort AnyUniq = 0x7FFF;

        private sealed class Block
        {
            internal readonly byte[] Types = new byte[BlockIndexes];
            internal readonly ushort[] Uniqs = new ushort[BlockIndexes];
            internal readonly bool[] Destroyed = new bool[BlockIndexes];
        }

        private readonly Block[] Blocks = new Block[(ushort.MaxValue + 1) / BlockIndexes];
        private readonly Queue<ushort> Free = new();
        private readonly UserHandleTable Table;
        private int Live;
        private ushort NextUniq = (ushort)(1 + GuestSession.OwnIncarnation.Epoch * 0x2D5 % (AnyUniq - 1));

        internal UserHandles(UserHandleTable Table) => this.Table = Table;

        private static int BlockOf(ulong Handle) => (ushort)Handle / BlockIndexes;

        /// <returns>0 when the process has no handle left.</returns>
        internal ulong Reserve(byte Type)
        {
            if (Live >= MemoryBudget.UserHandles || (Free.Count == 0 && !TryAddBlock()))
                return 0;

            Live++;

            // The uniq half moves on, so a handle the guest kept never names the object that takes the index next.
            ushort Uniq = NextUniq++;
            if (NextUniq >= AnyUniq)
                NextUniq = 1;

            return Set(Free.Dequeue(), Uniq, Type);
        }

        internal ulong ReserveCommon(ushort Index, byte Type)
        {
            Blocks[CommonBlock] ??= new Block();
            return Set(Index, CommonUniq, Type);
        }

        private ulong Set(ushort Index, ushort Uniq, byte Type)
        {
            Block Owner = Blocks[Index / BlockIndexes];
            int Place = Index % BlockIndexes;
            Owner.Types[Place] = Type;
            Owner.Uniqs[Place] = Uniq;
            Owner.Destroyed[Place] = false;
            return ((ulong)Uniq << 16) | Index;
        }

        private bool TryAddBlock()
        {
            // No other process sees the windows of one without a session slot.
            int Taken = Table is { IsShared: true } ? Table.ClaimBlock() : Array.IndexOf(Blocks, null, FirstClaimedBlock, BlockCount - FirstClaimedBlock);
            if (Taken <= CommonBlock)
                return false;

            Blocks[Taken] = new Block();
            for (int Place = 0; Place < BlockIndexes; Place++)
                Free.Enqueue((ushort)(Taken * BlockIndexes + Place));

            return true;
        }

        internal void ClearEnded() => Table?.ClearEnded();

        internal void Close() => Table?.Close();

        internal bool TryFindOwner(ulong Handle, out MemberIncarnation Owner, out uint ProcessId)
        {
            Owner = default;
            ProcessId = 0;
            return Table != null && Table.TryFindOwner(BlockOf(Handle), out _, out Owner, out ProcessId);
        }

        internal bool Publish(ushort Index, ulong Object, ulong Thread, ulong Desktop)
        {
            if (Table == null || !IsReserved(Index))
                return false;

            Read(Index, out byte Type, out ushort Uniq, out bool Destroyed);
            Table.Write(Index, Object, Thread, Desktop, Type, Uniq, Destroyed);
            return true;
        }

        internal void MarkDestroyed(ushort Index)
        {
            Blocks[Index / BlockIndexes].Destroyed[Index % BlockIndexes] = true;
            Table?.MarkDestroyed(Index);
        }

        internal void Release(ushort Index)
        {
            Table?.Clear(Index);
            Block Owner = Blocks[Index / BlockIndexes];
            Owner.Types[Index % BlockIndexes] = 0;
            Owner.Destroyed[Index % BlockIndexes] = false;
            if (Index / BlockIndexes == CommonBlock)
                return;

            Live--;
            Free.Enqueue(Index);
        }

        internal bool IsReserved(ushort Index) => Blocks[Index / BlockIndexes] is { } Owner && Owner.Types[Index % BlockIndexes] != 0;

        internal void Read(ushort Index, out byte Type, out ushort Uniq, out bool Destroyed)
        {
            Block Owner = Blocks[Index / BlockIndexes];
            int Place = Index % BlockIndexes;
            Type = Owner.Types[Place];
            Uniq = Owner.Uniqs[Place];
            Destroyed = Owner.Destroyed[Place];
        }

        internal bool TryGetIndex(ulong Handle, byte Type, out ushort Index)
        {
            Index = (ushort)Handle;
            int Place = Index % BlockIndexes;
            if (Blocks[Index / BlockIndexes] is not { } Owner || Owner.Types[Place] != Type || Owner.Destroyed[Place])
                return false;

            return Matches(Handle, Owner.Uniqs[Place]);
        }

        internal static bool Matches(ulong Handle, ushort Uniq)
        {
            ushort Named = (ushort)((Handle >> 16) & AnyUniq);
            return Named == Uniq || Named == AnyUniq;
        }
    }
}
