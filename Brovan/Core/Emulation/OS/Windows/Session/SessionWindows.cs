using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    [Flags]
    internal enum SessionWindowState : uint
    {
        None = 0,
        Linked = 0x1,
        Minimized = 0x2,
        Maximized = 0x4,
        WasMaximized = 0x8,
        NormalPlace = 0x10,
        Dialog = 0x20,
        Ansi = 0x40,
        AnsiCreator = 0x80,
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct SessionWindowHead
    {
        internal ulong Member;
        internal ulong Desktop;
        internal long Rank;
        internal ulong UserData;
        internal uint Hwnd;
        internal uint Parent;
        internal uint Owner;
        internal uint ThreadId;
        internal uint Style;
        internal uint ExStyle;
        internal SessionWindowState State;
        internal uint DpiContext;
        internal uint ControlId;
        internal ushort Fnid;
        internal ushort ClassLength;
        internal ushort TextLength;
        internal WindowPlace Place;
        internal WindowPlace NormalPlace;
        internal WindowInsets Frame;

        internal readonly bool Linked => (State & SessionWindowState.Linked) != 0;

        // NT keeps two rows of top-level windows in one list. The style of a child says nothing about its place.
        internal readonly bool Topmost => Parent == 0 && (ExStyle & Win32k.Win32kHelper.WindowExStyleTopmost) != 0;
    }

    /// <summary>
    /// The windows of every process of the session. A record has one writer, the process that owns the window, and a number that
    /// places it among the windows with the same parent. So nobody needs a lock, and a process that is killed leaves whole records.
    /// </summary>
    internal sealed unsafe class SessionWindows : IDisposable
    {
        internal const int ClassCharacters = 255;
        internal const int TextCharacters = 511;

        private const int HeadBytes = 160;
        private const int CopyBytes = HeadBytes + (ClassCharacters + TextCharacters) * sizeof(char) + 4;
        private const int ClassStart = HeadBytes;
        private const int TextStart = HeadBytes + ClassCharacters * sizeof(char);

        // The number of the last publication, and two copies. The number says which copy is whole.
        private const int CopiesStart = 8;
        private const int RecordBytes = (CopiesStart + 2 * CopyBytes + 63) & ~63;
        internal const int BlockBytes = RecordBytes * UserHandles.BlockIndexes;

        // A place between two others halves their distance.
        private const long RankStep = 1L << 32;

        private const int ReadAttempts = 64;

        private sealed class ForeignRecord
        {
            internal ulong Number;
            internal SessionWindowHead Head;
            internal bool Whole;
            internal ulong DescribedNumber;
            internal WinWindow Window;
        }

        private sealed class ForeignBlock
        {
            internal ulong Member;
            internal readonly ForeignRecord[] Records = new ForeignRecord[UserHandles.BlockIndexes];
        }

        private readonly record struct Place(uint Parent, SessionWindowPlace At, uint ThreadId) : IComparable<Place>
        {
            // The top of the row first.
            public int CompareTo(Place Other)
            {
                int Order = Parent.CompareTo(Other.Parent);
                return Order != 0 ? Order : Other.At.CompareTo(At);
            }
        }

        private readonly UserHandleTable Table;
        private readonly ulong Desktop;
        private readonly bool Interactive;
        private readonly Func<int, bool, (IntPtr Memory, IDisposable File)> OpenBlock;
        private readonly Func<WinWindow, WindowInsets> FrameOf;
        private readonly List<IDisposable> Files = new();
        private readonly IntPtr[] BlockFiles = new IntPtr[UserHandles.BlockCount];
        private readonly ForeignBlock[] Blocks = new ForeignBlock[UserHandles.BlockCount];
        private readonly List<Place> Places = new();
        private readonly List<int> PlacedBlocks = new();
        private readonly byte[] Text = new byte[CopyBytes];
        private ulong SeenChanges = ulong.MaxValue;
        private ulong OrderNumber;

        /// <param name="Desktop">Names the desktop of this process. Windows of another one are not seen.</param>
        /// <param name="Interactive">NT: a service has a window station without input, so none of its windows has the foreground.</param>
        /// <param name="OpenBlock">Gives the memory of a block of records. The second value asks for a new file.</param>
        internal SessionWindows(UserHandleTable Table, ulong Desktop, bool Interactive, Func<WinWindow, WindowInsets> FrameOf,
            Func<int, bool, (IntPtr Memory, IDisposable File)> OpenBlock)
        {
            this.Table = Table;
            this.Desktop = Desktop;
            this.Interactive = Interactive;
            this.FrameOf = FrameOf;
            this.OpenBlock = OpenBlock;
            if (sizeof(SessionWindowHead) > HeadBytes)
                throw new InvalidOperationException("SessionWindowHead does not fit its record.");
        }

        public void Dispose()
        {
            Array.Clear(BlockFiles);
            Files.ForEach(static File => File.Dispose());
            Files.Clear();
        }

        // A file that could not be made once is not tried again at each change of a window.
        private static readonly IntPtr NoFile = -1;

        private byte* RecordAt(int Index, bool Create)
        {
            ref IntPtr Block = ref BlockFiles[Index / UserHandles.BlockIndexes];
            if (Block == IntPtr.Zero)
            {
                (Block, IDisposable File) = OpenBlock(Index / UserHandles.BlockIndexes, Create);
                if (File != null)
                    Files.Add(File);
                if (Block == IntPtr.Zero && Create)
                    Block = NoFile;
            }

            return Block == IntPtr.Zero || Block == NoFile ? null : (byte*)Block + Index % UserHandles.BlockIndexes * RecordBytes;
        }

        // The file stays for the life of the session, so a mapping never shows an old one. An owner that finds the disk full leaves an empty one.
        internal static (IntPtr Memory, IDisposable File) OpenRecords(string Folder, int Block, bool Create)
        {
            FileInfo Location = new FileInfo(Path.Combine(Folder, $"windows-{Block}.bin"));
            if (!Create && (!Location.Exists || Location.Length < BlockBytes))
                return default;

            SessionMapping Records = SessionMapping.OpenFile(Location.FullName, Create ? FileMode.OpenOrCreate : FileMode.Open, BlockBytes);
            return Records == null ? default : ((IntPtr)Records.Base, Records);
        }

        private static byte* CopyOf(byte* Record, ulong Number) => Record + CopiesStart + (int)(Number & 1) * CopyBytes;

        internal bool Publish(int Index, WinWindow Window)
        {
            byte* Record = RecordAt(Index, true);
            if (Record == null)
                return false;

            string ClassName = Window.ClassName ?? string.Empty;
            string Title = Window.Title ?? string.Empty;
            ReadOnlySpan<char> Class = ClassName.AsSpan(0, Math.Min(ClassName.Length, ClassCharacters));
            ReadOnlySpan<char> Caption = Title.AsSpan(0, Math.Min(Title.Length, TextCharacters));
            SessionWindowHead Head = Describe(Window, Class.Length, Caption.Length);

            ulong Number = Volatile.Read(ref *(ulong*)Record);
            byte* Last = CopyOf(Record, Number);
            SessionWindowHead Old = Number == 0 ? default : *(SessionWindowHead*)Last;
            if (Number != 0 && Bytes(Old).SequenceEqual(Bytes(Head)) && Class.SequenceEqual(new ReadOnlySpan<char>(Last + ClassStart, Class.Length))
                && Caption.SequenceEqual(new ReadOnlySpan<char>(Last + TextStart, Caption.Length)))
            {
                Stats.Count(Stats.Unchanged);
                return false;
            }

            byte* Copy = CopyOf(Record, Number + 1);
            *(SessionWindowHead*)Copy = Head;
            Class.CopyTo(new Span<char>(Copy + ClassStart, ClassCharacters));
            Caption.CopyTo(new Span<char>(Copy + TextStart, TextCharacters));
            Complete(Record, Number + 1);

            if (Old.Member != Head.Member || Old.Hwnd != Head.Hwnd || Old.Rank != Head.Rank || Old.Parent != Head.Parent || Old.Linked != Head.Linked
                || Old.Topmost != Head.Topmost)
                RaiseChanges();

            return true;
        }

        internal void Remove(int Index)
        {
            byte* Record = BlockFiles[Index / UserHandles.BlockIndexes] == IntPtr.Zero ? null : RecordAt(Index, false);
            if (Record == null)
                return;

            ulong Number = Volatile.Read(ref *(ulong*)Record);
            if (Number == 0 || ((SessionWindowHead*)CopyOf(Record, Number))->Hwnd == 0)
                return;

            *(SessionWindowHead*)CopyOf(Record, Number + 1) = default;
            Complete(Record, Number + 1);
            RaiseChanges();
        }

        private static void Complete(byte* Record, ulong Number)
        {
            Stats.Count(Stats.Records);
            Volatile.Write(ref *(ulong*)Record, Number);

            // The next publication writes the other copy, and a reader must not see that before this number.
            Interlocked.MemoryBarrier();
        }

        private void RaiseChanges()
        {
            Stats.Count(Stats.Changes);
            ulong Now = Interlocked.Increment(ref Table.Word(SessionWord.WindowChanges));
            if (Now == SeenChanges + 1)
                SeenChanges = Now;
            OrderNumber++;
        }

        private static ReadOnlySpan<byte> Bytes(in SessionWindowHead Head) => MemoryMarshal.AsBytes(new ReadOnlySpan<SessionWindowHead>(in Head));

        private SessionWindowHead Describe(WinWindow Window, int ClassLength, int TextLength)
        {
            // The padding is compared too.
            Unsafe.SkipInit(out SessionWindowHead Head);
            new Span<byte>(&Head, sizeof(SessionWindowHead)).Clear();
            Head.Member = Table.Member;
            Head.Desktop = Desktop;
            Head.Rank = Window.Rank;
            Head.UserData = Window.UserData;
            Head.Hwnd = (uint)Window.Hwnd;
            Head.Parent = (uint)Window.ParentHwnd;
            Head.Owner = (uint)Window.OwnerHwnd;
            Head.ThreadId = Window.OwnerThreadId;
            Head.Style = Window.Visible ? Window.Style | Win32k.Win32kHelper.WindowStyleVisible : Window.Style & ~Win32k.Win32kHelper.WindowStyleVisible;
            Head.ExStyle = Window.ExStyle;
            Head.State = (Window.Linked ? SessionWindowState.Linked : 0) | (Window.Minimized ? SessionWindowState.Minimized : 0)
                | (Window.Maximized ? SessionWindowState.Maximized : 0) | (Window.WasMaximized ? SessionWindowState.WasMaximized : 0)
                | (Window.NormalPlace.HasValue ? SessionWindowState.NormalPlace : 0) | (Window.IsDialog ? SessionWindowState.Dialog : 0)
                | (Window.Ansi ? SessionWindowState.Ansi : 0) | (Window.CreatedByAnsi ? SessionWindowState.AnsiCreator : 0);
            Head.DpiContext = Window.DpiContext;
            Head.ControlId = (uint)Window.MenuHandle;
            Head.Fnid = Window.Fnid;
            Head.ClassLength = (ushort)ClassLength;
            Head.TextLength = (ushort)TextLength;
            Head.Place = new WindowPlace(Window.X, Window.Y, Window.Width, Window.Height);
            Head.NormalPlace = Window.NormalPlace ?? default;
            Head.Frame = FrameOf(Window);
            return Head;
        }

        /// <returns>Null when the value names no window of another process that is alive.</returns>
        internal WinWindow Find(ulong Hwnd)
        {
            int Index = (ushort)Hwnd;
            if (Index >= UserHandles.IndexCount || !Table.TryFindWindow(Index, out uint Whole) || !UserHandles.Matches(Hwnd, (ushort)(Whole >> 16))
                || !Table.TryFindOwner(Index / UserHandles.BlockIndexes, out ulong Member, out _, out uint ProcessId) || Member == Table.Member)
                return null;

            ForeignRecord Record = Read(Index, Member, true);
            if (Record == null || Record.Head.Hwnd != Whole || Record.Head.Desktop != Desktop)
                return null;

            Record.Window.Foreign.ProcessId = ProcessId;
            return Record.Window;
        }

        // Null when the record is not of this member. The last whole copy stands in for one that changes at each try.
        private ForeignRecord Read(int Index, ulong Member, bool Describe)
        {
            byte* Record = RecordAt(Index, false);
            if (Record == null)
                return null;

            ref ForeignBlock Block = ref Blocks[Index / UserHandles.BlockIndexes];
            Block ??= new ForeignBlock();
            ref ForeignRecord Known = ref Block.Records[Index % UserHandles.BlockIndexes];
            ulong Number = Volatile.Read(ref *(ulong*)Record);
            if (Number == 0)
                return null;

            Known ??= new ForeignRecord();
            bool Current = Known.Whole && Known.Number == Number;
            for (int Attempt = 0; !Current && Attempt < ReadAttempts; Attempt++)
            {
                SessionWindowHead Head = *(SessionWindowHead*)CopyOf(Record, Number);
                Interlocked.MemoryBarrier();
                ulong Now = Volatile.Read(ref *(ulong*)Record);
                if (Now == Number)
                {
                    (Known.Head, Known.Number, Known.Whole, Current) = (Head, Number, true, true);
                    break;
                }

                Thread.SpinWait(Attempt);
                Number = Now;
            }

            if (!Known.Whole || Known.Head.Member != Member || Known.Head.Hwnd == 0)
                return null;

            if (Describe && (Known.Window == null || Known.Window.Hwnd != Known.Head.Hwnd || Known.DescribedNumber != Known.Number))
                Fill(Record, Known);

            return Known;
        }

        private void Fill(byte* Record, ForeignRecord Known)
        {
            for (int Attempt = 0; Attempt < ReadAttempts; Attempt++)
            {
                ulong Number = Volatile.Read(ref *(ulong*)Record);
                new ReadOnlySpan<byte>(CopyOf(Record, Number), CopyBytes).CopyTo(Text);
                Interlocked.MemoryBarrier();
                if (Volatile.Read(ref *(ulong*)Record) != Number)
                {
                    Thread.SpinWait(Attempt);
                    continue;
                }

                SessionWindowHead Head = MemoryMarshal.Read<SessionWindowHead>(Text);
                if (Head.Member == Known.Head.Member && Head.Hwnd == Known.Head.Hwnd)
                    (Known.Head, Known.Number, Known.DescribedNumber) = (Head, Number, Number);
                break;
            }

            Known.Window ??= new WinWindow { Foreign = new ForeignWindowCopy() };
            Known.Window.Hwnd = Known.Head.Hwnd;
            Known.Window.Foreign.Number = Known.Number;
            Apply(Known.Head, Known.Window);
            if (Known.DescribedNumber != Known.Number)
                return;

            ReadOnlySpan<char> Class = TextOf(ClassStart, Known.Head.ClassLength, ClassCharacters);
            ReadOnlySpan<char> Caption = TextOf(TextStart, Known.Head.TextLength, TextCharacters);
            if (!Class.SequenceEqual(Known.Window.ClassName))
                Known.Window.ClassName = Class.ToString();
            if (!Caption.SequenceEqual(Known.Window.Title))
                Known.Window.Title = Caption.ToString();
        }

        private ReadOnlySpan<char> TextOf(int Start, int Length, int Limit)
            => MemoryMarshal.Cast<byte, char>(Text.AsSpan(Start, Math.Min(Length, Limit) * sizeof(char)));

        private static void Apply(in SessionWindowHead Head, WinWindow Window)
        {
            Window.OwnerThreadId = Head.ThreadId;
            Window.ParentHwnd = Widen(Head.Parent);
            Window.OwnerHwnd = Head.Owner;
            Window.Rank = Head.Rank;
            Window.Linked = Head.Linked;
            Window.UserData = Head.UserData;
            Window.Style = Head.Style;
            Window.ExStyle = Head.ExStyle;
            Window.Visible = (Head.Style & Win32k.Win32kHelper.WindowStyleVisible) != 0;
            Window.Minimized = (Head.State & SessionWindowState.Minimized) != 0;
            Window.Maximized = (Head.State & SessionWindowState.Maximized) != 0;
            Window.WasMaximized = (Head.State & SessionWindowState.WasMaximized) != 0;
            Window.NormalPlace = (Head.State & SessionWindowState.NormalPlace) != 0 ? Head.NormalPlace : null;
            Window.IsDialog = (Head.State & SessionWindowState.Dialog) != 0;
            Window.Ansi = (Head.State & SessionWindowState.Ansi) != 0;
            Window.CreatedByAnsi = (Head.State & SessionWindowState.AnsiCreator) != 0;
            Window.DpiContext = Head.DpiContext;
            Window.MenuHandle = Head.ControlId;
            Window.Fnid = Head.Fnid;
            (Window.X, Window.Y, Window.Width, Window.Height) = Head.Place;
            Window.OwnFrame = Head.Frame;
        }

        // The parent of the message-only windows is the one handle that is a negative number.
        private static ulong Widen(uint Hwnd) => Hwnd == unchecked((uint)Win32kMessageOnlyParent.HwndMessage) ? Win32kMessageOnlyParent.HwndMessage : Hwnd;

        // The top one first. The parent 0 is the desktop.
        internal void AddRow(ulong Parent, List<SessionWindowPlace> Into)
        {
            foreach (ref readonly Place Each in RowOf((uint)Parent))
                Into.Add(Each.At);
        }

        internal bool IsGone(ulong Hwnd) => Table.IsWindowGone((uint)Hwnd);

        // Also a window of this process, which Foreground leaves out.
        internal bool TryGetFront(out ulong Hwnd, out MemberIncarnation Owner)
        {
            Hwnd = (uint)Volatile.Read(ref Table.Word(SessionWord.Foreground));
            Owner = default;
            return Hwnd != 0 && Table.TryFindOwner((ushort)Hwnd / UserHandles.BlockIndexes, out _, out Owner, out _);
        }

        // The time and the window in one word, because the foreground can change between two frames.
        internal void NoteFrontDrew(ulong Hwnd, long Tick)
        {
            ref ulong Word = ref Table.Word(SessionWord.FrontDrew);
            for (; ; )
            {
                ulong Seen = Volatile.Read(ref Word);
                if ((uint)Seen == (uint)Hwnd && (int)((uint)Tick - (uint)(Seen >> 32)) <= 0)
                    return;

                if (Interlocked.CompareExchange(ref Word, (ulong)(uint)Tick << 32 | (uint)Hwnd, Seen) == Seen)
                    return;
            }
        }

        internal bool FrontDrewWithin(ulong Hwnd, long Milliseconds)
        {
            ulong Word = Volatile.Read(ref Table.Word(SessionWord.FrontDrew));
            return (uint)Word == (uint)Hwnd && (uint)Environment.TickCount64 - (uint)(Word >> 32) < (ulong)Milliseconds;
        }

        /// <returns>The slot of the process that owns the window, or -1.</returns>
        internal int SlotOf(ulong Hwnd)
            => Table.TryFindOwner((ushort)Hwnd / UserHandles.BlockIndexes, out _, out MemberIncarnation Owner, out _) ? Owner.Slot : -1;

        // The windows of other processes whose parent is or was of this one, each with that parent and the slot of its process.
        internal void AddAdoptions(List<(ulong Child, ulong Parent, int Slot)> Into)
        {
            Refresh();
            foreach (Place Each in Places)
            {
                if (Each.Parent != 0 && Table.IsOwn((ushort)Each.Parent / UserHandles.BlockIndexes))
                    Into.Add((Each.At.Hwnd, Each.Parent, SlotOf(Each.At.Hwnd)));
            }
        }

        internal ulong Order
        {
            get
            {
                Refresh();
                return OrderNumber;
            }
        }

        private ReadOnlySpan<Place> RowOf(uint Parent)
        {
            Refresh();
            ReadOnlySpan<Place> All = CollectionsMarshal.AsSpan(Places);
            int First = FirstFrom(All, Parent);
            return All[First..FirstFrom(All, (ulong)Parent + 1)];
        }

        private static int FirstFrom(ReadOnlySpan<Place> All, ulong Parent)
        {
            int Low = 0;
            for (int High = All.Length; Low < High;)
            {
                int Middle = (Low + High) / 2;
                if (All[Middle].Parent < Parent)
                    Low = Middle + 1;
                else
                    High = Middle;
            }

            return Low;
        }

        private void Refresh()
        {
            ulong Changes = Volatile.Read(ref Table.Word(SessionWord.WindowChanges));
            if (Changes == SeenChanges && AreOwnersAlive())
                return;

            Stats.Count(Stats.Scans);
            Places.Clear();
            PlacedBlocks.Clear();
            for (int Block = UserHandles.FirstClaimedBlock; Block < UserHandles.BlockCount; Block++)
            {
                if (!Table.IsForeign(Block) || !Table.TryFindOwner(Block, out ulong Member, out _, out _))
                    continue;

                int Count = Places.Count;
                for (int Place = 0; Place < UserHandles.BlockIndexes; Place++)
                {
                    int Index = Block * UserHandles.BlockIndexes + Place;
                    if (Table.TryFindWindow(Index, out uint Hwnd) && Read(Index, Member, false) is { Head: { Linked: true } Head } && Head.Hwnd == Hwnd && Head.Desktop == Desktop)
                        Places.Add(new Place(Head.Parent, new SessionWindowPlace(Head.Topmost, Head.Rank, Head.Hwnd), Head.ThreadId));
                }

                if (Places.Count != Count)
                {
                    Blocks[Block].Member = Member;
                    PlacedBlocks.Add(Block);
                }
            }

            Places.Sort();
            SeenChanges = Changes;
            OrderNumber++;
        }

        private bool AreOwnersAlive()
        {
            foreach (int Block in PlacedBlocks)
            {
                if (!Table.TryFindOwner(Block, out ulong Member, out _, out _) || Member != Blocks[Block].Member)
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Gives new places to windows that moved. Row is the row of this process, the top first, in its new order, and the moved ones are Count of them
        /// from First on.
        /// </summary>
        /// <param name="Ceiling">The window of another process that they go behind.</param>
        /// <returns>The part of the row that has new places.</returns>
        internal Range PlaceAt(List<WinWindow> Row, int First, int Count, WindowPlacing Placing, long? Ceiling = null)
        {
            if (Placing == WindowPlacing.Top)
                TakeEnd(Row, First, Count, true);
            else if (Placing == WindowPlacing.Bottom)
                TakeEnd(Row, First, Count, false);
            else
                PlaceBetween(Row, ref First, ref Count, Placing, Ceiling);

            for (int i = 0; i < Count; i++)
                Row[First + i].Linked = true;
            return First..(First + Count);
        }

        private void TakeEnd(List<WinWindow> Row, int First, int Count, bool Top)
        {
            // Nothing came above them since, and nothing between them.
            if (Top && Row[First].Linked && Row[First].Rank == (long)Volatile.Read(ref Table.Word(SessionWord.HighestRank))
                && (Count == 1 || (IsRanked(Row, First, Count) && RowOf((uint)Row[First].ParentHwnd).IsEmpty)))
                return;

            long Span = Count * RankStep;
            long Highest = Top
                ? Interlocked.Add(ref Unsafe.As<ulong, long>(ref Table.Word(SessionWord.HighestRank)), Span)
                : Interlocked.Add(ref Unsafe.As<ulong, long>(ref Table.Word(SessionWord.LowestRank)), -Span) + Span - RankStep;
            for (int i = 0; i < Count; i++)
                Row[First + i].Rank = Highest - i * RankStep;
        }

        private static bool IsRanked(List<WinWindow> Row, int First, int Count, long Above = long.MaxValue, long Below = long.MinValue)
        {
            for (int i = 0; i < Count; i++)
            {
                WinWindow Window = Row[First + i];
                if (!Window.Linked || Window.Rank >= Above || Window.Rank <= Below)
                    return false;

                Above = Window.Rank;
            }

            return true;
        }

        private void PlaceBetween(List<WinWindow> Row, ref int First, ref int Count, WindowPlacing Placing, long? Ceiling)
        {
            ReadOnlySpan<Place> Foreign = RowOf((uint)Row[First].ParentHwnd);
            bool Topmost = Row[First].ParentHwnd == 0 && (Row[First].ExStyle & Win32k.Win32kHelper.WindowExStyleTopmost) != 0;
            long? Above = Ceiling ?? RankAt(Row, First - 1);
            long? Below = RankAt(Row, First + Count);

            // The windows of others between the two stay on the far side of the one that was named.
            if (Above != null && (Placing == WindowPlacing.Below || Below == null))
                Below = Nearest(Foreign, Topmost, Above.Value, false, Below);
            else if (Below != null)
                Above = Nearest(Foreign, Topmost, Below.Value, true, Above);

            if (IsRanked(Row, First, Count, Above ?? long.MaxValue, Below ?? long.MinValue))
                return;

            // When no number is left, a neighbour of this process moves too. It does not cross a window of others either.
            while (Above != null && Below != null && (Above.Value - Below.Value) / (Count + 1) == 0)
            {
                if (RankAt(Row, First + Count) == Below)
                {
                    Count++;
                    Below = Nearest(Foreign, Topmost, Below.Value, false, RankAt(Row, First + Count));
                }
                else if (RankAt(Row, First - 1) == Above)
                {
                    First--;
                    Count++;
                    Above = Nearest(Foreign, Topmost, Above.Value, true, RankAt(Row, First - 1));
                }
                else
                {
                    break;
                }
            }

            if (Above == null || Below == null)
            {
                TakeEnd(Row, First, Count, Above == null);
                return;
            }

            // Two processes can still take one number, and then every reader orders by the handle.
            long Distance = (Above.Value - Below.Value) / (Count + 1);
            for (int i = 0; i < Count; i++)
                Row[First + i].Rank = Above.Value - (i + 1) * Distance;
        }

        private static long? RankAt(List<WinWindow> Row, int Index) => Index >= 0 && Index < Row.Count ? Row[Index].Rank : null;

        private static long? Nearest(ReadOnlySpan<Place> Foreign, bool Topmost, long From, bool Up, long? Own)
        {
            long? Found = Own;
            foreach (ref readonly Place Each in Foreign)
            {
                long Rank = Each.At.Rank;
                if (Each.At.Topmost == Topmost && (Up ? Rank > From && (Found == null || Rank < Found) : Rank < From && (Found == null || Rank > Found)))
                    Found = Rank;
            }

            return Found;
        }

        // NT: the last window of the foreground thread, a hidden one only when it has an owner. Null when that thread has none in the row.
        internal long? RankBehindForeground(ulong Hwnd)
        {
            uint ThreadId = Find(Hwnd)?.OwnerThreadId ?? 0;
            ReadOnlySpan<Place> Row = RowOf(0);
            for (int i = Row.Length - 1; i >= 0 && !Row[i].At.Topmost; i--)
            {
                if (Row[i].ThreadId == ThreadId && Find(Row[i].At.Hwnd) is { } Window && (Window.OwnerHwnd != 0 || Window.Visible))
                    return Row[i].At.Rank;
            }

            return null;
        }

        // NT: CForegroundLaunch::_CheckAllowForeground. The parents that a process has at its first GUI call give it the right.
        internal bool InheritsForegroundRight(uint Parent, Func<uint, uint> ParentOf)
        {
            const int Ancestors = 6;

            ulong Hwnd = Foreground;
            if (Hwnd == 0)
                return true;

            uint Holder = Find(Hwnd)?.Foreign.ProcessId ?? 0;
            for (int i = 0; i < Ancestors && Parent != 0; i++)
            {
                if (Parent == Holder || Table.HasForegroundRight(Parent, Environment.TickCount64))
                    return true;

                Parent = ParentOf(Parent);
            }

            return false;
        }

        internal void SetForegroundRight(long Until) => Table.SetForegroundRight(Until);

        internal ulong Foreground
        {
            get
            {
                uint Hwnd = (uint)Volatile.Read(ref Table.Word(SessionWord.Foreground));
                return Hwnd != 0 && Find(Hwnd) != null ? Hwnd : 0;
            }
        }

        // The word has the window and the time of the change, because every process hears of the focus of the host in its own time.
        internal void SetForeground(ulong Old, ulong New, long HostTick)
        {
            if (!Interactive)
                return;

            ref ulong Word = ref Table.Word(SessionWord.Foreground);
            for (; ; )
            {
                ulong Seen = Volatile.Read(ref Word);
                bool Outdated = (int)((uint)HostTick - (uint)(Seen >> 32)) < 0;
                if (New == 0 ? Old == 0 || (uint)Seen != (uint)Old : (uint)Seen == (uint)New || (Outdated && Find((uint)Seen) != null))
                    return;

                if (Interlocked.CompareExchange(ref Word, New == 0 ? 0 : (ulong)(uint)HostTick << 32 | (uint)New, Seen) == Seen)
                    break;
            }

            Stats.Count(Stats.Foregrounds);
            Table.RingOthers();
        }

        internal static void FlushStats() => Stats.Flush();

        private static class Stats
        {
            internal const int Records = 0;
            internal const int Unchanged = 1;
            internal const int Changes = 2;
            internal const int Scans = 3;
            internal const int Foregrounds = 4;

            private static readonly string[] Names = { "records", "unchanged", "places", "scans", "foreground" };
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_SESSION_WINDOW_STATS", "Session windows:", Describe);
            private static readonly long[] Counts = new long[Names.Length];

            // Under KernelLock, as every change of a window.
            internal static void Count(int Index)
            {
                if (!Log.Enabled)
                    return;

                Counts[Index]++;
                Log.Tick();
            }

            internal static void Flush()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            private static void Describe(StringBuilder Builder)
            {
                for (int i = 0; i < Counts.Length; i++)
                    Builder.Append(' ').Append(Names[i]).Append('=').Append(Counts[i]);
            }
        }
    }

    internal enum WindowPlacing
    {
        Top,
        Bottom,
        // Next to the own window above it.
        Below,
        // Next to the own window below it.
        Above,
    }

    internal readonly record struct SessionWindowPlace(bool Topmost, long Rank, uint Hwnd)
    {
        // Two processes can take one rank, and then the handle decides, in the same way for every reader.
        internal bool IsAbove(in SessionWindowPlace Other) => CompareTo(Other) > 0;

        internal int CompareTo(in SessionWindowPlace Other)
        {
            int Order = Topmost.CompareTo(Other.Topmost);
            if (Order == 0)
                Order = Rank.CompareTo(Other.Rank);
            return Order != 0 ? Order : Hwnd.CompareTo(Other.Hwnd);
        }
    }
}
