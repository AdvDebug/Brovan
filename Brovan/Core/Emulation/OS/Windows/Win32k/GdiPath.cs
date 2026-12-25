using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class GdiPathBudget
    {
        private int Points;

        internal bool TryTake(int Count)
        {
            if (Count > MemoryBudget.GdiPathPoints - Points)
                return false;

            Points += Count;
            return true;
        }

        internal void Return(int Count) => Points -= Count;
    }

    // NT: EPATHOBJ. The points are device points in 1/16 pixels, and each has its type of GetPath.
    internal sealed class GdiPath
    {
        internal const byte CloseBit = 1;
        internal const byte LineType = 2;
        internal const byte CurveType = 4;
        internal const byte MoveType = 6;

        private readonly List<GdiPoint> PointList;
        private readonly List<byte> TypeList;

        // NT: a move makes a point only when a line follows it.
        private GdiPoint Start;
        private bool StartsFigure = true;

        private readonly GdiPathBudget Budget;

        // The DC and each saved state that has the path. A change of a shared path goes into a copy.
        private int Holders = 1;

        internal bool IsShared => Holders > 1;

        internal bool IsTooLarge { get; private set; }

        internal GdiPath(GdiPathBudget Budget)
        {
            this.Budget = Budget;
            PointList = new List<GdiPoint>();
            TypeList = new List<byte>();
        }

        private GdiPath(GdiPath From)
        {
            Budget = From.Budget;
            Start = From.Start;
            StartsFigure = From.StartsFigure;
            IsTooLarge = From.IsTooLarge || !Budget.TryTake(From.Count);
            PointList = IsTooLarge ? new List<GdiPoint>() : new List<GdiPoint>(From.PointList);
            TypeList = IsTooLarge ? new List<byte>() : new List<byte>(From.TypeList);
            if (IsTooLarge)
                (Start, StartsFigure) = (From.Last, true);
        }

        // The copy of a path that does not fit is empty and too large.
        internal GdiPath TakeOwn()
        {
            if (!IsShared)
                return this;

            GdiPath Own = new GdiPath(this);
            Release();
            return Own;
        }

        internal void Hold() => Holders++;

        internal void Release()
        {
            if (--Holders == 0)
                Budget.Return(PointList.Count);
        }

        internal int Count => PointList.Count;
        internal ReadOnlySpan<GdiPoint> Points => CollectionsMarshal.AsSpan(PointList);
        internal ReadOnlySpan<byte> Types => CollectionsMarshal.AsSpan(TypeList);
        internal GdiPoint Last => StartsFigure ? Start : PointList[^1];

        internal void MoveTo((long X, long Y) To)
        {
            Start = ToPoint(To);
            StartsFigure = true;
        }

        internal void LineTo((long X, long Y) To) => Add(To, LineType);

        internal void CurveTo((long X, long Y) Control1, (long X, long Y) Control2, (long X, long Y) End)
        {
            Add(Control1, CurveType);
            Add(Control2, CurveType);
            Add(End, CurveType);
        }

        // NT: PATHSTACKOBJ. A line goes on in the open figure when that ends at the current position.
        internal void ContinueFrom((long X, long Y) Position, bool HasMoved)
        {
            GdiPoint At = ToPoint(Position);
            GdiPoint End = Last;
            if (HasMoved || At.X != End.X || At.Y != End.Y)
                MoveTo(Position);
        }

        internal void Close()
        {
            if (StartsFigure)
                return;

            TypeList[^1] |= CloseBit;
            StartsFigure = true;
        }

        internal bool AddFigures(ReadOnlySpan<GdiPoint> Points, ReadOnlySpan<uint> Counts, bool Closed, bool Curves, bool Continues = false)
        {
            int At = 0;
            foreach (uint Count in Counts)
            {
                (long X, long Y) First = (Points[At].X, Points[At].Y);
                if (Continues)
                    ContinueFrom(First, false);
                else
                    MoveTo(First);
                foreach (GdiPoint Point in Points.Slice(At + 1, (int)Count - 1))
                    Add((Point.X, Point.Y), Curves ? CurveType : LineType);
                if (Closed)
                    Close();
                At += (int)Count;
            }

            return !IsTooLarge;
        }

        internal void Append(ReadOnlySpan<GdiPoint> Points, ReadOnlySpan<byte> Types)
        {
            for (int i = 0; i < Points.Length; i++)
            {
                (long X, long Y) At = (Points[i].X, Points[i].Y);
                if (Types[i] == MoveType)
                {
                    MoveTo(At);
                    continue;
                }

                Add(At, (byte)(Types[i] & ~CloseBit));
                if ((Types[i] & CloseBit) != 0)
                    Close();
            }
        }

        internal uint[] CountFigures()
        {
            List<uint> Counts = new List<uint>();
            foreach (byte Type in TypeList)
            {
                if (Type == MoveType)
                    Counts.Add(0);
                Counts[^1]++;
            }

            return Counts.ToArray();
        }

        private void Add((long X, long Y) To, byte Type)
        {
            if (IsTooLarge || !Budget.TryTake(StartsFigure ? 2 : 1))
            {
                IsTooLarge = true;
                return;
            }

            if (StartsFigure)
            {
                PointList.Add(Start);
                TypeList.Add(MoveType);
                StartsFigure = false;
            }

            PointList.Add(ToPoint(To));
            TypeList.Add(Type);
        }

        private static GdiPoint ToPoint((long X, long Y) At) => new GdiPoint { X = unchecked((int)At.X), Y = unchecked((int)At.Y) };
    }
}
