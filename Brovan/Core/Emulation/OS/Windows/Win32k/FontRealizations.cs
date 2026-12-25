using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The least recently used font leaves first. The caller deletes what leaves.
    internal sealed class FontRealizations
    {
        private readonly record struct Key(IntPtr Font, DcMapping Scale);

        private readonly Dictionary<Key, LinkedListNode<(Key Key, IntPtr Realized)>> ByKey = new();
        private readonly LinkedList<(Key Key, IntPtr Realized)> LeastUsedFirst = new();

        internal bool TryGet(IntPtr Font, in DcMapping Scale, out IntPtr Realized)
        {
            Realized = IntPtr.Zero;
            if (!ByKey.TryGetValue(new Key(Font, Scale), out LinkedListNode<(Key Key, IntPtr Realized)> Node))
                return false;

            LeastUsedFirst.Remove(Node);
            LeastUsedFirst.AddLast(Node);
            Realized = Node.Value.Realized;
            return true;
        }

        internal IntPtr Add(IntPtr Font, in DcMapping Scale, IntPtr Realized)
        {
            Key Key = new Key(Font, Scale);
            ByKey[Key] = LeastUsedFirst.AddLast((Key, Realized));
            return ByKey.Count > MemoryBudget.FontRealizations ? Take(LeastUsedFirst.First) : IntPtr.Zero;
        }

        internal IntPtr TakeOneOf(IntPtr Font)
        {
            for (LinkedListNode<(Key Key, IntPtr Realized)> Node = LeastUsedFirst.First; Node != null; Node = Node.Next)
            {
                if (Node.Value.Key.Font == Font)
                    return Take(Node);
            }

            return IntPtr.Zero;
        }

        private IntPtr Take(LinkedListNode<(Key Key, IntPtr Realized)> Node)
        {
            LeastUsedFirst.Remove(Node);
            ByKey.Remove(Node.Value.Key);
            return Node.Value.Realized;
        }
    }
}
