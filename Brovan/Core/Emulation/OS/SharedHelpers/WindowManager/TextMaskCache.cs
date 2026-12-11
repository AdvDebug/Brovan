using System;
using System.Collections.Generic;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // A stored mask is never written again.
    internal sealed class TextMaskCache
    {
        internal static int MaxSamples => (int)(MemoryBudget.BackingStoreBytes / 512 / sizeof(uint));
        internal static int MaxMaskSamples => MaxSamples / 32;
        internal static int MaxMasks => MaxSamples / 256;

        internal static bool Fits(int samples, int characters)
        {
            int limit = MaxMaskSamples;
            return samples <= limit && characters <= limit && MaxMasks > 0;
        }

        private readonly record struct Key(string Text, int Width, int Height, int X, int Y);

        private sealed class Entry
        {
            public IntPtr Font;
            public Key Key;
            public uint[] Mask;
            public int Samples;
        }

        private readonly Dictionary<IntPtr, Dictionary<Key, LinkedListNode<Entry>>> _fonts = new();
        private readonly LinkedList<Entry> _leastUsedFirst = new();
        private readonly object _sync = new();
        private readonly PeriodicStats _stats;
        private int _samples;
        private long _found;
        private long _missed;
        private long _evicted;

        internal TextMaskCache()
        {
            _stats = new PeriodicStats("BROVAN_TEXT_MASK_STATS", "Text mask cache:", Describe);
        }

        internal bool TryGet(IntPtr font, string text, int width, int height, int x, int y, out uint[] mask)
        {
            lock (_sync)
            {
                if (_fonts.TryGetValue(font, out Dictionary<Key, LinkedListNode<Entry>> masks)
                    && masks.TryGetValue(new Key(text, width, height, x, y), out LinkedListNode<Entry> node))
                {
                    _leastUsedFirst.Remove(node);
                    _leastUsedFirst.AddLast(node);
                    _found++;
                    mask = node.Value.Mask;
                }
                else
                {
                    _missed++;
                    mask = null;
                }

                if (_stats.Enabled)
                    _stats.Tick();

                return mask != null;
            }
        }

        internal void Add(IntPtr font, string text, int width, int height, int x, int y, uint[] mask)
        {
            int characters = text?.Length ?? 0;
            if (!Fits(mask.Length, characters))
                return;

            int samples = mask.Length + (characters + 1) / 2;
            Key key = new Key(text, width, height, x, y);

            lock (_sync)
            {
                if (_fonts.TryGetValue(font, out Dictionary<Key, LinkedListNode<Entry>> masks) && masks.TryGetValue(key, out LinkedListNode<Entry> previous))
                    Remove(previous);

                int maskCount = MaxMasks;
                int sampleLimit = MaxSamples;
                while (_leastUsedFirst.First is LinkedListNode<Entry> oldest && (_leastUsedFirst.Count >= maskCount || _samples + samples > sampleLimit))
                {
                    Remove(oldest);
                    _evicted++;
                }

                if (maskCount <= 0 || samples > sampleLimit)
                    return;

                if (!_fonts.TryGetValue(font, out masks))
                {
                    masks = new Dictionary<Key, LinkedListNode<Entry>>();
                    _fonts[font] = masks;
                }

                masks[key] = _leastUsedFirst.AddLast(new Entry { Font = font, Key = key, Mask = mask, Samples = samples });
                _samples += samples;
            }
        }

        // A freed font's address can come back as another font.
        internal void RemoveFont(IntPtr font)
        {
            lock (_sync)
            {
                if (!_fonts.Remove(font, out Dictionary<Key, LinkedListNode<Entry>> masks))
                    return;

                foreach (LinkedListNode<Entry> node in masks.Values)
                {
                    _samples -= node.Value.Samples;
                    _leastUsedFirst.Remove(node);
                }
            }
        }

        internal void Clear()
        {
            lock (_sync)
            {
                _fonts.Clear();
                _leastUsedFirst.Clear();
                _samples = 0;
            }
        }

        internal int Count
        {
            get
            {
                lock (_sync)
                    return _leastUsedFirst.Count;
            }
        }

        private void Remove(LinkedListNode<Entry> node)
        {
            Entry entry = node.Value;
            _leastUsedFirst.Remove(node);
            _samples -= entry.Samples;

            Dictionary<Key, LinkedListNode<Entry>> masks = _fonts[entry.Font];
            masks.Remove(entry.Key);
            if (masks.Count == 0)
                _fonts.Remove(entry.Font);
        }

        private void Describe(StringBuilder sb)
        {
            sb.Append(" found=").Append(_found)
                .Append(" missed=").Append(_missed)
                .Append(" evicted=").Append(_evicted)
                .Append(" masks=").Append(_leastUsedFirst.Count)
                .Append(" samples=").Append(_samples);
        }
    }
}
