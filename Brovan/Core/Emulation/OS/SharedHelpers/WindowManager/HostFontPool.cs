using System;
using System.Collections.Generic;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class HostFontPool
    {
        internal const int MaxIdle = 16;

        private sealed class Entry
        {
            public string Name;
            public IntPtr Font;
            public int Uses;
            public long IdleSince;
        }

        private readonly Dictionary<string, Entry> _byName = new();
        private readonly Dictionary<IntPtr, Entry> _byFont = new();
        private readonly object _sync = new();
        private readonly PeriodicStats _stats;
        private int _idle;
        private long _clock;
        private long _shared;
        private long _missed;
        private long _evicted;

        internal HostFontPool()
        {
            _stats = new PeriodicStats("BROVAN_FONT_POOL_STATS", "Host font pool:", Describe);
        }

        internal bool TryAcquire(string name, out IntPtr font)
        {
            lock (_sync)
            {
                bool known = _byName.TryGetValue(name, out Entry entry);
                if (known)
                {
                    if (entry.Uses++ == 0)
                        _idle--;

                    _shared++;
                    font = entry.Font;
                }
                else
                {
                    _missed++;
                    font = IntPtr.Zero;
                }

                if (_stats.Enabled)
                    _stats.Tick();

                return known;
            }
        }

        // Two threads can load one name at once. The later font is known by its handle only.
        internal void Add(string name, IntPtr font)
        {
            lock (_sync)
            {
                Entry entry = new Entry { Name = name, Font = font, Uses = 1 };
                if (_byFont.TryAdd(font, entry))
                    _byName.TryAdd(name, entry);
            }
        }

        // Returns the font to free now, which can be another unused font, or zero.
        internal IntPtr Release(IntPtr font)
        {
            lock (_sync)
            {
                if (!_byFont.TryGetValue(font, out Entry entry))
                    return font;

                if (entry.Uses == 0 || --entry.Uses > 0)
                    return IntPtr.Zero;

                if (!_byName.TryGetValue(entry.Name, out Entry named) || !ReferenceEquals(named, entry))
                {
                    _byFont.Remove(font);
                    return font;
                }

                entry.IdleSince = ++_clock;
                if (++_idle <= MaxIdle)
                    return IntPtr.Zero;

                Entry oldest = entry;
                foreach (Entry candidate in _byFont.Values)
                {
                    if (candidate.Uses == 0 && candidate.IdleSince < oldest.IdleSince)
                        oldest = candidate;
                }

                _byFont.Remove(oldest.Font);
                _byName.Remove(oldest.Name);
                _idle--;
                _evicted++;
                return oldest.Font;
            }
        }

        internal bool TryTakeUnused(out IntPtr font)
        {
            lock (_sync)
            {
                foreach (Entry candidate in _byFont.Values)
                {
                    if (candidate.Uses != 0)
                        continue;

                    _byFont.Remove(candidate.Font);
                    _byName.Remove(candidate.Name);
                    _idle--;
                    font = candidate.Font;
                    return true;
                }
            }

            font = IntPtr.Zero;
            return false;
        }

        private void Describe(StringBuilder sb)
        {
            sb.Append(" shared=").Append(_shared)
                .Append(" missed=").Append(_missed)
                .Append(" evicted=").Append(_evicted)
                .Append(" fonts=").Append(_byFont.Count)
                .Append(" unused=").Append(_idle);
        }
    }
}
