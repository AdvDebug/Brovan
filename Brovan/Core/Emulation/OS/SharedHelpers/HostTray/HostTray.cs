using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // What an icon of the notification area shows. Pixels are 0xAARRGGBB rows from the top, not premultiplied, or null.
    internal sealed record HostTrayIcon
    {
        public string Tip { get; init; } = string.Empty;

        // False when the program shows a tip of its own and only hears of the hover.
        public bool ShowsTip { get; init; } = true;
        public bool Hidden { get; init; }
        public uint[] Pixels { get; init; }
        public int Width { get; init; }
        public int Height { get; init; }
    }

    // Flags are the NIIF_ bits. An empty text takes a balloon back.
    internal sealed record HostTrayBalloon(string Title, string Text, uint Flags);

    // Message is the mouse message or the NIN_ code of a version 4 icon, and the point is in physical pixels.
    internal readonly record struct HostTrayEvent(uint IconId, uint Message, int X, int Y, long Tick);

    // The notification area of one host. HostTray calls it on one thread only.
    internal interface IHostTray
    {
        // Known is false for an icon that the host may have or not, because a shell that starts again can keep its icons
        // and an add that ran into its time limit can still be carried out.
        bool TryShow(uint IconId, HostTrayIcon Icon, bool Known);

        // Also asked for an icon that the host may not have.
        void Remove(uint IconId);

        void ShowBalloon(uint IconId, HostTrayBalloon Balloon);

        void Focus(uint IconId);

        // Handles host messages until the event is set or the time is over.
        void Wait(AutoResetEvent Work, int Milliseconds);
    }

    /// <summary>
    /// The icons this process shows in the notification area of the host. A call only says what should be shown. A thread
    /// of its own brings the host there, because a host shell that hangs would hold up whoever calls it. An icon that the
    /// host refuses, or loses when its shell starts again, is added again.
    /// </summary>
    internal static class HostTray
    {
        private const int RetryMilliseconds = 2000;

        // Icons that were removed stay in the table until a slow host has let go of them.
        private static int MaxEntries => MemoryBudget.TrayIcons * 4;

        private sealed class Entry
        {
            internal HostTrayIcon Icon;
            internal HostTrayBalloon Balloon;
            internal bool Changed;
            internal bool TakesFocus;
            internal bool RefusalLogged;

            // Worker thread only.
            internal bool Known;
        }

        private static readonly object Sync = new();
        private static readonly Dictionary<uint, Entry> Entries = new();
        private static readonly AutoResetEvent Work = new(false);
        private static readonly ManualResetEventSlim Empty = new(true);
        private static bool _started;
        private static bool _ended;
        private static bool _hostRestarted;
        private static uint _lastId;

        // Whether the desktop of this process has a shell with a notification area.
        internal static bool TryGetArea(out int Left, out int Top, out int Right, out int Bottom)
        {
            (Left, Top, Right, Bottom) = (0, 0, 0, 0);
            if (!GeneralHelper.IsWindows || Volatile.Read(ref _ended) || !WindowsTray.TryGetArea(out Left, out Top, out Right, out Bottom))
                return false;

            (Left, Top) = (GuestDisplay.ToGuestX(Left), GuestDisplay.ToGuestY(Top));
            (Right, Bottom) = (GuestDisplay.ToGuestX(Right), GuestDisplay.ToGuestY(Bottom));
            return true;
        }

        // 0 when the host is too far behind.
        internal static uint Add(HostTrayIcon Icon)
        {
            lock (Sync)
            {
                if (_ended || Entries.Count >= MaxEntries)
                    return 0;

                // The host gives an id back as 16 bits.
                uint Id;
                do
                    Id = _lastId = _lastId % ushort.MaxValue + 1;
                while (Entries.ContainsKey(Id));

                Entries.Add(Id, new Entry { Icon = Icon, Changed = true });
                Empty.Reset();
                if (!_started)
                {
                    _started = true;
                    new Thread(Serve) { IsBackground = true, Name = "BrovanHostTray" }.Start();
                }

                Work.Set();
                return Id;
            }
        }

        internal static void Change(uint IconId, HostTrayIcon Icon) => Update(IconId, Entry => (Entry.Icon, Entry.Changed) = (Icon, true));

        internal static void ShowBalloon(uint IconId, HostTrayBalloon Balloon) => Update(IconId, Entry => Entry.Balloon = Balloon);

        internal static void Focus(uint IconId) => Update(IconId, Entry => Entry.TakesFocus = true);

        internal static void Remove(uint IconId) => Update(IconId, Entry => Entry.Icon = null);

        internal static void RemoveAll()
        {
            lock (Sync)
            {
                foreach (Entry Entry in Entries.Values)
                    Entry.Icon = null;
            }

            Work.Set();
        }

        internal static bool WaitUntilEmpty(int Milliseconds) => Empty.Wait(Milliseconds);

        internal static void HostRestarted()
        {
            lock (Sync)
                _hostRestarted = true;
            Work.Set();
        }

        private static void Update(uint IconId, Action<Entry> Apply)
        {
            lock (Sync)
            {
                if (!Entries.TryGetValue(IconId, out Entry Entry))
                    return;

                Apply(Entry);
            }

            Work.Set();
        }

        private static void Serve()
        {
            try
            {
                IHostTray Host = new WindowsTray();
                List<uint> Ids = new();
                while (true)
                {
                    bool Refused = false;
                    lock (Sync)
                    {
                        Ids.Clear();
                        Ids.AddRange(Entries.Keys);
                        if (_hostRestarted)
                        {
                            _hostRestarted = false;
                            foreach (Entry Entry in Entries.Values)
                                Entry.Known = false;
                        }
                    }

                    foreach (uint Id in Ids)
                        Refused |= !Apply(Host, Id);

                    lock (Sync)
                    {
                        if (Entries.Count == 0)
                            Empty.Set();
                    }

                    Host.Wait(Work, Refused ? RetryMilliseconds : Timeout.Infinite);
                }
            }
            catch (Exception Error)
            {
                Utils.LogError($"[HostTray] The notification area ended: {Error.Message}");
                lock (Sync)
                    _ended = true;
                Empty.Set();
            }
        }

        // False when the host refused the icon.
        private static bool Apply(IHostTray Host, uint Id)
        {
            Entry Entry;
            HostTrayIcon Icon;
            HostTrayBalloon Balloon;
            bool Changed, TakesFocus;
            lock (Sync)
            {
                Entry = Entries[Id];
                (Icon, Balloon, Changed, TakesFocus) = (Entry.Icon, Entry.Balloon, Entry.Changed, Entry.TakesFocus);
                (Entry.Balloon, Entry.Changed, Entry.TakesFocus) = (null, false, false);
                if (Icon == null)
                    Entries.Remove(Id);
            }

            if (Icon == null)
            {
                Host.Remove(Id);
                return true;
            }

            if (Changed || !Entry.Known)
                Entry.Known = Host.TryShow(Id, Icon, Entry.Known);

            if (!Entry.Known)
            {
                if (!Entry.RefusalLogged)
                    Utils.LogError("[HostTray] The host does not take an icon for its notification area. It is asked again.");
                Entry.RefusalLogged = true;
                lock (Sync)
                {
                    Entry.Balloon ??= Balloon;
                    Entry.TakesFocus |= TakesFocus;
                }

                return false;
            }

            if (Balloon != null)
                Host.ShowBalloon(Id, Balloon);
            if (TakesFocus)
                Host.Focus(Id);
            return true;
        }
    }
}
