using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Android
{
    internal static class AndroidHost
    {
        private const int SurfaceWaitMilliseconds = 30000;
        private const int MaximumCores = 64;

        public const int PlayerConsoleAttached = 1;
        public const int PlayerScreenChanged = 2;
        public const int PlayerWindowShown = 3;
        public const int PlayerConsoleWritten = 4;
        public const int PlayerEngineFallback = 5;

        private static IntPtr _playerSink;
        private static IntPtr _messageSink;
        private static IntPtr _cursorSink;
        private static IntPtr _layerCreate;
        private static IntPtr _layerApply;
        private static IntPtr _layerRelease;
        private static int _nextLayerId;
        private static volatile bool _topLevelMode;

        private static readonly object SurfaceSync = new();
        private static readonly ManualResetEventSlim SurfaceReady = new(false);

        private static IntPtr _nativeWindow;
        private static int _width;
        private static int _height;
        private static int _densityDpi;
        private static volatile bool _active;
        private static volatile bool _surfaceSeen;
        private static volatile string _windowTitle = string.Empty;

        public static bool IsActive => _active;

        public static int Width => Volatile.Read(ref _width);

        public static int Height => Volatile.Read(ref _height);

        public static int DensityDpi => Volatile.Read(ref _densityDpi);

        public static string WindowTitle
        {
            get => _windowTitle;
            set => _windowTitle = value ?? string.Empty;
        }

        public static IntPtr NativeWindow
        {
            get
            {
                lock (SurfaceSync)
                    return _nativeWindow;
            }
        }

        public static void MarkActive()
        {
            _active = true;
        }

        public static bool HasPlayer => Volatile.Read(ref _playerSink) != IntPtr.Zero;

        public static void SetPlayerSink(IntPtr sink) => Volatile.Write(ref _playerSink, sink);

        public static unsafe void NotifyPlayer(int playerEvent)
        {
            IntPtr sink = Volatile.Read(ref _playerSink);
            if (sink != IntPtr.Zero)
                ((delegate* unmanaged<int, void>)sink)(playerEvent);
        }

        public static void SetCursorSink(IntPtr sink) => Volatile.Write(ref _cursorSink, sink);

        public static unsafe void ShowCursor(HostCursor cursor)
        {
            IntPtr sink = Volatile.Read(ref _cursorSink);
            if (sink == IntPtr.Zero)
                return;

            var show = (delegate* unmanaged<int, uint*, int, int, int, int, void>)sink;
            if (cursor?.Pixels == null)
            {
                show(cursor == null ? -1 : (int)cursor.Shape, null, 0, 0, 0, 0);
                return;
            }

            // Android cannot invert the screen under a pixel, so such a pixel is black.
            uint[] pixels = Array.ConvertAll(cursor.Pixels, static pixel => pixel is > 0 and <= 0xFFFFFF ? 0xFF000000 : pixel);
            fixed (uint* first = pixels)
                show((int)cursor.Shape, first, cursor.Width, cursor.Height, cursor.HotspotX, cursor.HotspotY);
        }

        public static void SetMessageSink(IntPtr sink) => Volatile.Write(ref _messageSink, sink);

        public static unsafe int ShowMessageBox(string caption, string text, string buttons, ReadOnlySpan<int> ids, int defaultIndex, int escapeId, int icon)
        {
            IntPtr sink = Volatile.Read(ref _messageSink);
            if (sink == IntPtr.Zero || ids.IsEmpty)
                return 0;

            fixed (char* captionChars = caption)
            fixed (char* textChars = text)
            fixed (char* buttonChars = buttons)
            fixed (int* idValues = ids)
            {
                return ((delegate* unmanaged<char*, int, char*, int, char*, int, int*, int, int, int, int, int>)sink)(
                    captionChars, caption.Length, textChars, text.Length, buttonChars, buttons.Length, idValues, ids.Length, defaultIndex, escapeId, icon);
            }
        }

        public static void SetLayerSinks(IntPtr create, IntPtr apply, IntPtr release)
        {
            Volatile.Write(ref _layerCreate, create);
            Volatile.Write(ref _layerApply, apply);
            Volatile.Write(ref _layerRelease, release);
        }

        public static bool LayersAvailable => Volatile.Read(ref _layerRelease) != IntPtr.Zero;

        // The caller releases the reference that comes with the returned window.
        public static unsafe IntPtr CreateLayer(out int id)
        {
            id = Interlocked.Increment(ref _nextLayerId);
            IntPtr sink = Volatile.Read(ref _layerCreate);
            return sink == IntPtr.Zero ? IntPtr.Zero : ((delegate* unmanaged<int, IntPtr>)sink)(id);
        }

        public static unsafe void ApplyLayer(int id, int x, int y, int width, int height, int z, bool shown, float alpha)
        {
            IntPtr sink = Volatile.Read(ref _layerApply);
            if (sink != IntPtr.Zero)
                ((delegate* unmanaged<int, int, int, int, int, int, int, float, void>)sink)(id, x, y, width, height, z, shown ? 1 : 0, alpha);
        }

        public static unsafe void ReleaseLayer(int id)
        {
            IntPtr sink = Volatile.Read(ref _layerRelease);
            if (sink != IntPtr.Zero)
                ((delegate* unmanaged<int, void>)sink)(id);
        }

        public static volatile bool KeepsWindowSizes;

        public static bool TopLevelMode
        {
            get => _topLevelMode;
            set => _topLevelMode = value;
        }

        public static bool SetSurface(IntPtr window, int width, int height, int densityDpi)
        {
            IntPtr previous;
            bool dpiChanged;

            lock (SurfaceSync)
            {
                previous = _nativeWindow;
                if (previous == window && window != IntPtr.Zero)
                    return StoreMetrics(window, width, height, densityDpi);

                if (window != IntPtr.Zero)
                    AndroidNative.NativeWindowAcquire(window);

                _nativeWindow = window;
                dpiChanged = StoreMetrics(window, width, height, densityDpi);
            }

            if (previous != IntPtr.Zero)
                AndroidNative.NativeWindowRelease(previous);

            if (window != IntPtr.Zero)
            {
                _surfaceSeen = true;
                SurfaceReady.Set();
            }
            else
            {
                SurfaceReady.Reset();
            }

            return dpiChanged;
        }

        // Later surfaces come and go as the activity leaves the front, and a guest behind another one
        // still creates windows.
        public static bool WaitForSurface()
        {
            return _surfaceSeen || SurfaceReady.Wait(SurfaceWaitMilliseconds);
        }

        /// <summary>Keeps the calling thread off the slowest CPU cluster for the rest of its life.</summary>
        public static unsafe void PinToPerformanceCores()
        {
            ulong mask = CoreGroups.Masks.Fast;
            if (mask == 0)
                return;

            _ = Environment.ProcessorCount;

            if (AndroidNative.SchedSetAffinity(0, sizeof(ulong), &mask) != 0)
                AndroidLog.Write(AndroidNative.LogWarn, $"[brovan] sched_setaffinity(0x{mask:X}) failed with errno {Marshal.GetLastPInvokeError()}.");
            else
                AndroidLog.Write(AndroidNative.LogInfo, $"[brovan] Guest pinned to CPU mask 0x{mask:X}.");
        }

        // In a class of its own, because code of every host reads IsActive.
        private static class CoreGroups
        {
            internal static readonly (ulong Fast, ulong Small) Masks = FindCoreGroups();
        }

        internal static bool HasTwoCoreGroups => CoreGroups.Masks.Fast != 0 && CoreGroups.Masks.Small != 0;

        // Android can leave a process only some of the fast cores. It gets all that Android allows then, not just those few.
        internal static unsafe void PlaceProcess(bool onSmallCores, ref bool placedOnSmallCores)
        {
            ulong mask = 0;
            if (AndroidNative.SchedGetAffinity(0, sizeof(ulong), &mask) != 0)
                return;

            (ulong fast, ulong small) = CoreGroups.Masks;
            if (onSmallCores)
            {
                if ((mask & ~small) != 0)
                    PlaceThreads(small);
            }
            else if ((mask & fast) == fast)
            {
                if (mask != fast)
                    PlaceThreads(fast);
            }
            else if (placedOnSmallCores || (mask & ~fast) == 0)
            {
                PlaceThreads(fast | small);
            }

            placedOnSmallCores = onSmallCores;
        }

        // A thread takes the mask of the one that starts it, so the list is read until it has nothing new.
        private static unsafe void PlaceThreads(ulong mask)
        {
            HashSet<int> seen = new HashSet<int>();
            bool found = true;
            while (found)
            {
                found = false;
                foreach (string path in Directory.EnumerateDirectories("/proc/self/task"))
                {
                    if (!int.TryParse(Path.GetFileName(path.AsSpan()), out int thread) || !seen.Add(thread))
                        continue;

                    found = true;
                    AndroidNative.SchedSetAffinity(thread, sizeof(ulong), &mask);
                }
            }
        }

        private static (ulong Fast, ulong Small) FindCoreGroups()
        {
            (ulong Fast, ulong Small) groups = CoreGroupsBy("cpu_capacity");
            return groups.Fast != 0 ? groups : CoreGroupsBy("cpufreq/cpuinfo_max_freq");
        }

        private static (ulong Fast, ulong Small) CoreGroupsBy(string attribute)
        {
            Span<long> ranks = stackalloc long[MaximumCores];
            long slowest = long.MaxValue;
            long fastest = 0;

            for (int cpu = 0; cpu < MaximumCores; cpu++)
            {
                long rank = ReadRank($"/sys/devices/system/cpu/cpu{cpu}/{attribute}");
                ranks[cpu] = rank;
                if (rank <= 0)
                    continue;

                if (rank < slowest)
                    slowest = rank;

                if (rank > fastest)
                    fastest = rank;
            }

            if (slowest >= fastest)
                return default;

            ulong fast = 0;
            ulong small = 0;
            for (int cpu = 0; cpu < MaximumCores; cpu++)
            {
                if (ranks[cpu] > slowest)
                    fast |= 1UL << cpu;
                else if (ranks[cpu] > 0)
                    small |= 1UL << cpu;
            }

            return (fast, small);
        }

        private static long ReadRank(string path)
        {
            try
            {
                if (!File.Exists(path))
                    return 0;

                return long.TryParse(File.ReadAllText(path).AsSpan().Trim(), out long value) ? value : 0;
            }
            catch (IOException)
            {
                return 0;
            }
            catch (UnauthorizedAccessException)
            {
                return 0;
            }
        }

        private static bool StoreMetrics(IntPtr window, int width, int height, int densityDpi)
        {
            if (width <= 0 && window != IntPtr.Zero)
                width = AndroidNative.NativeWindowGetWidth(window);

            if (height <= 0 && window != IntPtr.Zero)
                height = AndroidNative.NativeWindowGetHeight(window);

            Volatile.Write(ref _width, width > 0 ? width : 0);
            Volatile.Write(ref _height, height > 0 ? height : 0);

            if (densityDpi <= 0)
                return false;

            int previous = _densityDpi;
            Volatile.Write(ref _densityDpi, densityDpi);
            return previous > 0 && previous != densityDpi;
        }
    }
}
