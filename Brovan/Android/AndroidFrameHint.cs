using System;
using System.Runtime.InteropServices;

namespace Brovan.Android
{
    internal static unsafe class AndroidFrameHint
    {
        // CPUCLOCK_SCHED | CPUCLOCK_PERTHREAD_MASK (linux/posix-timers.h).
        private const int ThreadClock = 2 | 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct TimeSpec
        {
            public long Seconds;
            public long Nanoseconds;
        }

        // APerformanceHint is API 33 and the app runs on older versions, where an import of it would fail.
        private static readonly delegate* unmanaged<IntPtr> _getManager;
        private static readonly delegate* unmanaged<IntPtr, int*, nuint, long, IntPtr> _createSession;
        private static readonly delegate* unmanaged<IntPtr, long, int> _reportActualWorkDuration;
        private static readonly delegate* unmanaged<IntPtr, void> _closeSession;

        static AndroidFrameHint()
        {
            if (!NativeLibrary.TryLoad("libandroid.so", out IntPtr library)
                || !NativeLibrary.TryGetExport(library, "APerformanceHint_getManager", out IntPtr getManager)
                || !NativeLibrary.TryGetExport(library, "APerformanceHint_createSession", out IntPtr createSession)
                || !NativeLibrary.TryGetExport(library, "APerformanceHint_reportActualWorkDuration", out IntPtr report)
                || !NativeLibrary.TryGetExport(library, "APerformanceHint_closeSession", out IntPtr closeSession))
                return;

            _getManager = (delegate* unmanaged<IntPtr>)getManager;
            _createSession = (delegate* unmanaged<IntPtr, int*, nuint, long, IntPtr>)createSession;
            _reportActualWorkDuration = (delegate* unmanaged<IntPtr, long, int>)report;
            _closeSession = (delegate* unmanaged<IntPtr, void>)closeSession;
        }

        public static bool IsSupported => _closeSession != null;

        [DllImport("libc", EntryPoint = "gettid")]
        private static extern int GetTid();

        [DllImport("libc", EntryPoint = "clock_gettime")]
        private static extern int ClockGetTime(int clock, TimeSpec* time);

        public static int CurrentThread => GetTid();

        public static long ProcessorTimeNs(int thread)
        {
            TimeSpec time;
            return ClockGetTime(~thread << 3 | ThreadClock, &time) == 0 ? time.Seconds * 1_000_000_000L + time.Nanoseconds : 0;
        }

        public static IntPtr Open(ReadOnlySpan<int> threads, long targetNs)
        {
            IntPtr manager = _getManager();
            if (manager == IntPtr.Zero)
                return IntPtr.Zero;

            fixed (int* first = threads)
                return _createSession(manager, first, (nuint)threads.Length, targetNs);
        }

        public static void Report(IntPtr session, long workNs) => _ = _reportActualWorkDuration(session, workNs);

        public static void Close(IntPtr session) => _closeSession(session);
    }
}
