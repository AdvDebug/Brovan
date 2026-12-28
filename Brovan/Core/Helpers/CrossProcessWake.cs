using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Brovan.Core.Helpers
{
    internal enum CrossProcessWakeResult
    {
        Woken,
        TimedOut,
        Failed,
    }

    // A wake only tells the caller to recheck the shared word.
    internal sealed unsafe class CrossProcessWake : IDisposable
    {
        private const int FutexWait = 0;
        private const int FutexWake = 1;
        private const int Eintr = 4;
        private const int Eagain = 11;
        private const int Etimedout = 110;

        private static readonly long FutexNumber = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => 202,
            Architecture.Arm64 => 98,
            _ => -1,
        };

        private readonly EventWaitHandle? _event;
        private readonly uint* _word;
        private int _disposed;

        private CrossProcessWake(EventWaitHandle? Event, uint* Word)
        {
            _event = Event;
            _word = Word;
        }

        internal static bool IsSupported => GeneralHelper.IsWindows || (GeneralHelper.IsLinux && FutexNumber > 0);

        internal static CrossProcessWake? Create(string Name, uint* Word, out string? Error)
        {
            Error = null;
            if (!IsSupported || ((nint)Word & 3) != 0)
            {
                Error = "not supported on this host";
                return null;
            }

            if (!GeneralHelper.IsWindows)
                return new CrossProcessWake(null, Word);

            try
            {
                return new CrossProcessWake(new EventWaitHandle(false, EventResetMode.AutoReset, Name, out _), Word);
            }
            catch (Exception Failure) when (Failure is IOException or UnauthorizedAccessException or WaitHandleCannotBeOpenedException)
            {
                Error = $"{Name}: {Failure.Message}";
                return null;
            }
        }

        internal static CrossProcessWake? Open(string Name, uint* Word, out bool Gone, out string? Error)
        {
            Gone = false;
            Error = null;
            if (!IsSupported || ((nint)Word & 3) != 0)
            {
                Error = "not supported on this host";
                return null;
            }

            if (!GeneralHelper.IsWindows)
                return new CrossProcessWake(null, Word);

            try
            {
                if (EventWaitHandle.TryOpenExisting(Name, out EventWaitHandle? Existing))
                    return new CrossProcessWake(Existing, Word);

                Gone = true;
                return null;
            }
            catch (Exception Failure) when (Failure is IOException or UnauthorizedAccessException)
            {
                Error = $"{Name}: {Failure.Message}";
                return null;
            }
        }

        // FUTEX_WAIT returns at once if the word differs from Expected.
        internal CrossProcessWakeResult Wait(uint Expected, int Milliseconds, out string? Error)
        {
            Error = null;
            if (Volatile.Read(ref _disposed) != 0)
            {
                Error = "disposed";
                return CrossProcessWakeResult.Failed;
            }

            if (_event != null)
                return _event.WaitOne(Milliseconds) ? CrossProcessWakeResult.Woken : CrossProcessWakeResult.TimedOut;

            return WaitForWord(_word, Expected, Milliseconds * Stopwatch.Frequency / 1000, out Error);
        }

        internal static CrossProcessWakeResult WaitForWord(uint* Word, uint Expected, long Ticks, out string? Error)
        {
            Error = null;
            long End = Stopwatch.GetTimestamp() + Ticks;
            long* Timeout = stackalloc long[2];
            while (true)
            {
                long Left = End - Stopwatch.GetTimestamp();
                if (Left <= 0)
                    return CrossProcessWakeResult.TimedOut;

                Timeout[0] = Left / Stopwatch.Frequency;
                Timeout[1] = Left % Stopwatch.Frequency * 1_000_000_000 / Stopwatch.Frequency;

                long Result = NativeUnixImports.Syscall(FutexNumber, (long)Word, FutexWait, Expected, (long)Timeout, 0, 0);
                if (Result == 0)
                    return CrossProcessWakeResult.Woken;

                int Errno = Marshal.GetLastPInvokeError();
                if (Errno == Eagain)
                    return CrossProcessWakeResult.Woken;
                if (Errno == Etimedout)
                    return CrossProcessWakeResult.TimedOut;
                if (Errno != Eintr)
                {
                    Error = $"futex wait errno {Errno}";
                    return CrossProcessWakeResult.Failed;
                }
            }
        }

        internal bool Wake(out string? Error)
        {
            Error = null;
            if (Volatile.Read(ref _disposed) != 0)
            {
                Error = "disposed";
                return false;
            }

            if (_event != null)
            {
                try
                {
                    return _event.Set();
                }
                catch (Exception Failure) when (Failure is IOException or UnauthorizedAccessException or ObjectDisposedException)
                {
                    Error = Failure.Message;
                    return false;
                }
            }

            return WakeWord(_word, out Error);
        }

        internal static bool WakeWord(uint* Word, out string? Error)
        {
            Error = null;
            if (NativeUnixImports.Syscall(FutexNumber, (long)Word, FutexWake, int.MaxValue, 0, 0, 0) >= 0)
                return true;

            Error = $"futex wake errno {Marshal.GetLastPInvokeError()}";
            return false;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _event?.Dispose();
        }
    }
}
