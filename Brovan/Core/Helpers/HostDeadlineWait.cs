using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Core.Helpers
{
    internal sealed unsafe class HostDeadlineWait : IDisposable
    {
        private const uint HighResolution = 2;
        private const uint ModifyState = 2;
        private const uint Synchronize = 0x100000;

        private sealed class TimerHandle : WaitHandle
        {
            internal TimerHandle(SafeWaitHandle Timer) => SafeWaitHandle = Timer;
        }

        [DllImport("kernel32", ExactSpelling = true, SetLastError = true)]
        private static extern SafeWaitHandle CreateWaitableTimerExW(nint Attributes, nint Name, uint Flags, uint Access);

        [DllImport("kernel32", ExactSpelling = true, SetLastError = true)]
        private static extern int SetWaitableTimer(SafeWaitHandle Timer, in long Due, int Period, nint Callback, nint Argument, int Resume);

        private readonly TimerHandle? Timer;
        private readonly WaitHandle[]? Handles;
        private int Waiting;
        private bool Unavailable;

        internal HostDeadlineWait()
        {
            if (!GeneralHelper.IsWindows)
            {
                Unavailable = !CrossProcessWake.IsSupported;
                return;
            }

            SafeWaitHandle Handle = CreateWaitableTimerExW(0, 0, HighResolution, Synchronize | ModifyState);
            if (Handle.IsInvalid)
            {
                Disable($"CreateWaitableTimerExW failed with {Marshal.GetLastPInvokeError()}");
                Handle.Dispose();
                return;
            }

            Timer = new TimerHandle(Handle);
            Handles = [Timer, Timer];
        }

        private void Disable(string? Error)
        {
            Unavailable = true;
            Utils.LogError($"[Deadline] {Error}. Using the scheduler event.");
        }

        internal bool Wait(ManualResetEventSlim Gate, long Left, int LimitMs)
        {
            if (Left <= 0)
                return false;
            if (Unavailable || Left >= LimitMs * TimeSpan.TicksPerMillisecond)
                return Gate.Wait(LimitMs);

            if (Timer != null)
            {
                long Due = -Left;
                Handles![0] = Gate.WaitHandle;
                if (SetWaitableTimer(Timer.SafeWaitHandle, in Due, 0, 0, 0, 0) != 0)
                    return WaitHandle.WaitAny(Handles, LimitMs) == 0;

                Disable($"SetWaitableTimer failed with {Marshal.GetLastPInvokeError()}");
                return Gate.Wait(LimitMs);
            }

            // A producer sets the gate before it clears the word. FUTEX_WAIT tests the word again under the kernel lock.
            fixed (int* Word = &Waiting)
            {
                Interlocked.Exchange(ref Waiting, 1);
                if (!Gate.IsSet)
                {
                    long Ticks = Left * Stopwatch.Frequency / TimeSpan.TicksPerSecond;
                    CrossProcessWakeResult Result = CrossProcessWake.WaitForWord((uint*)Word, 1, Ticks, out string? Error);
                    Volatile.Write(ref Waiting, 0);
                    if (Result != CrossProcessWakeResult.Failed)
                        return Result == CrossProcessWakeResult.Woken;

                    Disable(Error);
                    return Gate.Wait(LimitMs);
                }

                Volatile.Write(ref Waiting, 0);
                return true;
            }
        }

        internal void Interrupt()
        {
            if (!GeneralHelper.IsWindows && Interlocked.Exchange(ref Waiting, 0) != 0)
            {
                fixed (int* Word = &Waiting)
                    if (!CrossProcessWake.WakeWord((uint*)Word, out string? Error))
                        Utils.LogError($"[Deadline] {Error}");
            }
        }

        public void Dispose() => Timer?.Dispose();
    }
}
