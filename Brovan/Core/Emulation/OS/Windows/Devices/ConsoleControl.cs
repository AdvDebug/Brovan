using Brovan.Core.Emulation.Guests;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // winsrvext (CreateCtrlThread), in the process that the event is for.
    internal sealed class ConsoleControl
    {
        private const uint CloseEvent = 2;
        private const int HandlerPriorityIncrement = 2;

        // The default of SPI_GETHUNGAPPTIMEOUT.
        private const int HungMilliseconds = 5000;

        private readonly uint Event;
        private readonly EmulatedThread Handler;
        private readonly long DueAt;
        private bool EndsProcess;

        private ConsoleControl(uint Event, EmulatedThread Handler)
        {
            this.Event = Event;
            this.Handler = Handler;
            DueAt = HostWorkDelay.FineClock + HungMilliseconds;
        }

        // The process can end with the handler, and the server waits for it.
        internal static bool IsAwaited(uint Event) => Event >= CloseEvent;

        // Null for an event that is not awaited.
        internal static ConsoleControl Begin(BinaryEmulator Instance, uint Event)
        {
            EmulatedThread Handler = StartHandler(Instance, Event);
            return IsAwaited(Event) ? new ConsoleControl(Event, Handler) : null;
        }

        private static EmulatedThread StartHandler(BinaryEmulator Instance, uint Event)
        {
            ulong Routine = Instance.WinHelper.ControlRoutine;
            if (Routine == 0 || Instance.WinHelper.OwnProcess.Exiting || Instance.Guest is not WindowsGuest Guest)
                return null;

            EmulatedThread Thread = Guest.CreateEmulatedThread(Instance, Routine, null, Event, null, Instance.WinHelper.BasePriorityOf(HandlerPriorityIncrement), 0, false);
            if (Thread == null)
                return null;

            WinEmulatedThread.GetState(Thread).PriorityIncrement = HandlerPriorityIncrement;
            Instance.WakeSignal.Bump();
            return Thread;
        }

        private bool HandlerEnded => Handler == null || Handler.State == EmulatedThreadState.Terminated;

        internal int DelayMs => EndsProcess ? HostWorkDelay.Quiet : HandlerEnded ? HostWorkDelay.Due : HostWorkDelay.Until(DueAt, HostWorkDelay.FineClock);

        // True when the process goes on.
        internal bool TrySettle(BinaryEmulator Instance)
        {
            // CtrlRoutine returns the event when a handler of the program took it.
            if (Handler != null && HandlerEnded && (uint)Handler.ExitCode != Event)
                return true;

            EndsProcess = true;
            WinProcess Own = Instance.WinHelper.OwnProcess;
            WindowsGuest.BeginExit(Instance, Own.Exiting ? Own.ExitStatus : (uint)NTSTATUS.STATUS_CONTROL_C_EXIT);
            return false;
        }
    }
}
