using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtPulseEvent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong EventHandle = Instance.WinHelper.GetArg(0);
            ulong PreviousStatePtr = Instance.WinHelper.GetArg(1);
            if (PreviousStatePtr != 0 && !Instance.IsMemoryRangeMapped(PreviousStatePtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(EventHandle, AccessMask.EventModifyState, out WinEvent Event);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Event.Shared is SharedEventKey Shared)
                return SharedObjectClient.PulseEvent(Instance, Shared, PreviousStatePtr);

            // A wait that starts on another worker must not see the set.
            bool Previous;
            bool Woke;
            using (Event.EnterStateScope())
            {
                Event.BringToHost();
                Previous = Event.Exchange(true);
                Woke = Instance.WakeWaitersForObject(Event);
                Event.Exchange(false);
            }

            if (Woke)
                Instance.LimitSliceAfterWake();

            if (PreviousStatePtr != 0)
                Instance._emulator.WriteMemory(PreviousStatePtr, Previous ? 1u : 0u);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
