using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateKeyedEvent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong HandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);
            uint Flags = (uint)Instance.WinHelper.GetArg(3);

            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER_4;

            if (!Instance.IsMemoryRangeMapped(HandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReadCreateObjectName(ObjectAttributesPtr, out string Name, out uint Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinKeyedEvent Event, out Status))
                return Status;

            if (Event == null)
            {
                bool Named = !string.IsNullOrEmpty(Name);
                Event = new WinKeyedEvent { Name = Named ? Name : Instance.WinHelper.GenerateAnonymousObjectName("KeyedEvent_"), IsNamed = Named };
                if (Named)
                    Instance.WinHelper.AddNamedObject(Event);
            }

            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Event, DesiredAccess, WinSysHelper.NewHandleFlagsOf(Attributes));
            return Instance.WinHelper.PublishNewHandle(HandlePtr, Handle.Handle, Status);
        }
    }

    public sealed class WinKeyedEvent : IHandleObject
    {
        private const AccessMask WaitAccess = (AccessMask)0x1;
        private const AccessMask WakeAccess = (AccessMask)0x2;
        private const uint SynchronizationEvent = 1;

        private readonly record struct ParkedCall(ulong Key, bool Releases, EmulatedThread Thread, WinEvent Gate);

        // In the order of arrival. A call that ended by its timeout, an APC or the end of its thread is dropped by the next one.
        private readonly List<ParkedCall> Parked = new();

        internal string Name;
        internal bool IsNamed;

        public string ObjectId => Name;

        public HandleType ObjectType => HandleType.KeyedEventHandle;

        internal static NTSTATUS Meet(BinaryEmulator Instance, bool Releases)
        {
            EmulatedThread Thread = Instance.CurrentThread;
            if (Thread == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (Thread.WaitActive)
                return Instance.ContinueObjectWait(Thread, State);

            ulong Handle = Instance.WinHelper.GetArg(0);
            ulong Key = Instance.WinHelper.GetArg(1);
            bool Alertable = (byte)Instance.WinHelper.GetArg(2) != 0;
            if ((Key & 1) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER_1;

            if (!Instance.WinHelper.TryReadTimeout(Instance.WinHelper.GetArg(3), out long? Timeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            WinKeyedEvent Event = Instance.WinHelper.SystemKeyedEvent;
            if (Handle != 0)
            {
                NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(Handle, Releases ? WakeAccess : WaitAccess, out Event);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            return Event.Meet(Instance, Thread, State, Key, Releases, Alertable, Timeout);
        }

        private NTSTATUS Meet(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State, ulong Key, bool Releases, bool Alertable, long? Timeout)
        {
            // The other call must not time out between the look and the wake.
            using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
            for (int Index = 0; Index < Parked.Count;)
            {
                ParkedCall Other = Parked[Index];
                bool Ended = !BinaryEmulator.HasOpenWait(Other.Thread, Other.Gate);
                if (!Ended && (Other.Key != Key || Other.Releases == Releases))
                {
                    Index++;
                    continue;
                }

                Parked.RemoveAt(Index);
                if (Ended)
                    continue;

                Other.Gate.SetState(true);
                if (Instance.WakeWaitersForObject(Other.Gate))
                    Instance.LimitSliceAfterWake();
                return NTSTATUS.STATUS_SUCCESS;
            }

            WinEvent Gate = new() { Name = Name, EventType = SynchronizationEvent };
            Instance.WinHelper.HandleManager.Wire(Gate);
            State.ClearWaitObjects();
            Instance.AddWaitObject(State, Gate);
            NTSTATUS Status = Instance.WaitForObjects(Thread, State, WaitAll: true, Alertable, Timeout);
            if (Status == NTSTATUS.STATUS_PENDING)
                Parked.Add(new ParkedCall(Key, Releases, Thread, Gate));

            return Status;
        }
    }
}
