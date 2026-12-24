using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryEvent : IWinSyscall
    {
        private const uint EventBasicInformation = 0;
        private const int EventBasicInformationBytes = 8;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong EventHandle = Instance.WinHelper.GetArg(0);
            uint InformationClass = (uint)Instance.WinHelper.GetArg(1);
            ulong InformationPtr = Instance.WinHelper.GetArg(2);
            uint Length = (uint)Instance.WinHelper.GetArg(3);
            ulong ReturnLengthPtr = Instance.WinHelper.GetArg(4);

            if (InformationClass != EventBasicInformation)
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            if (Length != EventBasicInformationBytes)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsMemoryRangeMapped(InformationPtr, Length) || (ReturnLengthPtr != 0 && !Instance.IsMemoryRangeMapped(ReturnLengthPtr, sizeof(uint))))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(EventHandle, AccessMask.EventQueryState, out WinEvent Event);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Event.IsShared)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage("[-] NtQueryEvent cannot ask the state of an event that processes share.", LogFlags.Issues);
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            Span<byte> Information = stackalloc byte[EventBasicInformationBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Information, Event.EventType);
            BinaryPrimitives.WriteInt32LittleEndian(Information.Slice(4), Event.Signaled ? 1 : 0);
            if (!Instance.WriteMemory(InformationPtr, Information) || (ReturnLengthPtr != 0 && !Instance._emulator.WriteMemory(ReturnLengthPtr, Length)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
