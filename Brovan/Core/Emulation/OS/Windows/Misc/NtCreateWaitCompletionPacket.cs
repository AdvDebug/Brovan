using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateWaitCompletionPacket : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong WaitCompletionPacketHandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);

            if (WaitCompletionPacketHandlePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(WaitCompletionPacketHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS FlagsStatus = Instance.WinHelper.ReadNewHandleFlags(ObjectAttributesPtr, out ObjectHandleFlags HandleFlags);
            if (FlagsStatus != NTSTATUS.STATUS_SUCCESS)
                return FlagsStatus;

            WinWaitCompletionPacket Packet = new WinWaitCompletionPacket
            {
                Name = Instance.WinHelper.GenerateAnonymousObjectName("WaitCompletionPacket_")
            };

            WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(Packet, DesiredAccess, HandleFlags);

            return Instance.WinHelper.PublishNewHandle(WaitCompletionPacketHandlePtr, Handle.Handle);
        }
    }
}
