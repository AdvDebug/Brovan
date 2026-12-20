using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCancelWaitCompletionPacket : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong WaitCompletionPacketHandle = Instance.WinHelper.GetArg(0);
            bool RemoveSignaledPacket = (byte)Instance.WinHelper.GetArg(1) != 0;

            WinWaitCompletionPacket Packet = Instance.WinHelper.HandleManager.GetObjectByHandle<WinWaitCompletionPacket>(WaitCompletionPacketHandle);
            if (Packet == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            ulong Shared;
            using (Packet.EnterStateScope())
            {
                if (Packet.Associated)
                    Instance.MaterializeSignaledWaitPackets(Packet.Completion);

                Shared = Packet.QueuedCompletion ? 0 : Packet.SharedSequence;
                if (Shared == 0)
                    return Finish(Packet, RemoveSignaledPacket);
            }

            return SharedObjectClient.CancelPacket(Instance, Packet, Shared, RemoveSignaledPacket);
        }

        // The caller holds the packet's state scope.
        internal static NTSTATUS Finish(WinWaitCompletionPacket Packet, bool RemoveSignaledPacket)
        {
            if (!Packet.Associated)
                return NTSTATUS.STATUS_CANCELLED;

            if (Packet.QueuedCompletion)
            {
                if (!RemoveSignaledPacket)
                    return NTSTATUS.STATUS_PENDING;

                Packet.Completion.Remove(Packet.QueuedEntry);
            }

            Packet.Disassociate();
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
