using static Brovan.Core.Helpers.BinaryHelpers;
using Brovan.Core.Emulation.OS.Windows.RPC.Ports;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcConnectPort : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong PortHandlePtr = Instance.WinHelper.GetArg(0);
            ulong PortNamePtr = Instance.WinHelper.GetArg(1);

            if (PortHandlePtr == 0 || PortNamePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(PortHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadUnicodeString(PortNamePtr, out string PortName, out NTSTATUS PortNameStatus))
                return PortNameStatus;

            if (string.IsNullOrEmpty(PortName))
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            WinPort Port = FindPort(Instance, PortName);
            if (Port == null)
            {
                Port = new WinPort
                {
                    Name = PortName,
                    Handler = CsrssPortHandler.Handle,
                    Fallback = true,
                };
                Instance.WinHelper.WinPorts.Add(Port);
            }

            return Connect(Instance, PortHandlePtr, Port);
        }

        internal static WinPort FindPort(BinaryEmulator Instance, string PortName)
        {
            WinPort Port = NtConnectPort.FindPortForOpen(Instance, PortName);
            return Port == null || Port.Fallback ? AlpcMessaging.FindSessionPort(Instance, PortName) ?? Port : Port;
        }

        // NtAlpcConnectPort and NtAlpcConnectPortEx share the arguments in slots 2, 3, 4, 6, 7, 8 and 10.
        internal static NTSTATUS Connect(BinaryEmulator Instance, ulong PortHandlePtr, WinPort Port)
        {
            NTSTATUS FlagsStatus = Instance.WinHelper.ReadNewHandleFlags(Instance.WinHelper.GetArg(2), out ObjectHandleFlags Flags);
            if (FlagsStatus != NTSTATUS.STATUS_SUCCESS)
                return FlagsStatus;

            if (Port.IsServer || Port.IsRemote)
                return AlpcMessaging.ConnectGuest(Instance, Port, PortHandlePtr, Flags, Instance.WinHelper.GetArg(3), (uint)Instance.WinHelper.GetArg(4), Instance.WinHelper.GetArg(6), Instance.WinHelper.GetArg(7), Instance.WinHelper.GetArg(8), Instance.WinHelper.GetArg(10));

            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Port, AccessMask.StandardRightsAll, Flags);

            if (!Instance.WinHelper.WritePointer(PortHandlePtr, Handle.Handle))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT: a connect without ALPC_MSGFLG_SYNC_REQUEST returns at once, and the connection reply arrives as a message.
            if (CsrssPortHandler.QueuesAnswers(Port) && ((uint)Instance.WinHelper.GetArg(4) & AlpcMessaging.SyncRequestFlag) == 0
                && Instance.WinHelper.HandleManager.TryGetHandle(Handle.Handle, out ulong HandleKey, out _))
                AlpcMessaging.QueueHandlerConnectReply(Instance, Port, HandleKey);

            // Ensure the SharedSection is initialised so callers that read
            // PEB->ReadOnlySharedMemoryBase immediately after connecting succeed.
            WinSection SharedSection = NtMapViewOfSection.FindSharedSection(Instance);
            if (SharedSection != null)
                NtMapViewOfSection.EnsureSharedSectionInitialized(Instance, SharedSection);

            if ((Instance.Settings.Flags & LogFlags.General) != 0)
                Instance.TriggerEventMessage(
                $"[+] ALPC connect \"{Port.Name}\" Handle=0x{Handle.Handle:X}",
                LogFlags.General);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}