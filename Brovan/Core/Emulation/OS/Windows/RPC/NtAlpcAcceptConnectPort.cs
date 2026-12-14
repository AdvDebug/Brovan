namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcAcceptConnectPort : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong PortHandlePtr = Instance.WinHelper.GetArg(0);
            ulong ConnectionPortHandle = Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);
            ulong PortAttributesPtr = Instance.WinHelper.GetArg(4);
            ulong PortContext = Instance.WinHelper.GetArg(5);
            ulong ConnectionRequestPtr = Instance.WinHelper.GetArg(6);
            bool AcceptConnection = (byte)Instance.WinHelper.GetArg(8) != 0;

            WinPort ConnectionPort = Instance.WinHelper.HandleManager.GetObjectByHandle<WinPort>(ConnectionPortHandle);
            if (ConnectionPort == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (!ConnectionPort.IsServer)
                return NTSTATUS.STATUS_INVALID_PORT_HANDLE;

            // NT reads the object attributes only to create the port of an accepted connection.
            ObjectHandleFlags HandleFlags = ObjectHandleFlags.None;
            if (AcceptConnection)
            {
                NTSTATUS FlagsStatus = Instance.WinHelper.ReadNewHandleFlags(Instance.WinHelper.GetArg(3), out HandleFlags);
                if (FlagsStatus != NTSTATUS.STATUS_SUCCESS)
                    return FlagsStatus;
            }

            return AlpcMessaging.Accept(Instance, ConnectionPort, PortHandlePtr, HandleFlags, Flags, PortAttributesPtr, PortContext, ConnectionRequestPtr, AcceptConnection);
        }
    }
}
