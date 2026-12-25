using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIShareObjects : IWinSyscall
    {
        // The checks follow DxgkShareObjectsInternal, CreateSharedResourceNtObject and CreateSharedSyncNtObject.
        private const uint MaxObjects = 3;
        private const uint KeyedMutexObjects = 3;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Count = (uint)Instance.WinHelper.GetArg(0);
            ulong ObjectsPtr = Instance.WinHelper.GetArg(1);
            ulong AttributesPtr = Instance.WinHelper.GetArg(2);
            AccessMask DesiredAccess = (AccessMask)(uint)Instance.WinHelper.GetArg(3);
            ulong SharedHandlePtr = Instance.WinHelper.GetArg(4);

            if (Count - 1 >= MaxObjects)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Handles = stackalloc byte[(int)MaxObjects * sizeof(uint)];
            Handles = Handles.Slice(0, (int)Count * sizeof(uint));
            if (!Instance.ReadMemory(ObjectsPtr, Handles))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT refuses null attributes for every object. The guest's D3D11 gives none for the sync object of a texture that it opened,
            // which here stands for a host semaphore, and it cannot go on without that handle.
            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            uint First = BinaryPrimitives.ReadUInt32LittleEndian(Handles);
            if (First == 0 || (AttributesPtr == 0 && (Count != 1 || !Process.TryGet(First, out DxgkOpenedSyncObject _))))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Attributes = 0;
            if (AttributesPtr != 0)
            {
                NTSTATUS NameStatus = Instance.WinHelper.ReadCreateObjectName(AttributesPtr, out string Name, out Attributes);
                if (NameStatus != NTSTATUS.STATUS_SUCCESS)
                    return NameStatus;

                if (Name != null)
                    return Instance.WinUnimplemented;
            }

            DxgkNtObject Shared;
            if (Process.TryGet(First, out DxgkResource Resource))
            {
                DxgkKeyedMutexHandle Mutex = null;
                DxgkOpenedSyncObject Sync = null;
                if (Count != 1 && (Count != KeyedMutexObjects
                    || !Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Handles.Slice(sizeof(uint))), out Mutex) || !Mutex.Mutex.NtSecuritySharing
                    || !Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Handles.Slice(2 * sizeof(uint))), out Sync) || !Sync.Shared.NtSecuritySharing))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (!Resource.Shared || !Resource.NtSecuritySharing || Resource.SharedFrom == null)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Shared = new DxgkSharedAllocation(Resource.SharedFrom, Mutex?.Mutex, Sync?.Shared);
                DesiredAccess = DxgkSharedResource.MapAccess((uint)DesiredAccess);
            }
            else if (Process.TryGet(First, out DxgkFence Fence) && Count == 1 && Fence.NtSecuritySharing)
            {
                Shared = new DxgkSharedSyncObject { Fence = Fence, NtSecuritySharing = true };
                DesiredAccess = DxgkSharedSyncObject.MapAccess((uint)DesiredAccess);
            }
            else if (Process.TryGet(First, out DxgkOpenedSyncObject Opened) && Count == 1 && Opened.Shared.NtSecuritySharing)
            {
                return Opened.Shared.InsertHandle(Instance, DxgkSharedSyncObject.MapAccess((uint)DesiredAccess), SharedHandlePtr, WinSysHelper.NewHandleFlagsOf(Attributes));
            }
            else
            {
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            return Shared.Insert(Instance, DesiredAccess, SharedHandlePtr, WinSysHelper.NewHandleFlagsOf(Attributes));
        }
    }
}
