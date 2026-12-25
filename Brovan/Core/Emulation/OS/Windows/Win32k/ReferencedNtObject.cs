namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal abstract class ReferencedNtObject : IHandleObject
    {
        internal string Name;
        private int References;
        private bool HandlesClosed;
        private bool Released;

        public string ObjectId => Name;

        public abstract HandleType ObjectType { get; }

        internal abstract string TypeName { get; }

        internal NTSTATUS Insert(BinaryEmulator Instance, AccessMask Access, ulong HandlePtr, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            Name = $"{TypeName}_{Instance.WinHelper.GenerateAnonymousObjectId()}";
            Register(Instance);
            return Instance.WinHelper.PublishNewHandle(HandlePtr, Instance.WinHelper.OpenObjectHandle(this, Access, Flags).Handle);
        }

        // An object no handle names: the creator holds its one reference, and the last Unreference releases it.
        internal void InsertHeld(BinaryEmulator Instance)
        {
            Register(Instance);
            HandlesClosed = true;
            References = 1;
        }

        // NT ObOpenObjectByPointer gives a referenced object an independent handle lifetime.
        internal ulong OpenHandle(BinaryEmulator Instance, AccessMask Access)
        {
            if (Released)
                return 0;

            Name ??= $"{TypeName}_{Instance.WinHelper.GenerateAnonymousObjectId()}";
            HandlesClosed = false;
            return Instance.WinHelper.OpenObjectHandle(this, Access).Handle;
        }

        // The same for a handle that a system call gives out.
        internal NTSTATUS InsertHandle(BinaryEmulator Instance, AccessMask Access, ulong HandlePtr, ObjectHandleFlags Flags)
        {
            if (Released)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Name ??= $"{TypeName}_{Instance.WinHelper.GenerateAnonymousObjectId()}";
            HandlesClosed = false;
            return Instance.WinHelper.PublishNewHandle(HandlePtr, Instance.WinHelper.OpenObjectHandle(this, Access, Flags).Handle);
        }

        internal bool IsReleased => Released;

        internal void Reference() => References++;

        internal static void Hold<T>(BinaryEmulator Instance, ref T Slot, T Value) where T : ReferencedNtObject
        {
            T Old = Slot;
            if (Old == Value)
                return;

            Value?.Reference();
            Slot = Value;
            Old?.Unreference(Instance);
        }

        internal void Unreference(BinaryEmulator Instance)
        {
            References--;
            ReleaseIfUnused(Instance);
        }

        internal void CloseLastHandle(BinaryEmulator Instance)
        {
            HandlesClosed = true;
            ReleaseIfUnused(Instance);
        }

        private void ReleaseIfUnused(BinaryEmulator Instance)
        {
            if (HandlesClosed && References == 0)
                Release(Instance);
        }

        internal void Release(BinaryEmulator Instance)
        {
            if (Released)
                return;

            Released = true;
            Forget(Instance);
            OnRelease(Instance);
        }

        protected abstract void Register(BinaryEmulator Instance);

        protected abstract void Forget(BinaryEmulator Instance);

        protected abstract void OnRelease(BinaryEmulator Instance);
    }
}
