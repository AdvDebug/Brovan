namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// A window as every guest process of the session can name it, or a thread with no window when Hwnd is 0.
    /// </summary>
    internal readonly unsafe record struct SessionWindow(ulong Holder, ulong Epoch, int Slot, uint ProcessId, uint ThreadId, uint Hwnd)
    {
        internal const int Bytes = 32;

        internal static SessionWindow Of(BinaryEmulator Instance, uint ThreadId, ulong Hwnd)
            => new SessionWindow(GuestSession.OwnHolder, GuestSession.OwnIncarnation.Epoch, GuestSession.OwnSlot, Instance.WinHelper.PID, ThreadId, (uint)Hwnd);

        internal static SessionWindow Of(BinaryEmulator Instance, WinWindow Window) => Of(Instance, Window.OwnerThreadId, Window.Hwnd);

        // A window of another process is not asked, so it can be gone.
        internal static bool TryResolve(BinaryEmulator Instance, ulong Hwnd, out SessionWindow Window)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) is { } Own)
            {
                Window = Of(Instance, Own);
                return true;
            }

            bool Found = GuestSession.TryFindHandleBlockOwner(UserHandles.BlockOf(Hwnd), out MemberIncarnation Owner, out uint ProcessId)
                && Owner != GuestSession.OwnIncarnation;
            Window = Found ? new SessionWindow(Owner.Holder, Owner.Epoch, Owner.Slot, ProcessId, 0, (uint)Hwnd) : default;
            return Found;
        }

        internal bool IsNone => Holder == 0;

        internal bool IsOwn => Holder == GuestSession.OwnHolder;

        internal bool IsGone => !IsNone && !IsOwn && !GuestSession.IsHolderAliveCached(Holder);

        internal MemberIncarnation Member => new MemberIncarnation(Slot, Holder, Epoch);

        internal static SessionWindow Read(byte* From)
            => new SessionWindow(*(ulong*)From, *(ulong*)(From + 8), *(int*)(From + 16), *(uint*)(From + 20), *(uint*)(From + 24), *(uint*)(From + 28));

        internal void Write(byte* To)
        {
            *(ulong*)To = Holder;
            *(ulong*)(To + 8) = Epoch;
            *(int*)(To + 16) = Slot;
            *(uint*)(To + 20) = ProcessId;
            *(uint*)(To + 24) = ThreadId;
            *(uint*)(To + 28) = Hwnd;
        }
    }
}
