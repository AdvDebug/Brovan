using System;
using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTrackMouseEvent : IWinSyscall
    {
        private const uint KnownFlags = MouseTrack.TME_HOVER | MouseTrack.TME_LEAVE | MouseTrack.TME_NONCLIENT | MouseTrack.TME_QUERY | MouseTrack.TME_CANCEL;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong EventPtr = Instance.WinHelper.GetArg(0);
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            int WindowOffset = 8;
            int TimeOffset = WindowOffset + (int)PointerSize;

            // TRACKMOUSEEVENT ends on the alignment of its window handle.
            Span<byte> Event = stackalloc byte[PointerSize == 8 ? 24 : 16];
            if (!Instance.ReadMemory(EventPtr, Event))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Event) != (uint)Event.Length)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Event.Slice(4));
            if ((Flags & ~KnownFlags) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            if ((Flags & MouseTrack.TME_QUERY) != 0)
            {
                Win32kHelper.QueryMouseTrack(Instance, out Flags, out ulong Tracked, out uint TrackedTime);
                Event.Slice(4).Clear();
                BinaryPrimitives.WriteUInt32LittleEndian(Event.Slice(4), Flags);
                WinSysHelper.WritePointerField(Event.Slice(WindowOffset), 0, PointerSize, Tracked);
                BinaryPrimitives.WriteUInt32LittleEndian(Event.Slice(TimeOffset), TrackedTime);
                if (!Instance.WriteMemory(EventPtr, Event))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                Instance.SetBooleanSyscallReturn(true);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Hwnd = WinSysHelper.ReadPointerField(Event.Slice(WindowOffset), 0, PointerSize);
            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Win32kHelper.TrackMouse(Instance, Hwnd, Flags, BinaryPrimitives.ReadUInt32LittleEndian(Event.Slice(TimeOffset)));
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
