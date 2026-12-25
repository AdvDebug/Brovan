using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: the surface belongs to the top level. Classes 1 to 3 are not implemented and fail as for a window without one.
    internal class NtUserHwndQueryRedirectionInfo : IWinSyscall
    {
        private const int ClassCount = 5;
        private const int ClassLast = 3;
        private const int ClassDxSharedSurface = 0;

        // The class 0 buffer: 64-bit fields on both architectures.
        private const int InfoSize = 32;
        private const int OffsetFormat = 0;
        private const int OffsetFlags = 4;
        private const int OffsetUpdateId = 8;
        private const int OffsetLuid = 16;
        private const int OffsetHandle = 24;

        // NT: the one flag a caller may pass. It asks for the surface on the adapter at OffsetLuid.
        private const uint FlagSameAdapter = 4;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int Class = (int)(uint)Instance.WinHelper.GetArg(1);
            ulong InfoPtr = Instance.WinHelper.GetArg(2);
            ulong SizePtr = Instance.WinHelper.GetArg(3);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Class >= ClassCount)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_INFO_CLASS);

            WinWindow TopLevel = Win32kHelper.GetTopLevelWindow(Instance, Window);
            if (TopLevel is not { Foreign: null } || !Win32kHelper.IsRedirected(TopLevel))
                return Fail(Instance, NTSTATUS.STATUS_INVALID_PARAMETER);

            Span<byte> Size = stackalloc byte[sizeof(uint)];
            if (!Instance.ReadMemory(SizePtr, Size))
                return Fail(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION);

            // NT: the first check is signed, this one refuses a negative class too.
            if ((uint)Class > ClassLast)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_INFO_CLASS);

            if (Class != ClassDxSharedSurface)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_PARAMETER);

            if (InfoPtr == 0)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_PARAMETER);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Size) < InfoSize)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_BUFFER_SIZE);

            Span<byte> Info = stackalloc byte[InfoSize];
            if (!Instance.ReadMemory(InfoPtr, Info))
                return Fail(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION);

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Info.Slice(OffsetFlags));
            if ((Flags & ~FlagSameAdapter) != 0)
                return Fail(Instance, NTSTATUS.STATUS_INVALID_PARAMETER);

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Win32kHelper.HasRedirectionBitmap(TopLevel) || !Process.HasRedirectionLayouts(Instance))
                return Fail(Instance, NTSTATUS.STATUS_GRAPHICS_PRESENT_REDIRECTION_DISABLED);

            // NT asks the caller to try again until it moved the surface. Brovan's surface stays on Basic Render.
            DxgkAdapter Adapter = Win32kDxgk.BasicRender;
            if ((Flags & FlagSameAdapter) != 0 && BinaryPrimitives.ReadUInt64LittleEndian(Info.Slice(OffsetLuid)) != Adapter.Luid)
                return Fail(Instance, NTSTATUS.STATUS_GRAPHICS_TRY_AGAIN_LATER);

            DxgkRedirectionSurface Surface = TopLevel.RedirectionSurface;
            if (Surface == null || Surface.Width != TopLevel.Width || Surface.Height != TopLevel.Height)
            {
                NTSTATUS Status = DxgkRedirectionSurface.TryCreate(Instance, Process, TopLevel.Width, TopLevel.Height, out Surface);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Fail(Instance, Status);

                ReferencedNtObject.Hold(Instance, ref TopLevel.RedirectionSurface, Surface);
                Surface.Unreference(Instance);
            }

            Info.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Info.Slice(OffsetFormat), DxgkRedirectionSurface.Format);
            BinaryPrimitives.WriteUInt64LittleEndian(Info.Slice(OffsetUpdateId), Surface.UpdateId);
            BinaryPrimitives.WriteUInt64LittleEndian(Info.Slice(OffsetLuid), Adapter.Luid);
            BinaryPrimitives.WriteUInt64LittleEndian(Info.Slice(OffsetHandle), Surface.GlobalHandle);
            BinaryPrimitives.WriteUInt32LittleEndian(Size, InfoSize);
            if (!Instance.WriteMemory(InfoPtr, Info) || !Instance.WriteMemory(SizePtr, Size))
                return Fail(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION);

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Fail(BinaryEmulator Instance, NTSTATUS Status)
        {
            Win32kHelper.SetLastStatus(Instance, Status, SetError: true);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
