using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetMenuBarInfo : IWinSyscall
    {
        private const int ObjectIdMenu = -3;
        private const int InfoSize64 = 0x30;
        private const int InfoSize32 = 0x20;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int ObjectId = (int)(uint)Instance.WinHelper.GetArg(1);
            int ItemId = (int)(uint)Instance.WinHelper.GetArg(2);
            ulong InfoPtr = Instance.WinHelper.GetArg(3);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            int Size = Is64 ? InfoSize64 : InfoSize32;
            Span<byte> Data = stackalloc byte[InfoSize64];
            Data = Data.Slice(0, Size);
            if ((InfoPtr & 3) != 0 || !Instance.ReadMemory(InfoPtr, Data))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Data) != (uint)Size)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // OBJID_SYSMENU and OBJID_CLIENT need the menu loop's popup state.
            if (ObjectId != ObjectIdMenu || ItemId < 0 || !Win32kMenu.GetBarInfo(Instance, Window, (uint)ItemId, out ulong Menu, out GdiClipRect Rect))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Data.Slice(4).Clear();
            Win32kHelper.WriteGuestRect(Data.Slice(4), Win32kDpi.ConvertRect(Rect, Window.DpiContext, Win32kDpi.GetThreadContext(Instance)));
            if (Is64)
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x18), Menu);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x14), (uint)Menu);

            if (!Instance._emulator.WriteMemory(InfoPtr, Data))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
