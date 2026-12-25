using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetScrollBarInfo : IWinSyscall
    {
        private const int ObjectIdClient = -4;
        private const int ObjectIdVertical = -5;
        private const int ObjectIdHorizontal = -6;
        private const int InfoSize = 60;
        private const int RectOffset = 0x04;
        private const int ButtonOffset = 0x14;
        private const int ThumbTopOffset = 0x18;
        private const int ThumbBottomOffset = 0x1C;
        private const int StateOffset = 0x24;
        private const int StateCount = 6;

        private const uint StateUnavailable = 0x1;
        private const uint StatePressed = 0x8;
        private const uint StateInvisible = 0x8000;
        private const uint StateOffscreen = 0x10000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int ObjectId = (int)(uint)Instance.WinHelper.GetArg(1);
            ulong InfoPtr = Instance.WinHelper.GetArg(2);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // user32 asks the control itself.
            if (ObjectId == ObjectIdClient)
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Data = stackalloc byte[InfoSize];
            if ((InfoPtr & 3) != 0 || !Instance.ReadMemory(InfoPtr, Data))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Data) != InfoSize || ObjectId is not (ObjectIdVertical or ObjectIdHorizontal))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Data.Slice(4).Clear();
            Describe(Instance, Window, ObjectId == ObjectIdVertical, Data);
            if (!Instance.WriteMemory(InfoPtr, Data))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: xxxGetScrollBarInfo. The parts are the bar, the first arrow, the page before the thumb, the thumb, the page after it and the last arrow.
        private static void Describe(BinaryEmulator Instance, WinWindow Window, bool Vertical, Span<byte> Data)
        {
            Span<uint> State = stackalloc uint[StateCount];
            State.Clear();
            Win32kHelper.GetPresentScrollBars(Instance, Window, out int BarWidth, out int BarHeight);
            bool HasPlace = (Vertical ? BarWidth : BarHeight) != 0;
            if ((Window.Style & (Vertical ? Win32kHelper.WindowStyleVScroll : Win32kHelper.WindowStyleHScroll)) == 0)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(StateOffset), StateInvisible);
                return;
            }

            uint Disabled = ScrollBar.GetDisabledArrows(Window, Vertical);
            if (!HasPlace)
                State[0] = StateOffscreen;
            if ((Disabled & ScrollBar.DisableUp) != 0)
                State[1] = State[2] = StateUnavailable;
            if ((Disabled & ScrollBar.DisableDown) != 0)
                State[4] = State[5] = StateUnavailable;
            if (Disabled == ScrollBar.DisableBoth)
                State[0] |= StateUnavailable;

            uint Pressed = ScrollBarTrack.GetPressedPart(Instance, Window, Vertical);
            if (Pressed <= ScrollBar.PageDown)
                State[Pressed switch { ScrollBar.LineUp => 1, ScrollBar.PageUp => 2, ScrollBar.PageDown => 4, _ => 5 }] |= StatePressed;

            if (HasPlace)
            {
                ScrollBarLayout Layout = ScrollBarLayout.Compute(Instance, Window, Vertical);
                GdiClipRect Rect = Layout.GetRect(Layout.Start, Layout.End);
                int Origin = Vertical ? Rect.Top : Rect.Left;
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ButtonOffset), Layout.UpArrow - Origin);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ThumbTopOffset), Layout.ThumbTop - Origin);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ThumbBottomOffset), Layout.ThumbBottom - Origin);
                if (Layout.ThumbTop == Layout.UpArrow)
                    State[2] |= StateInvisible;
                if (Layout.ThumbBottom == Layout.DownArrow)
                    State[4] |= StateInvisible;

                Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect Outer, out _);
                GdiClipRect Screen = new GdiClipRect { Left = Outer.Left + Rect.Left, Top = Outer.Top + Rect.Top, Right = Outer.Left + Rect.Right, Bottom = Outer.Top + Rect.Bottom };
                Win32kHelper.WriteGuestRect(Data.Slice(RectOffset), Win32kDpi.ConvertRect(Screen, Window.DpiContext, Win32kDpi.GetThreadContext(Instance)));
            }

            for (int i = 0; i < StateCount; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(StateOffset + i * sizeof(uint)), State[i]);
        }
    }
}
