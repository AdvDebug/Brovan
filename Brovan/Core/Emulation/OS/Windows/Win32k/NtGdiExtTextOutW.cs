using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiExtTextOutW : IWinSyscall
    {
        private const uint MaxCharacters = 0xFFFF;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg(2));
            uint Options = (uint)Instance.WinHelper.GetArg(3);
            ulong RectPtr = Instance.WinHelper.GetArg(4);
            ulong StringPtr = Instance.WinHelper.GetArg(5);
            uint Count = (uint)Instance.WinHelper.GetArg(6);
            ulong DxPtr = Instance.WinHelper.GetArg(7);

            if (Count > MaxCharacters)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // Glyph indices are any 16-bit value, so the units are kept as read.
            string Text = string.Empty;
            if (StringPtr != 0 && Count > 0)
            {
                Span<byte> Units = Instance.WinHelper.ReadMemorySpan(StringPtr, Count * 2);
                if (Units.IsEmpty)
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Text = new string(MemoryMarshal.Cast<byte, char>(Units));
            }

            int[] Dx = null;
            if (DxPtr != 0 && Text.Length != 0)
            {
                Dx = new int[Text.Length * ((Options & ITextMetricsSupport.EtoPdy) != 0 ? 2 : 1)];
                if (!Instance.ReadMemory(DxPtr, MemoryMarshal.AsBytes(Dx.AsSpan())))
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }
            }

            GdiClipRect? Rect = null;
            if (RectPtr != 0 && Win32kHelper.TryReadGuestRect(Instance, RectPtr, out GdiClipRect Given))
                Rect = Given;

            uint Align = Instance.WinHelper.ReadDcTextAlign(Hdc);
            bool Moves = (Align & Win32kHelper.TaUpdateCp) != 0 && Instance.WinHelper.ReadDcCurrentPosition(Hdc, out X, out Y);
            Instance.WinHelper.ReadDcTextColors(Hdc, out uint TextColor, out uint BackColor, out bool Opaque);
            bool Drawn = Win32kHelper.DrawDcText(Instance, Hdc, Text, Dx, X, Y, Options, Align, Rect, TextColor, BackColor, Opaque);
            if (Drawn && Moves)
                Win32kHelper.MovePastText(Instance, Hdc, Text, Dx, X, Y, Options, Align);
            Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
