using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetKeyNameText : IWinSyscall
    {
        private const uint ExtendedBit = 0x01000000;
        private const uint AnySideBit = 0x02000000;
        private const uint ScanToKey = 1;
        private const uint KeyToCharacter = 2;
        private const byte ScanControl = 0x1D;
        private const byte ScanLeftShift = 0x2A;
        private const byte ScanRightShift = 0x36;
        private const byte ScanAlt = 0x38;
        private const byte ScanNumpad5 = 0x4C;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint LParam = Instance.WinHelper.GetArg32(0);
            ulong TextPtr = Instance.WinHelper.GetArg(1);
            int Size = (int)Instance.WinHelper.GetArg32(2);

            byte ScanCode = (byte)(LParam >> 16);
            bool Extended = (LParam & ExtendedBit) != 0;
            if ((LParam & AnySideBit) != 0)
            {
                if (ScanCode is ScanControl or ScanAlt)
                    Extended = false;
                else if (ScanCode == ScanRightShift && !Extended)
                    ScanCode = ScanLeftShift;
            }

            int Length = 0;
            string Text = string.Empty;
            if (Size > 0 && (Extended ? ExtendedName(ScanCode) : PlainName(ScanCode)) is string Name)
            {
                Length = Math.Min(Name.Length, Size - 1);
                Text = Name.Substring(0, Length) + "\0";
            }
            else if (Size > 0)
            {
                // NT: this key is VK_CLEAR.
                uint Character = Win32kHelper.MapVirtualKey(Win32kHelper.MapVirtualKey(ScanCode, ScanToKey), KeyToCharacter);
                if (Character == 0 || ScanCode == ScanNumpad5)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

                // NT: a character fills a buffer of one without its end.
                Length = 1;
                Text = Size == 1 ? $"{(char)Character}" : $"{(char)Character}\0";
            }

            if (Text.Length != 0 && !Instance.WriteMemory(TextPtr, Encoding.Unicode.GetBytes(Text)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetRawSyscallReturn((uint)Length);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The names of kbdus.dll.
        private static string PlainName(byte ScanCode) => ScanCode switch
        {
            0x01 => "Esc",
            0x0E => "Backspace",
            0x0F => "Tab",
            0x1C => "Enter",
            ScanControl => "Ctrl",
            ScanLeftShift => "Shift",
            ScanRightShift => "Right Shift",
            0x37 => "Num *",
            ScanAlt => "Alt",
            0x39 => "Space",
            0x3A => "Caps Lock",
            >= 0x3B and <= 0x44 => "F" + (ScanCode - 0x3A),
            0x45 => "Pause",
            0x46 => "Scroll Lock",
            0x47 => "Num 7",
            0x48 => "Num 8",
            0x49 => "Num 9",
            0x4A => "Num -",
            0x4B => "Num 4",
            0x4C => "Num 5",
            0x4D => "Num 6",
            0x4E => "Num +",
            0x4F => "Num 1",
            0x50 => "Num 2",
            0x51 => "Num 3",
            0x52 => "Num 0",
            0x53 => "Num Del",
            0x54 => "Sys Req",
            0x57 => "F11",
            0x58 => "F12",
            >= 0x7C and <= 0x87 => "F" + (ScanCode - 0x7C + 13),
            _ => null,
        };

        private static string ExtendedName(byte ScanCode) => ScanCode switch
        {
            0x1C => "Num Enter",
            ScanControl => "Right Ctrl",
            0x35 => "Num /",
            0x37 => "Prnt Scrn",
            ScanAlt => "Right Alt",
            0x45 => "Num Lock",
            0x46 => "Break",
            0x47 => "Home",
            0x48 => "Up",
            0x49 => "Page Up",
            0x4B => "Left",
            0x4D => "Right",
            0x4F => "End",
            0x50 => "Down",
            0x51 => "Page Down",
            0x52 => "Insert",
            0x53 => "Delete",
            0x54 => "<00>",
            0x56 => "Help",
            0x5B => "Left Windows",
            0x5C => "Right Windows",
            0x5D => "Application",
            _ => null,
        };
    }
}
