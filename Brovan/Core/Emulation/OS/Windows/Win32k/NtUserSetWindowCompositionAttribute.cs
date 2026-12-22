using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // Most attributes change only how DWM draws the window, which nothing here does. One that hides or places a window is
    // refused, unless it is taken back.
    internal class NtUserSetWindowCompositionAttribute : IWinSyscall
    {
        private const uint Cloak = 17;
        private const uint VisualOwner = 22;
        private const uint HasTouchAccess = 23;
        private const uint ExcludedFromCapture = 24;
        private const uint CornerStyle = 27;
        private const uint PartColor = 28;
        private const uint RemoteAppPolicy = 33;
        private const uint BorderColor = 35;
        private const uint Alpha = 36;
        private const uint BorderMargins = 37;
        private const uint OpaqueColor = 0xFF000000;
        private const int LargestValue = 20;

        // NT: the smallest value of each attribute, from 0 on. The ones with a 0 in Known are not attributes a program can set.
        private static ReadOnlySpan<byte> Sizes =>
        [
            0, 4, 4, 4, 4, 16, 4, 4, 16, 4, 4, 4, 20, 4, 4, 4, 4, 4, 4, 16,
            4, 4, 8, 4, 4, 4, 4, 4, 8, 4, 4, 16, 0, 4, 4, 4, 4, 8,
        ];

        private static ReadOnlySpan<byte> Known =>
        [
            0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1,
            1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
        ];

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong RequestPtr = Instance.WinHelper.GetArg(1);
            NTSTATUS Status = Set(Instance, Hwnd, RequestPtr);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.StatusToError(Status));

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Set(BinaryEmulator Instance, ulong Hwnd, ulong RequestPtr)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Request = stackalloc byte[24];
            Request = Request.Slice(0, (int)PointerSize * 3);
            if (!Instance.ReadMemory(RequestPtr, Request))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Attribute = BinaryPrimitives.ReadUInt32LittleEndian(Request);
            ulong ValuePtr = WinSysHelper.ReadPointerField(Request, 1, PointerSize);
            uint Size = BinaryPrimitives.ReadUInt32LittleEndian(Request.Slice((int)PointerSize * 2));
            if (Size != 0 && !Instance.IsAccessible(ValuePtr, Size, Write: false))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Attribute == 0 || Attribute >= Sizes.Length)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Size < Sizes[(int)Attribute])
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            Span<byte> Value = stackalloc byte[LargestValue];
            Value.Clear();
            if (Sizes[(int)Attribute] != 0 && !Instance.ReadMemory(ValuePtr, Value.Slice(0, Sizes[(int)Attribute])))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Instance.WinHelper.GetWindow(Hwnd) is not { } Window || Window.ParentHwnd != 0)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Known[(int)Attribute] == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint First = BinaryPrimitives.ReadUInt32LittleEndian(Value);
            uint Second = BinaryPrimitives.ReadUInt32LittleEndian(Value.Slice(4));
            switch (Attribute)
            {
                case HasTouchAccess:
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                case CornerStyle:
                    return First <= 4 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;

                case PartColor:
                    return First <= 2 && (Second == 0 || (Second == 1 && First <= 1) || (Second & OpaqueColor) == OpaqueColor)
                        ? NTSTATUS.STATUS_SUCCESS
                        : NTSTATUS.STATUS_INVALID_PARAMETER;

                case RemoteAppPolicy:
                    return First <= 2 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;

                case BorderColor:
                    return First == 0 || (First & OpaqueColor) == OpaqueColor ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;

                case BorderMargins when First != 0 || Second != 0:
                    if ((First & 0xFFFF) == 0 || First >> 16 == 0 || (Second & 0xFFFF) == 0 || Second >> 16 == 0 || ((First | Second) & 0x80008000) != 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    return Refuse(Attribute);

                case Cloak or VisualOwner or ExcludedFromCapture or Alpha when First != 0 || Second != 0:
                    return Refuse(Attribute);

                default:
                    return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private static NTSTATUS Refuse(uint Attribute)
        {
            Utils.LogError($"[-] win32k: the window composition attribute {Attribute} is not supported.");
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }
    }
}
