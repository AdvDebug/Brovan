using System.Buffers;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiPolyDraw : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(Draw(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2), Instance.WinHelper.GetArg32(3)));
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool Draw(BinaryEmulator Instance, ulong Hdc, ulong PointsPtr, ulong TypesPtr, uint Count)
        {
            const int PointSize = 8;
            if (Count > Win32kHelper.MaxGdiBufferBytes / PointSize)
                return false;

            uint[] Rented = Win32kHelper.RentGuiPixels((int)Count * 3, out bool Pooled);
            try
            {
                Span<byte> Buffer = MemoryMarshal.AsBytes(Rented.AsSpan(0, (int)Count * 3));
                Span<byte> Points = Buffer.Slice(0, (int)Count * PointSize);
                Span<byte> Types = Buffer.Slice(Points.Length, (int)Count);
                return (Count == 0 || (Instance.ReadMemory(PointsPtr, Points) && Instance.ReadMemory(TypesPtr, Types)))
                    && Win32kHelper.PolyDraw(Instance, Hdc, MemoryMarshal.Cast<byte, GdiPoint>(Points), Types);
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }
    }
}
