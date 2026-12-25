using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetTextMetricsW : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong BufferPtr = Instance.WinHelper.GetArg(1);
            uint BufferSize = (uint)Instance.WinHelper.GetArg(2);

            if (BufferPtr == 0 || BufferSize < Win32kHelper.TextMetricWSize)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Instance.WinHelper.GetTextMetrics(Win32kHelper.ResolveDcFont(Instance, Hdc), out TextMetricsData Metrics))
            {
                // With realized font facts a failure is NT's own, as for a font too large to realize.
                if (Instance.WinHelper.TryGetRealizedFonts(out _))
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Metrics = Win32kHelper.DefaultTextMetrics;
            }

            int Size = BufferSize >= Win32kHelper.TextMetricInternalSize ? Win32kHelper.TextMetricInternalSize : Win32kHelper.TextMetricWSize;
            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)Size).Slice(0, Size);
            Buffer.Clear();
            Win32kHelper.WriteTextMetricsW(Buffer, Metrics);
            if (Size == Win32kHelper.TextMetricInternalSize)
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Win32kHelper.TextMetricInternalSize - 4, 4), Win32kHelper.AnsiCharsOf(Metrics));

            if (!Instance.WriteMemory(BufferPtr, Buffer))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
