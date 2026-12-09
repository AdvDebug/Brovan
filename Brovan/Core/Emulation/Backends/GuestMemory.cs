using System;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation
{
    // The guest memory file and direct window of libbrovanmem, one per process. Only an aarch64 Linux host has the
    // library; elsewhere Open fails and the backend keeps its own host memory.
    internal static class GuestMemory
    {
        private const string Library = "libbrovanmem.so";

        private static readonly bool Available =
            GeneralHelper.IsLinux && NativeLibrary.TryLoad(Library, typeof(GuestMemory).Assembly, null, out _);

        public static bool Open(ulong fileBytes, uint mappingBudget) => Available && brovmem_open(fileBytes, mappingBudget) == 0;

        public static IntPtr Alloc(ulong size) => brovmem_alloc(size);

        public static bool Free(IntPtr pointer, ulong size) => brovmem_free(pointer, size);

        public static bool Discard(IntPtr pointer, ulong size) => brovmem_discard(pointer, size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_open(ulong fileBytes, uint mappingBudget);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr brovmem_alloc(ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool brovmem_free(IntPtr pointer, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool brovmem_discard(IntPtr pointer, ulong size);
    }
}
