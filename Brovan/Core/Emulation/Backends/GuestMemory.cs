using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Brovan.Core.Emulation
{
    // The guest memory file and direct window of libbrovanmem, one per process. Only an aarch64 Linux host has the
    // library; elsewhere Open fails and the backend keeps its own host memory.
    internal static class GuestMemory
    {
        private const string Library = "libbrovanmem.so";

        // brovmem.h
        public const int WindowBits = 37;
        public const ulong WindowGuard = 0x10000;
        public const int Ok = 0;
        public const int Failed = 1;
        public const int OverBudget = 2;
        public const int Stuck = 3;

        private static readonly bool Available =
            GeneralHelper.IsLinux && NativeLibrary.TryLoad(Library, typeof(GuestMemory).Assembly, null, out _);

        public static bool Open(ulong fileBytes, uint mappingBudget) => Available && brovmem_open(fileBytes, mappingBudget) == 0;

        private static int s_windowDriver;

        // One backend in a process maps guest memory into the window. Its claim lasts until it releases it.
        public static bool TryClaimWindow() => Interlocked.CompareExchange(ref s_windowDriver, 1, 0) == 0;

        public static void ReleaseWindow() => Volatile.Write(ref s_windowDriver, 0);

        public static IntPtr Alloc(ulong size) => brovmem_alloc(size);

        public static bool Free(IntPtr pointer, ulong size) => brovmem_free(pointer, size);

        public static bool Discard(IntPtr pointer, ulong size) => brovmem_discard(pointer, size);

        public static IntPtr WindowBase => Available ? brovmem_window_base() : IntPtr.Zero;

        public static string? CloseReason => Available ? Marshal.PtrToStringUTF8(brovmem_close_reason()) : $"{Library} is not loadable";

        // Each call takes the window lock for its own work. prot is the host protection of the view. A view that is not
        // made leaves the range with no access, or returns Stuck.
        public static int MapView(ulong guest, ulong size, IntPtr host, int prot) => brovmem_lock_map_view(guest, size, host, prot);

        public static int UnmapView(ulong guest, ulong size) => brovmem_lock_unmap_view(guest, size);

        public static int Protect(ulong guest, ulong size, int prot) => brovmem_lock_protect(guest, size, prot);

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

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr brovmem_window_base();

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr brovmem_close_reason();


        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_map_view(ulong guest, ulong size, IntPtr host, int prot);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_unmap_view(ulong guest, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_protect(ulong guest, ulong size, int prot);
    }
}
