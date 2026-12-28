using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Brovan.Core.Emulation
{
    // One window per process. Backends supply their own backing when libbrovanmem is unavailable.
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
        public const int Full = 4;

        private static readonly bool Available =
            GeneralHelper.IsLinux && NativeLibrary.TryLoad(Library, typeof(GuestMemory).Assembly, null, out _);

        public static bool Open(ulong fileBytes, uint mappingBudget) => Available && brovmem_open(fileBytes, mappingBudget) == 0;

        private static int s_windowDriver;

        // One backend per process can own the window.
        public static bool TryClaimWindow() => Interlocked.CompareExchange(ref s_windowDriver, 1, 0) == 0;

        public static void ReleaseWindow() => Volatile.Write(ref s_windowDriver, 0);

        public static IntPtr Alloc(ulong size) => brovmem_alloc(size);

        public static bool Free(IntPtr pointer, ulong size) => brovmem_free(pointer, size);

        public static bool Discard(IntPtr pointer, ulong size) => brovmem_discard(pointer, size);

        public static IntPtr WindowBase => Available ? brovmem_window_base() : IntPtr.Zero;

        public static string? CloseReason => Available ? Marshal.PtrToStringUTF8(brovmem_close_reason()) : $"{Library} is not loadable";

        public static bool WindowOpen => Available && brovmem_window_open();

        public static bool TrackViews(bool on) => Available ? brovmem_track_views(on) : !on;

        public static bool Adopt(SafeHandle file, ulong fileOffset, ulong size, IntPtr host)
        {
            bool added = false;
            try
            {
                file.DangerousAddRef(ref added);
                return brovmem_adopt((int)file.DangerousGetHandle(), fileOffset, size, host) == Ok;
            }
            finally
            {
                if (added)
                    file.DangerousRelease();
            }
        }

        public static bool ReleaseAdopted(IntPtr host, ulong size) => brovmem_release_adopted(host, size);

        // One bit per window page, set while its backing holds code. Read without the window lock, after a barrier.
        public static IntPtr CodeMap => brovmem_code_map();

        // These calls take the window lock. A failed map leaves the range inaccessible unless it returns Stuck.
        public static int MapView(ulong guest, ulong size, IntPtr host, int prot) => brovmem_lock_map_view(guest, size, host, prot);

        // The memory must hold the same bytes, and the protection must have no write. Only Ok and OverBudget changed the view.
        public static int ReplaceView(ulong guest, ulong size, IntPtr host, int prot, out bool heldCode)
            => brovmem_lock_replace_view(guest, size, host, prot, out heldCode);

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
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool brovmem_window_open();

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool brovmem_track_views([MarshalAs(UnmanagedType.I1)] bool on);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_adopt(int fd, ulong offset, ulong size, IntPtr host);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool brovmem_release_adopted(IntPtr host, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr brovmem_code_map();

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_map_view(ulong guest, ulong size, IntPtr host, int prot);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_replace_view(ulong guest, ulong size, IntPtr host, int prot, [MarshalAs(UnmanagedType.I1)] out bool heldCode);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_unmap_view(ulong guest, ulong size);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int brovmem_lock_protect(ulong guest, ulong size, int prot);
    }
}
