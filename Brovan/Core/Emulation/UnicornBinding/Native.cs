using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Brovan.Core.Emulation
{
    internal class Native
    {
        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_open(Arch arch, Mode mode, out IntPtr uc);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_close(IntPtr uc);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_map(IntPtr uc, ulong address, UIntPtr size, MemoryProtection Protection);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_map_ptr(IntPtr uc, ulong address, UIntPtr size, MemoryProtection Protection, IntPtr ptr);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_unmap(IntPtr uc, ulong address, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_protect(IntPtr uc, ulong address, ulong size, MemoryProtection Protection);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_write(IntPtr uc, ulong address, byte[] bytes, UIntPtr size);

        [DllImport("unicorn", EntryPoint = "uc_mem_write", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_write_ptr(IntPtr uc, ulong address, IntPtr bytes, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_read(IntPtr uc, ulong address, byte[] bytes, UIntPtr size);

        [DllImport("unicorn", EntryPoint = "uc_mem_read", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_read_ptr(IntPtr uc, ulong address, IntPtr bytes, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_read(IntPtr uc, ulong address, out ulong value, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_read(IntPtr uc, ulong address, out uint value, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_mem_read(IntPtr uc, ulong address, out ushort value, UIntPtr size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write(IntPtr uc, uint id, Registers Reg, ref ulong value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write(IntPtr uc, uint id, Registers Reg, byte[] value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_read(IntPtr uc, uint id, Registers Reg, out ulong value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write(IntPtr uc, uint id, Registers Reg, ref uint value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_read(IntPtr uc, uint id, Registers Reg, out uint value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write(IntPtr uc, uint id, Registers Reg, ref byte value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_read(IntPtr uc, uint id, Registers Reg, out byte value);

        [StructLayout(LayoutKind.Sequential)]
        public struct uc_x86_mmr
        {
            public ushort selector;
            public ulong Base;
            public uint limit;
            public uint flags;
        }

        [DllImport("unicorn", EntryPoint = "brov_reg_write", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write_mmr(IntPtr uc, uint id, Registers Reg, ref uc_x86_mmr value);

        [DllImport("unicorn", EntryPoint = "brov_reg_write", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write_raw(IntPtr uc, uint id, int Reg, ref ulong value);

        [DllImport("unicorn", EntryPoint = "brov_reg_write", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write_raw(IntPtr uc, uint id, int Reg, ref uint value);

        [DllImport("unicorn", EntryPoint = "brov_reg_write", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_write_raw(IntPtr uc, uint id, int Reg, ref byte value);

        // A register read only reads processor state, so it needs no GC transition.
        [DllImport("unicorn", EntryPoint = "brov_reg_read", CallingConvention = CallingConvention.Cdecl)]
        [SuppressGCTransition]
        public static extern UCErrors brov_reg_read_raw(IntPtr uc, uint id, int Reg, out ulong value);

        [DllImport("unicorn", EntryPoint = "brov_reg_read", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_read_raw(IntPtr uc, uint id, int Reg, out uint value);

        [DllImport("unicorn", EntryPoint = "brov_reg_read", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_read_raw(IntPtr uc, uint id, int Reg, out byte value);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe UCErrors brov_reg_read_batch(IntPtr uc, uint id, int* regs, void** vals, int count);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe UCErrors brov_reg_write_batch(IntPtr uc, uint id, int* regs, void** vals, int count);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_emu_start(IntPtr uc, uint id, ulong begin, ulong until, ulong timeout, UIntPtr count);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_run_seq_ptr(IntPtr uc, uint id, out IntPtr ptr);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_retire_state_ptr(IntPtr uc, out IntPtr ptr);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_retire_drain(IntPtr uc);

        // brov_retire_state of brovan_uc.h.
        [StructLayout(LayoutKind.Sequential)]
        public struct BrovRetireState
        {
            public long Entries;
            public long Bytes;
            public ulong FreedAtOnce;
            public ulong Deferred;
            public ulong FreedLater;
            public ulong OverLimit;
            public ulong ViewCopies;
            public ulong ViewCopyRefused;
        }

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_processor_stop(IntPtr uc, uint id, ulong generation);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_processor_flush(IntPtr uc, uint id);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_processor_create(IntPtr uc, uint limit, uint blockEntries, out uint id);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_set_exclusive(IntPtr uc, IntPtr take, IntPtr give, IntPtr user);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_flush_pending_ptr(IntPtr uc, out IntPtr pending);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_flush_try(IntPtr uc, out int pending);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_flush_request(IntPtr uc);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_hook_add(IntPtr uc, out IntPtr hh, Hooks type, IntPtr callback, IntPtr user_data, ulong begin, ulong end);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_hook_add(IntPtr uc, out IntPtr hh, int type, IntPtr callback, IntPtr user_data, ulong begin, ulong end, INSTHooks InstructionHook);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors uc_hook_del(IntPtr uc, IntPtr hook);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl, EntryPoint = "uc_ctl")]
        public static extern UCErrors uc_ctl0(IntPtr uc, int control);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl, EntryPoint = "uc_ctl")]
        public static extern UCErrors uc_ctl1_uint(IntPtr uc, int control, uint arg1);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl, EntryPoint = "uc_ctl")]
        public static extern UCErrors uc_ctl2_ulong(IntPtr uc, int control, ulong arg1, ulong arg2);

        // Brovan extensions, added to the unicorn tree by Brovan/native/unicorn.
        // See Brovan/native/unicorn/brovan_uc.h for the layout contract.

        public const uint BROV_CFG_ENABLE_CACHE = 0x1;
        public const uint BROV_CFG_STRICT_AUDIT = 0x2;

        [StructLayout(LayoutKind.Sequential)]
        public struct BrovConfig
        {
            public uint StructSize;
            public uint Flags;
            public ulong ReserveBase;
            public ulong ReserveSize;
            public uint SlotCount;
            public uint Reserved;
            public ulong RetireLimit;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct BrovCacheInfo
        {
            public uint StructSize;
            public uint LastReason;

            public ulong ReservationBase;
            public ulong ReservationSize;
            public ulong CodeGenBuffer;
            public ulong CodeGenBufferSize;
            public ulong CodeGenUsed;

            public ulong TbCount;
            public ulong FlushCount;

            public uint SlotCount;
            public uint SlotsUsed;
            public uint SlotsOverflowed;
            public uint InlineHooksDisabled;

            public ulong LoadCount;
            public ulong LoadedTbs;
            public ulong StaleTbs;
            public ulong SaveCount;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        public struct BrovAuditResult
        {
            public uint StructSize;
            public uint HitCount;
            public ulong FirstOffset;
            public ulong FirstValue;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string FirstObject;
            public uint FirstContextBefore;
            public uint FirstContextBytes;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 48)]
            public byte[] FirstContext;
        }

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_abi_version(out uint abi);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_configure(ref BrovConfig cfg);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reservation_info(out ulong reservationBase, out ulong size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_blob_reservation(IntPtr blob, UIntPtr length, out ulong reservationBase, out ulong size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_last_reason(IntPtr uc, out uint reason);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_info(IntPtr uc, ref BrovCacheInfo info);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_validate(IntPtr uc, ref BrovAuditResult result);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_save(IntPtr uc, out IntPtr blob, out UIntPtr length);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_load(IntPtr uc, IntPtr blob, UIntPtr length);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_resolve(IntPtr uc, out uint resolved, out uint remaining);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_cc_free(IntPtr blob);

        public const uint BROV_REG_READABLE = 0x1;
        public const uint BROV_REG_WRITABLE = 0x2;

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_reg_ptr(IntPtr uc, uint id, int regid, out IntPtr ptr, out UIntPtr size, out uint flags);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_tsc_configure(IntPtr uc, long hostStart, long hostFrequency, long qpcFrequency, ulong tscPerQpc, long skewCounts, uint armed);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_set_parallel(IntPtr uc, byte on);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe UCErrors brov_processor_counts(IntPtr uc, uint id, ulong* counts, uint count);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_budget_ptr(IntPtr uc, uint id, out IntPtr ptr);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_backing_open(ulong size, uint windowMappings, uint windowSites, uint windowNarrowedPages);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_window_attach();

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern unsafe UCErrors brov_window_stats(ulong* counts, uint count, out IntPtr closeReason);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr brov_backing_alloc(ulong size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        public static extern bool brov_backing_free(IntPtr ptr, ulong size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        [return: MarshalAs(UnmanagedType.I1)]
        public static extern bool brov_backing_discard(IntPtr ptr, ulong size);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_mem_alias_add(IntPtr uc, ulong address, ulong size, IntPtr host);

        [DllImport("unicorn", CallingConvention = CallingConvention.Cdecl)]
        public static extern UCErrors brov_mem_alias_remove(IntPtr uc, ulong address, ulong size);

        public const uint MEM_COMMIT = 0x1000;
        public const uint MEM_RESERVE = 0x2000;
        public const uint MEM_RELEASE = 0x8000;
        public const uint PAGE_READWRITE = 0x04;

        public const int PROT_READ = 0x1;
        public const int PROT_WRITE = 0x2;
        public const int MAP_PRIVATE = 0x02;
        public const int MAP_ANONYMOUS = 0x20;

        [DllImport("kernel32", SetLastError = true)]
        public static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint allocationType, uint protect);

        [DllImport("kernel32", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool VirtualFree(IntPtr address, UIntPtr size, uint freeType);

        [DllImport("libc", EntryPoint = "mmap", SetLastError = true)]
        public static extern IntPtr Mmap(IntPtr address, UIntPtr length, int protection, int flags, int fd, long offset);

        [DllImport("libc", EntryPoint = "munmap", SetLastError = true)]
        public static extern int Munmap(IntPtr address, UIntPtr length);
    }

    internal static class NativeLibraryResolver
    {
        private static bool Registered;

        internal static void Register()
        {
            if (Registered)
                return;

            try { NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve); }
            catch (InvalidOperationException) { }
            try { NativeLibrary.SetDllImportResolver(typeof(Brovan.Core.Emulation.BinaryEmulator).Assembly, Resolve); }
            catch (InvalidOperationException) { }
            Registered = true;
        }

        private static IntPtr Resolve(string LibName, Assembly Asm, DllImportSearchPath? SearchPath)
        {
            if (string.Equals(LibName, "unicorn", StringComparison.OrdinalIgnoreCase))
            {
                if (GeneralHelper.IsWindows)
                    return NativeLibrary.Load("unicorn.dll", Asm, SearchPath);

                if (GeneralHelper.IsLinux)
                    return NativeLibrary.Load("libunicorn.so", Asm, SearchPath);

                throw new PlatformNotSupportedException("Brovan currently supports resolving unicorn for Windows and Linux only.");
            }

            if (string.Equals(LibName, "vulkan-1.dll", StringComparison.OrdinalIgnoreCase) && GeneralHelper.IsLinux)
            {
                if (NativeLibrary.TryLoad("libvulkan.so.1", out IntPtr handle))
                    return handle;
                if (NativeLibrary.TryLoad("libvulkan.so", out handle))
                    return handle;
            }

            if (string.Equals(LibName, "libX11-xcb.so.1", StringComparison.OrdinalIgnoreCase))
            {
                if (GeneralHelper.IsLinux)
                {
                    if (NativeLibrary.TryLoad("libX11-xcb.so.1", out IntPtr xcbHandle))
                        return xcbHandle;
                    if (NativeLibrary.TryLoad("libX11-xcb.so", out xcbHandle))
                        return xcbHandle;
                }
                return IntPtr.Zero;
            }

            return IntPtr.Zero;
        }
    }
}
