using System;
using System.Runtime.InteropServices;

namespace Brovan.Android
{
    internal static partial class AndroidNative
    {
        public const int LogInfo = 4;
        public const int LogWarn = 5;
        public const int LogError = 6;

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_acquire")]
        public static partial void NativeWindowAcquire(IntPtr window);

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_release")]
        public static partial void NativeWindowRelease(IntPtr window);

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_getWidth")]
        public static partial int NativeWindowGetWidth(IntPtr window);

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_getHeight")]
        public static partial int NativeWindowGetHeight(IntPtr window);

        public const int WindowFormatRgba8888 = 1;

        [StructLayout(LayoutKind.Sequential)]
        public struct NativeWindowBuffer
        {
            public int Width;
            public int Height;
            public int Stride;
            public int Format;
            public IntPtr Bits;
            public uint Reserved0;
            public uint Reserved1;
            public uint Reserved2;
            public uint Reserved3;
            public uint Reserved4;
            public uint Reserved5;
        }

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_setBuffersGeometry")]
        public static partial int NativeWindowSetBuffersGeometry(IntPtr window, int width, int height, int format);

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_lock")]
        public static unsafe partial int NativeWindowLock(IntPtr window, NativeWindowBuffer* buffer, IntPtr dirtyBounds);

        [LibraryImport("libandroid.so", EntryPoint = "ANativeWindow_unlockAndPost")]
        public static partial int NativeWindowUnlockAndPost(IntPtr window);

        [LibraryImport("liblog.so", EntryPoint = "__android_log_write", StringMarshalling = StringMarshalling.Utf8)]
        public static partial int LogWrite(int priority, string tag, string text);

        [LibraryImport("libc", EntryPoint = "pipe", SetLastError = true)]
        public static unsafe partial int Pipe(int* fds);

        [LibraryImport("libc", EntryPoint = "dup2", SetLastError = true)]
        public static partial int Dup2(int oldFd, int newFd);

        [LibraryImport("libc", EntryPoint = "realpath", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        public static partial IntPtr RealPath(string path, IntPtr resolved);

        [LibraryImport("libc", EntryPoint = "free")]
        public static partial void Free(IntPtr pointer);

        [LibraryImport("libc", EntryPoint = "sched_setaffinity", SetLastError = true)]
        public static unsafe partial int SchedSetAffinity(int thread, nuint maskSize, ulong* mask);

        [LibraryImport("libc", EntryPoint = "sched_getaffinity", SetLastError = true)]
        public static unsafe partial int SchedGetAffinity(int thread, nuint maskSize, ulong* mask);

        [LibraryImport("libc", EntryPoint = "setenv", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int SetEnvironment(string name, string value, int overwrite);

        private const uint HardwareBufferFormatBlob = 0x21;
        private const ulong HardwareBufferCpuReadRarely = 0x2;
        private const ulong HardwareBufferCpuWriteRarely = 0x20;
        private const ulong HardwareBufferGpuDataBuffer = 0x1000000;
        private const int AfUnix = 1;
        private const int SockStreamCloexec = 1 | 0x80000;
        private const int SolSocket = 1;
        private const int ScmRights = 1;
        private const int MsgCmsgCloexec = 0x40000000;
        private const int MaxHandleFds = 16;

        [StructLayout(LayoutKind.Sequential)]
        private struct HardwareBufferDesc
        {
            public uint Width;
            public uint Height;
            public uint Layers;
            public uint Format;
            public ulong Usage;
            public uint Stride;
            public uint Rfu0;
            public ulong Rfu1;
        }

        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct MessageHeader
        {
            public IntPtr Name;
            public uint NameLength;
            public void* Iov;
            public nuint IovLength;
            public void* Control;
            public nuint ControlLength;
            public int Flags;
        }

        [LibraryImport("libandroid.so", EntryPoint = "AHardwareBuffer_allocate")]
        private static unsafe partial int HardwareBufferAllocate(HardwareBufferDesc* desc, IntPtr* buffer);

        [LibraryImport("libandroid.so", EntryPoint = "AHardwareBuffer_release")]
        public static partial void HardwareBufferRelease(IntPtr buffer);

        [LibraryImport("libandroid.so", EntryPoint = "AHardwareBuffer_sendHandleToUnixSocket")]
        private static partial int HardwareBufferSendHandle(IntPtr buffer, int socket);

        [LibraryImport("libc", EntryPoint = "socketpair", SetLastError = true)]
        private static unsafe partial int SocketPair(int domain, int type, int protocol, int* fds);

        [LibraryImport("libc", EntryPoint = "recvmsg", SetLastError = true)]
        private static unsafe partial nint ReceiveMessage(int socket, MessageHeader* message, int flags);

        [LibraryImport("libc", EntryPoint = "close")]
        private static partial int Close(int fd);

        [LibraryImport("libc", EntryPoint = "mmap", SetLastError = true)]
        private static partial IntPtr Map(IntPtr address, nuint length, int protection, int flags, int fd, long offset);

        [LibraryImport("libc", EntryPoint = "munmap", SetLastError = true)]
        public static partial int Unmap(IntPtr address, nuint length);

        public static bool TryMapShared(int fd, ulong size, out IntPtr pointer)
        {
            const int ProtReadWrite = 3;
            const int MapSharedFlag = 1;
            pointer = Map(IntPtr.Zero, (nuint)size, ProtReadWrite, MapSharedFlag, fd, 0);
            if (pointer != (IntPtr)(-1) && pointer != IntPtr.Zero)
                return true;
            pointer = IntPtr.Zero;
            return false;
        }

        /// <summary>
        /// A BLOB hardware buffer for GPU data, with the usage that asks gralloc for an uncached CPU mapping, and the
        /// dma-buf fd of its memory. The caller releases the buffer and owns the fd.
        /// </summary>
        public static unsafe bool TryAllocateDataBuffer(uint size, out IntPtr buffer, out int fd)
        {
            fd = -1;
            HardwareBufferDesc desc = new HardwareBufferDesc
            {
                Width = size,
                Height = 1,
                Layers = 1,
                Format = HardwareBufferFormatBlob,
                Usage = HardwareBufferCpuReadRarely | HardwareBufferCpuWriteRarely | HardwareBufferGpuDataBuffer,
            };
            IntPtr made = IntPtr.Zero;
            buffer = IntPtr.Zero;
            if (HardwareBufferAllocate(&desc, &made) != 0 || made == IntPtr.Zero)
                return false;

            int* pair = stackalloc int[2];
            if (SocketPair(AfUnix, SockStreamCloexec, 0, pair) != 0)
            {
                HardwareBufferRelease(made);
                return false;
            }

            if (HardwareBufferSendHandle(made, pair[0]) == 0)
                fd = ReceiveFirstFd(pair[1]);
            Close(pair[0]);
            Close(pair[1]);
            if (fd < 0)
            {
                HardwareBufferRelease(made);
                return false;
            }

            buffer = made;
            return true;
        }

        // The native handle's first fd is the buffer's memory; the rest are closed.
        private static unsafe int ReceiveFirstFd(int socket)
        {
            byte* data = stackalloc byte[4096];
            int controlBytes = 16 + MaxHandleFds * sizeof(int);
            byte* control = stackalloc byte[controlBytes];
            new Span<byte>(control, controlBytes).Clear();
            nuint* iov = stackalloc nuint[2];
            iov[0] = (nuint)data;
            iov[1] = 4096;
            MessageHeader message = new MessageHeader { Iov = iov, IovLength = 1, Control = control, ControlLength = (nuint)controlBytes };
            if (ReceiveMessage(socket, &message, MsgCmsgCloexec) <= 0 || message.ControlLength < 16
                || *(int*)(control + 8) != SolSocket || *(int*)(control + 12) != ScmRights)
                return -1;

            ulong length = Math.Min(*(ulong*)control, Math.Min((ulong)message.ControlLength, (ulong)controlBytes));
            int count = length > 16 ? (int)((length - 16) / sizeof(int)) : 0;
            int* fds = (int*)(control + 16);
            for (int k = 1; k < count; k++)
                Close(fds[k]);
            return count > 0 ? fds[0] : -1;
        }
    }
}
