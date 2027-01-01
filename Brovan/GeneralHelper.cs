using System;
using System.Buffers;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.IO.Enumeration;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using Brovan.Core;
using Microsoft.Win32.SafeHandles;
using System.Runtime.Versioning;
using static Brovan.Core.Helpers.BinaryHelpers;
using static Brovan.Core.Helpers.Utils;

namespace Brovan
{
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    internal class NativeWinImports
    {
        public const int ErrorAccessDenied = 5;
        public const int ErrorHandleEof = 38;
        public const int ErrorIoPending = 997;
        public const int StatusPending = 0x103;
        public const uint GenericRead = 0x80000000;
        public const uint GenericWrite = 0x40000000;
        public const uint FileFlagOverlapped = 0x40000000;

        [DllImport("winmm.dll")]
        public static extern uint timeBeginPeriod(uint uPeriod);

        public static readonly IntPtr CurrentProcess = new IntPtr(-1);
        public const int ProcessPowerThrottling = 4;
        public const uint PowerThrottlingCurrentVersion = 1;
        public const uint PowerThrottlingExecutionSpeed = 0x1;
        public const uint PowerThrottlingIgnoreTimerResolution = 0x4;

        [StructLayout(LayoutKind.Sequential)]
        public struct PowerThrottlingState
        {
            public uint Version;
            public uint ControlMask;
            public uint StateMask;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetProcessInformation(IntPtr hProcess, int ProcessInformationClass, ref PowerThrottlingState ProcessInformation,
            uint ProcessInformationSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern UIntPtr VirtualQuery(IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

        [DllImport("kernelbase.dll", SetLastError = true)]
        public static extern IntPtr GetModuleHandleA(string Library);

        [DllImport("kernelbase.dll", SetLastError = true)]
        public static extern IntPtr LoadLibraryA(string Library);

        public const int StdInputHandle = -10;
        public const int StdOutputHandle = -11;
        public const int StdErrorHandle = -12;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetConsoleScreenBufferInfo(IntPtr hConsoleOutput, out ConsoleScreenBufferInfo lpConsoleScreenBufferInfo);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool ReadConsoleOutputCharacterW(IntPtr hConsoleOutput, StringBuilder lpCharacter, uint nLength, int dwReadCoord, out uint lpNumberOfCharsRead);

        [DllImport("kernel32.dll")]
        public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out int lpMode);

        [DllImport("kernel32.dll")]
        public static extern bool SetConsoleMode(IntPtr hConsoleHandle, int dwMode);

        [DllImport("kernel32.dll")]
        public static extern uint GetConsoleCP();

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern SafeFileHandle CreateFileW(string FileName, uint DesiredAccess, FileShare ShareMode, IntPtr SecurityAttributes, FileMode CreationDisposition, uint FlagsAndAttributes, IntPtr TemplateFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern unsafe bool GetFileAttributesExW(string FileName, int InfoLevel, uint* FileInformation);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern unsafe IntPtr FindFirstFileExW(string FileName, int InfoLevel, uint* FindFileData, int SearchOp, IntPtr SearchFilter, uint AdditionalFlags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern unsafe bool FindNextFileW(IntPtr FindFile, uint* FindFileData);

        [DllImport("kernel32.dll")]
        public static extern bool FindClose(IntPtr FindFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool FlushViewOfFile(IntPtr BaseAddress, nuint Bytes);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern SafeFileHandle ReOpenFile(SafeFileHandle OriginalFile, uint DesiredAccess, FileShare ShareMode, uint FlagsAndAttributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern unsafe bool SetFileInformationByHandle(SafeFileHandle File, int InformationClass, void* Information, uint BufferSize);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CreateHardLinkW(string lpFileName, string lpExistingFileName, IntPtr lpSecurityAttributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(SafeFileHandle Handle, uint IoControlCode, IntPtr InBuffer, int InBufferSize, byte[] OutBuffer, int OutBufferSize, out int BytesReturned, IntPtr Overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(SafeFileHandle Handle, uint IoControlCode, byte[] InBuffer, int InBufferSize, IntPtr OutBuffer, int OutBufferSize, out int BytesReturned, IntPtr Overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(IntPtr Handle, uint IoControlCode, IntPtr InBuffer, int InBufferSize, IntPtr OutBuffer, int OutBufferSize, IntPtr BytesReturned, IntPtr Overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern unsafe bool ReadFile(SafeFileHandle Handle, byte* Buffer, uint Length, IntPtr BytesRead, NativeOverlapped* Overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CancelIoEx(IntPtr Handle, IntPtr Overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetOverlappedResult(IntPtr Handle, IntPtr Overlapped, out uint BytesTransferred, bool Wait);

        [DllImport("user32.dll")]
        public static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int MessageBoxW(IntPtr hWnd, string lpText, string lpCaption, uint uType);

        [DllImport("user32.dll")]
        public static extern IntPtr GetProcessWindowStation();

        [DllImport("user32.dll")]
        public static extern unsafe bool GetUserObjectInformationW(IntPtr hObj, int nIndex, void* pvInfo, uint nLength, out uint lpnLengthNeeded);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern unsafe bool EnumDisplaySettingsW(string lpszDeviceName, int iModeNum, byte* lpDevMode);

        [DllImport("user32.dll")]
        public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll")]
        public static extern IntPtr MonitorFromWindow(IntPtr hWnd, int dwFlags);

        [DllImport("user32.dll")]
        public static extern unsafe bool GetMonitorInfoW(IntPtr hMonitor, byte* lpmi);

        [DllImport("user32.dll")]
        public static extern unsafe bool GetPhysicalCursorPos(int* lpPoint);

        [DllImport("shcore.dll")]
        public static extern int GetDpiForMonitor(IntPtr hMonitor, int dpiType, out uint dpiX, out uint dpiY);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern unsafe bool GetFileInformationByHandleEx(SafeFileHandle hFile, int FileInformationClass, void* lpFileInformation, uint dwBufferSize);

        [DllImport("ntdll.dll")]
        public static extern unsafe int NtQueryInformationFile(IntPtr FileHandle, ulong* IoStatusBlock, void* FileInformation, uint Length, int FileInformationClass);

        [DllImport("ntdll.dll")]
        public static extern unsafe int NtQueryInformationFile(SafeFileHandle FileHandle, ulong* IoStatusBlock, void* FileInformation, uint Length, int FileInformationClass);

        [DllImport("ntdll.dll")]
        public static extern unsafe int NtQuerySystemInformation(int SystemInformationClass, void* SystemInformation, uint SystemInformationLength, uint* ReturnLength);

        [DllImport("ntdll.dll")]
        public static extern unsafe int NtQueryVolumeInformationFile(IntPtr FileHandle, ulong* IoStatusBlock, void* FsInformation, uint Length, int FsInformationClass);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        public static extern uint CM_Get_Device_ID_List_SizeW(out uint Length, string Filter, uint Flags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        public static extern unsafe uint CM_Get_Device_ID_ListW(string Filter, char* Buffer, uint Length, uint Flags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        public static extern unsafe uint CM_Locate_DevNodeW(out uint DevInst, char* DeviceId, uint Flags);

        [DllImport("cfgmgr32.dll")]
        public static extern unsafe uint CM_Get_DevNode_PropertyW(uint DevInst, void* PropertyKey, out uint PropertyType, void* Buffer, ref uint BufferSize, uint Flags);
    }

    internal class NativeUnixImports
    {
        [DllImport("libc", EntryPoint = "fcntl", SetLastError = true)]
        public static extern int Fcntl(int Descriptor, int Command, int Argument);

        // struct flock of a 64-bit Linux.
        [StructLayout(LayoutKind.Sequential)]
        public struct FileLock
        {
            public short Type;
            public short Whence;
            public long Start;
            public long Length;
            public int ProcessId;
        }

        [DllImport("libc", EntryPoint = "fcntl", SetLastError = true)]
        public static extern unsafe int Fcntl(int Descriptor, int Command, FileLock* Lock);

        [DllImport("libc", EntryPoint = "fallocate", SetLastError = true)]
        public static extern int Fallocate(int Descriptor, int Mode, long Offset, long Length);

        [DllImport("libc", EntryPoint = "msync", SetLastError = true)]
        public static extern int Msync(IntPtr Address, nuint Length, int Flags);

        [DllImport("libc", EntryPoint = "link", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern int Link(string oldpath, string newpath);

        [DllImport("libc", EntryPoint = "symlink", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern int Symlink(string oldpath, string newpath);

        [DllImport("libc", EntryPoint = "statx", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern unsafe int Statx(int dirfd, string pathname, int flags, uint mask, byte* statxbuf);

        [DllImport("libc", EntryPoint = "stat", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern unsafe int Stat(string pathname, byte* statbuf);

        [DllImport("libc", EntryPoint = "fstat", SetLastError = true)]
        public static extern unsafe int Fstat(int Descriptor, byte* statbuf);

        [DllImport("libc", EntryPoint = "open", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern int Open(string pathname, int flags, int mode);

        [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
        public static extern int Flock(int Descriptor, int Operation);

        [DllImport("libc", EntryPoint = "kill", SetLastError = true)]
        public static extern int Kill(int ProcessId, int Signal);

        // Only integer arguments are safe for this variadic call on SysV x86_64 and AAPCS64.
        [DllImport("libc", EntryPoint = "syscall", SetLastError = true)]
        public static extern long Syscall(long Number, long Argument1, long Argument2, long Argument3, long Argument4, long Argument5, long Argument6);

        [StructLayout(LayoutKind.Sequential)]
        public struct PollFd
        {
            public int Descriptor;
            public short Events;
            public short ReturnedEvents;
        }

        [DllImport("libc", EntryPoint = "poll", SetLastError = true)]
        public static extern unsafe int Poll(PollFd* Entries, nuint Count, int TimeoutMilliseconds);

        [DllImport("libc", EntryPoint = "memfd_create", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern int MemfdCreate(string name, uint flags);

        [DllImport("libc", EntryPoint = "madvise", SetLastError = true)]
        public static extern int Madvise(IntPtr address, UIntPtr length, int advice);
    }

    internal class GeneralHelper
    {
        [SupportedOSPlatformGuard("windows")]
        public static readonly bool IsWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        private const uint FileDeviceFileSystem = 9;
        private const uint SetSparseFunction = 49;
        private const uint FileSpecialAccess = 0;
        private const uint FsctlSetSparse = (FileDeviceFileSystem << 16) | (FileSpecialAccess << 14) | (SetSparseFunction << 2);

        // The other hosts leave a hole where nothing was written.
        internal static bool TryMakeSparse(SafeFileHandle File)
            => !IsWindows || NativeWinImports.DeviceIoControl(File, FsctlSetSparse, IntPtr.Zero, 0, null, 0, out _, IntPtr.Zero);

        // Windows sleeps in units of the system timer, 15.6 ms by default, so a wait of a few milliseconds
        // overshoots. The request is per process from Windows 10 2004.
        // Windows 11 may ignore it without a visible window unless the process opts out of timer throttling.
        public static bool BeginHostTimerPeriod()
        {
            if (!IsWindows)
                return false;

            try
            {
                NativeWinImports.PowerThrottlingState Throttling = new NativeWinImports.PowerThrottlingState
                {
                    Version = NativeWinImports.PowerThrottlingCurrentVersion,
                    ControlMask = NativeWinImports.PowerThrottlingExecutionSpeed | NativeWinImports.PowerThrottlingIgnoreTimerResolution,
                    StateMask = 0,
                };
                if (!NativeWinImports.SetProcessInformation(NativeWinImports.CurrentProcess, NativeWinImports.ProcessPowerThrottling, ref Throttling,
                        (uint)Marshal.SizeOf<NativeWinImports.PowerThrottlingState>()))
                    Utils.LogError($"[-] The host may slow this process down while no window is in front: error {Marshal.GetLastPInvokeError()}.");

                return NativeWinImports.timeBeginPeriod(1) == 0;
            }
            catch
            {
                return false;
            }
        }

        // NT: a console child opens a window only when its parent has no console. Otherwise it shares the parent's console and standard handles.
        public static bool ChildConsoleOpensWindow()
        {
            if (!IsWindows)
                return false;

            return NativeWinImports.GetConsoleCP() == 0;
        }
        /// <summary>
        /// returns true for android too.
        /// </summary>
        public static bool IsLinux = RuntimeInformation.IsOSPlatform(OSPlatform.Linux);
        public static readonly string WindowsLibsPath = Path.Combine(AppContext.BaseDirectory, WindowsImageImporter.LibrariesDirectory);
        public static readonly string WindowsLibsWow64Path = Path.Combine(WindowsLibsPath, "SysWOW64");

        private delegate IntPtr GetPebPtr();

        public static string GetWindowsLibPath(string Library, bool IsWow64 = false, BinaryArchitecture Arch = BinaryArchitecture.x64)
        {
            if (string.IsNullOrWhiteSpace(Library))
                return string.Empty;

            if (!Library.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                Library += ".dll";

            bool Wow64View = IsWow64 || Arch == BinaryArchitecture.x86;

            string ShippedPath = Wow64View
                ? WindowsLibsWow64Path
                : WindowsLibsPath;

            string BasePath;

            if (IsWindows)
            {
                string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

                BasePath = Wow64View && Environment.Is64BitOperatingSystem
                    ? Path.Combine(WindowsDir, "SysWOW64")
                    : Path.Combine(WindowsDir, "System32");
            }
            else
            {
                BasePath = ShippedPath;
            }

            string Result = Path.Combine(BasePath, Library);

            if (!File.Exists(Result))
            {
                // The Visual C++ runtimes are not part of Windows, so --install-runtimes puts them in WindowsLibs
                // even on a Windows host, where System32 only has them once a redistributable has been installed.
                if (IsWindows)
                {
                    string Shipped = Path.Combine(ShippedPath, Library);
                    if (File.Exists(Shipped))
                        return Shipped;
                }
                else
                {
                    string Resolved = ResolveShippedLibraryCase(BasePath, Library);
                    if (Resolved != null)
                        return Resolved;
                }

                PrintHighlight($"[-] Windows library not found: {Result}", true);
            }

            return Result;
        }

        private readonly record struct ShippedEntry(string FullPath, bool IsDirectory);

        private readonly record struct ShippedIndex(Dictionary<string, ShippedEntry> Entries, DateTime Written);

        private static readonly Dictionary<string, ShippedIndex> ShippedLibraryIndex = new(StringComparer.Ordinal);
        private static readonly EnumerationOptions ShippedEntryOptions = new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false };

        // Adding, removing or renaming an entry changes the write time of its directory.
        internal static void ForgetChangedShippedDirectories()
        {
            lock (ShippedLibraryIndex)
            {
                foreach (KeyValuePair<string, ShippedIndex> Pair in ShippedLibraryIndex)
                {
                    if (System.IO.Directory.GetLastWriteTimeUtc(Pair.Key) != Pair.Value.Written)
                        ShippedLibraryIndex.Remove(Pair.Key);
                }
            }
        }

        private static string ResolveShippedLibraryCase(string Directory, string FileName)
        {
            ShippedEntry Entry = FindShippedEntry(Directory, FileName);
            return Entry.IsDirectory ? null : Entry.FullPath;
        }

        private static ShippedEntry FindShippedEntry(string Directory, string Name)
        {
            Dictionary<string, ShippedEntry> Index;

            lock (ShippedLibraryIndex)
            {
                if (ShippedLibraryIndex.TryGetValue(Directory, out ShippedIndex Indexed))
                {
                    Index = Indexed.Entries;
                }
                else
                {
                    Index = new Dictionary<string, ShippedEntry>(StringComparer.OrdinalIgnoreCase);
                    DateTime Written = System.IO.Directory.GetLastWriteTimeUtc(Directory);

                    try
                    {
                        FileSystemEnumerable<ShippedEntry> Entries = new FileSystemEnumerable<ShippedEntry>(Directory,
                            static (ref FileSystemEntry Item) => new ShippedEntry(Item.ToFullPath(), Item.IsDirectory), ShippedEntryOptions);
                        foreach (ShippedEntry Entry in Entries)
                            Index[Path.GetFileName(Entry.FullPath)] = Entry;
                    }
                    catch (DirectoryNotFoundException)
                    {
                    }

                    ShippedLibraryIndex[Directory] = new ShippedIndex(Index, Written);
                }
            }

            return Index.TryGetValue(Name, out ShippedEntry Found) ? Found : default;
        }

        public static bool DumpApiSetMap()
        {
            try
            {
                const uint MEM_COMMIT = 0x1000;
                const uint MEM_RESERVE = 0x2000;
                const uint PAGE_READWRITE = 0x04;
                const uint PAGE_EXECUTE_READ = 0x20;
                const uint MEM_COMMIT_STATE = 0x1000;
                const uint PAGE_NOACCESS = 0x01;
                const uint PAGE_GUARD = 0x100;

                byte[] StubX64 = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, 0xC3 };
                byte[] StubX86 = { 0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0xC3 };
                bool IsX64 = IntPtr.Size == 8;
                byte[] Stub = IsX64 ? StubX64 : StubX86;

                IntPtr AllocatedMemory = NativeWinImports.VirtualAlloc(IntPtr.Zero, (UIntPtr)Stub.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (AllocatedMemory == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc failed while allocating memory for the PEB-retrieval code.");

                Marshal.Copy(Stub, 0, AllocatedMemory, Stub.Length);

                if (!NativeWinImports.VirtualProtect(AllocatedMemory, (UIntPtr)Stub.Length, PAGE_EXECUTE_READ, out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect failed while changing protection for the PEB-retrieval code.");

                var PEB = Marshal.GetDelegateForFunctionPointer<GetPebPtr>(AllocatedMemory);
                IntPtr ApiSetMapPtr = PEB() + (IsX64 ? 0x68 : 0x38);

                unsafe
                {
                    IntPtr ApiSetMap = (IntPtr)(IsX64 ? *(ulong*)ApiSetMapPtr : *(uint*)ApiSetMapPtr);

                    if (NativeWinImports.VirtualQuery(ApiSetMap, out var mbi0, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == UIntPtr.Zero)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualQuery failed");

                    IntPtr AllocationBase = mbi0.AllocationBase;

                    long TotalSize = 0;
                    IntPtr Cursor = AllocationBase;

                    while (true)
                    {
                        if (NativeWinImports.VirtualQuery(Cursor, out var mbi, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == UIntPtr.Zero)
                            break;

                        if (mbi.AllocationBase != AllocationBase)
                            break;

                        int RegionSize = (int)(long)mbi.RegionSize;
                        if (RegionSize <= 0)
                            break;

                        TotalSize += RegionSize;
                        Cursor = IntPtr.Add(mbi.BaseAddress, RegionSize);
                    }

                    if (TotalSize <= 0 || TotalSize > 128L * 1024 * 1024)
                        throw new InvalidOperationException("Invalid allocation size");

                    byte[] Dump = new byte[TotalSize];

                    Cursor = AllocationBase;
                    long Offset = 0;

                    while (Offset < TotalSize)
                    {
                        if (NativeWinImports.VirtualQuery(Cursor, out var mbi, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == UIntPtr.Zero)
                            break;

                        if (mbi.AllocationBase != AllocationBase)
                            break;

                        int RegionSize = (int)(long)mbi.RegionSize;
                        if (RegionSize <= 0)
                            break;

                        bool Readable = mbi.State == MEM_COMMIT_STATE &&
                                        (mbi.Protect & PAGE_GUARD) == 0 &&
                                        (mbi.Protect & PAGE_NOACCESS) == 0;

                        if (Readable)
                            Marshal.Copy(mbi.BaseAddress, Dump, (int)Offset, RegionSize);

                        Offset += RegionSize;
                        Cursor = IntPtr.Add(mbi.BaseAddress, RegionSize);
                    }

                    File.WriteAllBytes(BinaryEmulator.ApiSetMapPath, Dump);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool RunSilent(string FileName, string Arguments)
        {
            try
            {
                using var p = new Process();
                p.StartInfo.FileName = FileName;
                p.StartInfo.Arguments = Arguments;
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.CreateNoWindow = true;
                p.StartInfo.RedirectStandardOutput = true;
                p.StartInfo.RedirectStandardError = true;

                p.Start();
                p.WaitForExit();
                return p.ExitCode == 0;
            }
            catch
            {
                return false;
            }
        }

        public static bool VerifyRegDump(string RegDir, bool SilentFinalMsg)
        {
            string[] Files =
            {
                Path.Combine(RegDir, "SYSTEM"),
                Path.Combine(RegDir, "SECURITY"),
                Path.Combine(RegDir, "SOFTWARE"),
                Path.Combine(RegDir, "HARDWARE"),
                Path.Combine(RegDir, "SAM"),
            };

            bool Ok = true;

            foreach (string FilePath in Files)
            {
                if (!File.Exists(FilePath))
                {
                    // HARDWARE is volatile: the kernel builds it at boot, so installation media never carries one.
                    if (FilePath.EndsWith("HARDWARE", StringComparison.OrdinalIgnoreCase))
                    {
                        PrintHighlight("[!] No HARDWARE hive; programs that read HKLM\\HARDWARE will see an empty key.");
                        continue;
                    }

                    PrintHighlight($"[-] Missing registry file: {FilePath}");
                    Ok = false;
                    continue;
                }

                try
                {
                    long Size = new FileInfo(FilePath).Length;
                    if (Size <= 0)
                    {
                        PrintHighlight($"[-] Empty registry file: {FilePath}");
                        Ok = false;
                    }
                }
                catch
                {
                    PrintHighlight($"[-] Failed to validate registry file: {FilePath}");
                    Ok = false;
                }
            }

            if (!SilentFinalMsg)
            {
                if (Ok)
                    PrintHighlight("[*] Registry dump is ready.");
                else
                    PrintHighlight("[-] Registry dump is incomplete.");
            }

            return Ok;
        }

        public static bool DumpReg(string RegDir)
        {
            try
            {
                Directory.CreateDirectory(RegDir);

                RunSilent("reg", $"save HKLM\\SYSTEM \"{Path.Combine(RegDir, "SYSTEM")}\" /y");
                RunSilent("reg", $"save HKLM\\SECURITY \"{Path.Combine(RegDir, "SECURITY")}\" /y");
                RunSilent("reg", $"save HKLM\\SOFTWARE \"{Path.Combine(RegDir, "SOFTWARE")}\" /y");
                RunSilent("reg", $"save HKLM\\HARDWARE \"{Path.Combine(RegDir, "HARDWARE")}\" /y");
                RunSilent("reg", $"save HKLM\\SAM \"{Path.Combine(RegDir, "SAM")}\" /y");

                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool RunAdminWait(string Arguments, out int ExitCode)
        {
            ExitCode = -1;

            string ExePath = Environment.ProcessPath ?? string.Empty;
            if (string.IsNullOrEmpty(ExePath))
                return false;

            ProcessStartInfo StartInfo = new ProcessStartInfo
            {
                FileName = ExePath,
                Arguments = Arguments,
                UseShellExecute = true,
                Verb = "runas"
            };

            try
            {
                using Process p = Process.Start(StartInfo);
                if (p == null)
                    return false;

                p.WaitForExit();
                ExitCode = p.ExitCode;
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool IsAdmin()
        {
            if (!IsWindows)
                return false;

#pragma warning disable
            using WindowsIdentity Identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal Principal = new WindowsPrincipal(Identity);
            return Principal.IsInRole(WindowsBuiltInRole.Administrator);
#pragma warning restore
        }

        internal static string QuoteCommandLineArg(string Arg)
        {
            if (Arg == null)
                return "\"\"";
            bool NeedsQuotes = Arg.Length == 0 || Arg.Any(Ch => char.IsWhiteSpace(Ch) || Ch == '"');
            if (!NeedsQuotes)
                return Arg;

            StringBuilder Builder = new StringBuilder();
            Builder.Append('"');

            int Backslashes = 0;
            foreach (char Ch in Arg)
            {
                if (Ch == '\\')
                {
                    Backslashes++;
                    continue;
                }

                if (Ch == '"')
                {
                    Builder.Append('\\', Backslashes * 2 + 1);
                    Builder.Append('"');
                    Backslashes = 0;
                    continue;
                }

                if (Backslashes != 0)
                {
                    Builder.Append('\\', Backslashes);
                    Backslashes = 0;
                }

                Builder.Append(Ch);
            }

            if (Backslashes != 0)
                Builder.Append('\\', Backslashes * 2);

            Builder.Append('"');
            return Builder.ToString();
        }

        private const int ConsoleFilterChunkBytes = 1 << 16;
        private const int MaxSafeConsoleSequenceBytes = 256;

        private static ReadOnlySpan<byte> ConsoleHexDigits => "0123456789ABCDEF"u8;
        private static ReadOnlySpan<byte> SafeConsoleCsiFinals => "mABCDEFGHfdsu`JKX@PLM"u8;
        private static readonly System.Buffers.SearchValues<byte> CsiParameterBytes = System.Buffers.SearchValues.Create("0123456789;:"u8);

        private enum ConsoleParseState
        {
            Ground,
            Utf8,
            Escape,
            EscapeIntermediate,
            Csi,
            CsiDiscard,
            ControlString
        }

        private sealed class ConsoleFilter
        {
            public ConsoleParseState State;
            public readonly byte[] Pending = new byte[MaxSafeConsoleSequenceBytes];
            public int PendingLength;
        }

        private static int WriteEscapedConsoleByte(Span<byte> Destination, byte Value)
        {
            Destination[0] = (byte)'\\';
            switch (Value)
            {
                case 0x07:
                    Destination[1] = (byte)'a';
                    return 2;

                case 0x08:
                    Destination[1] = (byte)'b';
                    return 2;

                case 0x0D:
                    Destination[1] = (byte)'r';
                    return 2;

                default:
                    Destination[1] = (byte)'x';
                    Destination[2] = ConsoleHexDigits[Value >> 4];
                    Destination[3] = ConsoleHexDigits[Value & 0xF];
                    return 4;
            }
        }

        private static int WriteEscapedConsoleBytes(ReadOnlySpan<byte> Source, Span<byte> Destination)
        {
            int Written = 0;
            foreach (byte Value in Source)
                Written += WriteEscapedConsoleByte(Destination.Slice(Written), Value);

            return Written;
        }

        // Refuse anything that makes the terminal reply, changes input encoding or switches screen mode.
        private static bool IsSafeConsoleCsi(ReadOnlySpan<byte> Sequence)
        {
            byte Final = Sequence[^1];
            ReadOnlySpan<byte> Parameters = Sequence[2..^1];

            if (!Parameters.IsEmpty && Parameters[0] == (byte)'?')
            {
                ReadOnlySpan<byte> Mode = Parameters.Slice(1);
                return (Final == (byte)'h' || Final == (byte)'l') && (Mode.SequenceEqual("25"u8) || Mode.SequenceEqual("2026"u8));
            }

            if (Parameters.IndexOfAnyExcept(CsiParameterBytes) >= 0 || !SafeConsoleCsiFinals.Contains(Final))
                return false;

            if (Final == (byte)'J')
            {
                for (ReadOnlySpan<byte> Rest = Parameters; ;)
                {
                    int End = Rest.IndexOf((byte)';');
                    if ((End < 0 ? Rest : Rest[..End]).TrimStart((byte)'0').SequenceEqual("3"u8))
                        return false;
                    if (End < 0)
                        break;
                    Rest = Rest[(End + 1)..];
                }
            }

            return Final == (byte)'m' || !Parameters.Contains((byte)':');
        }

        private static bool TerminalResetRegistered;

        // A hidden cursor and an open synchronized update outlive Brovan on the host terminal.
        private static void NoteTerminalMode(ReadOnlySpan<byte> Sequence)
        {
            if (TerminalResetRegistered || (!Sequence.SequenceEqual("\x1b[?25l"u8) && !Sequence.SequenceEqual("\x1b[?2026h"u8)))
                return;

            TerminalResetRegistered = true;
            AppDomain.CurrentDomain.ProcessExit += ResetTerminalModes;
        }

        private static void ResetTerminalModes(object Sender, EventArgs Args)
        {
            try
            {
                Stdout?.Write("\x1b[?2026l\x1b[?25h"u8);
                Stdout?.Flush();
            }
            catch (IOException Ex)
            {
                LogError($"Host terminal modes could not be reset: {Ex.Message}");
            }
        }

        private static int FilterGroundConsoleByte(ConsoleFilter Filter, byte Value, Span<byte> Destination, bool AllowSafeControls)
        {
            if ((Value >= 0x20 && Value <= 0x7E) || Value == (byte)'\t' || Value == (byte)'\n' ||
                (AllowSafeControls && (Value == (byte)'\r' || Value == (byte)'\b')))
            {
                Destination[0] = Value;
                return 1;
            }

            if (Value >= 0xC2 && Value <= 0xF4)
            {
                Filter.State = ConsoleParseState.Utf8;
                Filter.Pending[0] = Value;
                Filter.PendingLength = 1;
                return 0;
            }

            if (AllowSafeControls && Value == 0x1B)
            {
                Filter.State = ConsoleParseState.Escape;
                return 0;
            }

            return WriteEscapedConsoleByte(Destination, Value);
        }

        private static int EndRefusedConsoleSequence(ConsoleFilter Filter, byte Value, Span<byte> Destination, bool AllowSafeControls)
        {
            if (Value == 0x1B)
            {
                Filter.State = ConsoleParseState.Escape;
                return 0;
            }

            Filter.State = ConsoleParseState.Ground;
            return Value >= 0x30 && Value <= 0x7E ? 0 : FilterGroundConsoleByte(Filter, Value, Destination, AllowSafeControls);
        }

        private static int FilterConsoleByte(ConsoleFilter Filter, byte Value, Span<byte> Destination, bool AllowSafeControls)
        {
            switch (Filter.State)
            {
                case ConsoleParseState.Utf8:
                {
                    // Pending is always a valid prefix, so only the new byte can break it.
                    Filter.Pending[Filter.PendingLength] = Value;
                    ReadOnlySpan<byte> Character = Filter.Pending.AsSpan(0, Filter.PendingLength + 1);
                    OperationStatus Status = Rune.DecodeFromUtf8(Character, out Rune Decoded, out _);
                    if (Status == OperationStatus.NeedMoreData)
                    {
                        Filter.PendingLength++;
                        return 0;
                    }

                    Filter.State = ConsoleParseState.Ground;
                    if (Status == OperationStatus.Done)
                    {
                        if (Rune.IsControl(Decoded))
                            return WriteEscapedConsoleBytes(Character, Destination);

                        Character.CopyTo(Destination);
                        return Character.Length;
                    }

                    int Written = WriteEscapedConsoleBytes(Filter.Pending.AsSpan(0, Filter.PendingLength), Destination);
                    return Written + FilterGroundConsoleByte(Filter, Value, Destination.Slice(Written), AllowSafeControls);
                }

                case ConsoleParseState.Escape:
                    if (Value == (byte)'[')
                    {
                        Filter.State = ConsoleParseState.Csi;
                        Filter.Pending[0] = 0x1B;
                        Filter.Pending[1] = Value;
                        Filter.PendingLength = 2;
                        return 0;
                    }

                    if (Value == (byte)']' || Value == (byte)'P' || Value == (byte)'X' || Value == (byte)'^' || Value == (byte)'_')
                    {
                        Filter.State = ConsoleParseState.ControlString;
                        return 0;
                    }

                    if (Value == (byte)'7' || Value == (byte)'8')
                    {
                        Filter.State = ConsoleParseState.Ground;
                        Destination[0] = 0x1B;
                        Destination[1] = Value;
                        return 2;
                    }

                    if (Value >= 0x20 && Value <= 0x2F)
                    {
                        Filter.State = ConsoleParseState.EscapeIntermediate;
                        return 0;
                    }

                    return EndRefusedConsoleSequence(Filter, Value, Destination, AllowSafeControls);

                case ConsoleParseState.EscapeIntermediate:
                    return Value >= 0x20 && Value <= 0x2F ? 0 : EndRefusedConsoleSequence(Filter, Value, Destination, AllowSafeControls);

                case ConsoleParseState.Csi:
                    if (Value >= 0x20 && Value <= 0x3F)
                    {
                        if (Filter.PendingLength == Filter.Pending.Length - 1)
                            Filter.State = ConsoleParseState.CsiDiscard;
                        else
                            Filter.Pending[Filter.PendingLength++] = Value;

                        return 0;
                    }

                    if (Value >= 0x40 && Value <= 0x7E)
                    {
                        Filter.State = ConsoleParseState.Ground;
                        Filter.Pending[Filter.PendingLength++] = Value;
                        ReadOnlySpan<byte> Sequence = Filter.Pending.AsSpan(0, Filter.PendingLength);
                        if (!IsSafeConsoleCsi(Sequence))
                            return 0;

                        NoteTerminalMode(Sequence);
                        Sequence.CopyTo(Destination);
                        return Sequence.Length;
                    }

                    return EndRefusedConsoleSequence(Filter, Value, Destination, AllowSafeControls);

                case ConsoleParseState.CsiDiscard:
                    return Value >= 0x20 && Value <= 0x3F ? 0 : EndRefusedConsoleSequence(Filter, Value, Destination, AllowSafeControls);

                case ConsoleParseState.ControlString:
                    if (Value == 0x07)
                        Filter.State = ConsoleParseState.Ground;
                    else if (Value == 0x1B)
                        Filter.State = ConsoleParseState.Escape;

                    return 0;

                default:
                    return FilterGroundConsoleByte(Filter, Value, Destination, AllowSafeControls);
            }
        }

        // With safe controls on, refused escape sequences are dropped whole, not escaped, so a program that tracks
        // the cursor keeps its layout.
        private static void WriteFilteredConsoleBytes(ConsoleFilter Filter, ReadOnlySpan<byte> Data, Stream Output, bool AllowSafeControls)
        {
            byte[] Rented = ArrayPool<byte>.Shared.Rent(ConsoleFilterChunkBytes);
            try
            {
                Span<byte> Buffer = Rented.AsSpan(0, ConsoleFilterChunkBytes);
                int Used = 0;

                while (!Data.IsEmpty)
                {
                    if (Buffer.Length - Used < MaxSafeConsoleSequenceBytes)
                    {
                        Output.Write(Buffer.Slice(0, Used));
                        Used = 0;
                    }

                    Span<byte> Room = Buffer.Slice(Used);
                    int Written = 0;
                    int Consumed = Filter.State switch
                    {
                        ConsoleParseState.Ground => FilterGroundToken(Filter, Data, Room, AllowSafeControls, out Written),
                        ConsoleParseState.ControlString => SkipControlString(Data),
                        _ => 0
                    };

                    if (Consumed == 0)
                    {
                        Written = FilterConsoleByte(Filter, Data[0], Room, AllowSafeControls);
                        Consumed = 1;
                    }

                    Used += Written;
                    Data = Data.Slice(Consumed);
                }

                Output.Write(Buffer.Slice(0, Used));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        // Fast path. Must give the same output as FilterConsoleByte, and returns 0 to leave the input to it.
        private static int FilterGroundToken(ConsoleFilter Filter, ReadOnlySpan<byte> Data, Span<byte> Destination, bool AllowSafeControls, out int Written)
        {
            Written = 0;
            byte Value = Data[0];
            if (Value >= 0x20 && Value != 0x7F)
            {
                Written = TakeSafeText(Data, Destination);
                if (Written != 0)
                    return Written;
            }

            if (Value >= 0x80)
            {
                OperationStatus Status = Rune.DecodeFromUtf8(Data, out Rune Character, out int Length);
                if (Status == OperationStatus.NeedMoreData)
                    return 0;

                if (Status == OperationStatus.Done && !Rune.IsControl(Character))
                {
                    Data.Slice(0, Length).CopyTo(Destination);
                    Written = Length;
                    return Length;
                }

                for (int i = 0; i < Length; i++)
                    Written += WriteEscapedConsoleByte(Destination.Slice(Written), Data[i]);

                return Length;
            }

            return Value == 0x1B && AllowSafeControls ? FilterCompleteEscape(Data, Destination, out Written, Filter) : 0;
        }

        private static int FilterCompleteEscape(ReadOnlySpan<byte> Data, Span<byte> Destination, out int Written, ConsoleFilter Filter)
        {
            Written = 0;
            if (Data.Length < 2)
                return 0;

            byte Type = Data[1];
            if (Type == (byte)'[')
            {
                bool Discard = false;
                for (int i = 2; i < Data.Length; i++)
                {
                    byte Value = Data[i];
                    if (Value >= 0x20 && Value <= 0x3F)
                    {
                        Discard |= i >= MaxSafeConsoleSequenceBytes - 1;
                        continue;
                    }

                    if (Value < 0x40 || Value > 0x7E)
                        return i;

                    ReadOnlySpan<byte> Sequence = Data.Slice(0, i + 1);
                    if (!Discard && IsSafeConsoleCsi(Sequence))
                    {
                        NoteTerminalMode(Sequence);
                        Sequence.CopyTo(Destination);
                        Written = Sequence.Length;
                    }

                    return i + 1;
                }

                return 0;
            }

            if (Type == (byte)']' || Type == (byte)'P' || Type == (byte)'X' || Type == (byte)'^' || Type == (byte)'_')
            {
                int End = Data.Slice(2).IndexOfAny((byte)0x07, (byte)0x1B);
                if (End < 0)
                {
                    Filter.State = ConsoleParseState.ControlString;
                    return Data.Length;
                }

                return Data[2 + End] == 0x07 ? End + 3 : End + 2;
            }

            if (Type == (byte)'7' || Type == (byte)'8')
            {
                Destination[0] = 0x1B;
                Destination[1] = Type;
                Written = 2;
                return 2;
            }

            if (Type >= 0x20 && Type <= 0x2F)
            {
                for (int i = 2; i < Data.Length; i++)
                {
                    byte Value = Data[i];
                    if (Value < 0x20 || Value > 0x2F)
                        return Value >= 0x30 && Value <= 0x7E ? i + 1 : i;
                }

                return 0;
            }

            return Type >= 0x30 && Type <= 0x7E ? 2 : 1;
        }

        private static readonly System.Buffers.SearchValues<byte> ConsoleControlBytes = System.Buffers.SearchValues.Create(
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x7F"u8);

        private static int TakeSafeText(ReadOnlySpan<byte> Data, Span<byte> Destination)
        {
            ReadOnlySpan<byte> Run = Data.Slice(0, Math.Min(Data.Length, Destination.Length));
            int End = Run.IndexOfAny(ConsoleControlBytes);
            if (End >= 0)
                Run = Run.Slice(0, End);

            int Length = Run.Length;
            if (Run.IndexOfAnyInRange((byte)0x80, (byte)0xFF) >= 0 && (!System.Text.Unicode.Utf8.IsValid(Run) || HasUtf8C1(Run)))
            {
                Length = 0;
                while (Length < Run.Length)
                {
                    if (Run[Length] < 0x80)
                    {
                        Length++;
                        continue;
                    }

                    if (Rune.DecodeFromUtf8(Run.Slice(Length), out Rune Character, out int Size) != OperationStatus.Done || Rune.IsControl(Character))
                        break;

                    Length += Size;
                }
            }

            Run.Slice(0, Length).CopyTo(Destination);
            return Length;
        }

        // C1 controls U+0080 to U+009F are C2 80 to C2 9F in UTF-8.
        private static bool HasUtf8C1(ReadOnlySpan<byte> Text)
        {
            for (int At = Text.IndexOf((byte)0xC2); At >= 0 && At + 1 < Text.Length; )
            {
                if (Text[At + 1] <= 0x9F)
                    return true;

                int Next = Text.Slice(At + 1).IndexOf((byte)0xC2);
                At = Next < 0 ? -1 : At + 1 + Next;
            }

            return false;
        }

        private static int SkipControlString(ReadOnlySpan<byte> Data)
        {
            int End = Data.IndexOfAny((byte)0x07, (byte)0x1B);
            return End < 0 ? Data.Length : End;
        }

        private static Stream Stdout = null;
        private static Stream Stderr = null;
        private static readonly ConsoleFilter StdoutFilter = new ConsoleFilter();
        private static readonly ConsoleFilter StderrFilter = new ConsoleFilter();

        // Reads only on demand, so a child that inherits host stdin sees every byte this process did not ask for.
        public static class HostStreamInput
        {
            private const int FilePipeLocalInformation = 24;
            private const int FilePipeLocalInformationBytes = 0x28;
            private const int NamedPipeStateOffset = 0x20;
            private const uint FilePipeClosingState = 4;
            private const short PollIn = 0x1;
            private const short PollHangUp = 0x10;

            private static readonly object Gate = new object();
            private static readonly SemaphoreSlim Demand = new SemaphoreSlim(0);
            private static TaskCompletionSource ChangeSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            private static WakeSignal Wake;
            private static Thread Reader;
            private static byte[] Buffer;
            private static int Offset;
            private static int Count;
            private static bool HostEnded;
            private static bool ReadQueued;
            private static bool QueryQueued;
            private static bool StateFresh;
            private static bool WriterClosed;

            // Read before checking the state, so a change before the park still completes it.
            public static Task NextChange => Volatile.Read(ref ChangeSignal).Task;

            public static int Peek(Span<byte> Destination, out int Available, out bool Ended)
            {
                lock (Gate)
                {
                    Available = Count;
                    Ended = HostEnded && Count == 0;
                    int Copied = Math.Min(Destination.Length, Count);
                    if (Copied != 0)
                        Buffer.AsSpan(Offset, Copied).CopyTo(Destination);

                    return Copied;
                }
            }

            public static void Skip(int Bytes)
            {
                lock (Gate)
                {
                    Bytes = Math.Min(Bytes, Count);
                    Offset += Bytes;
                    Count -= Bytes;
                }
            }

            public static void Request(WakeSignal Signal)
            {
                Volatile.Write(ref Wake, Signal);
                lock (Gate)
                {
                    if (Count != 0 || HostEnded || ReadQueued)
                        return;

                    ReadQueued = true;
                    StartReader();
                }

                Demand.Release();
            }

            public static bool TryTakeWriterState(out bool Closed)
            {
                lock (Gate)
                {
                    Closed = WriterClosed;
                    if (!WriterClosed && !StateFresh)
                        return false;

                    StateFresh = false;
                    return true;
                }
            }

            // NT: the query waits behind a synchronous read of the same file, so the reader thread runs it between reads.
            public static void RequestWriterState(WakeSignal Signal)
            {
                Volatile.Write(ref Wake, Signal);
                lock (Gate)
                {
                    if (Count == 0 || HostEnded || QueryQueued)
                        return;

                    QueryQueued = true;
                    StartReader();
                }

                Demand.Release();
            }

            private static void StartReader()
            {
                if (Reader != null)
                    return;

                Buffer = new byte[Brovan.Core.Settings.MemoryBudget.HostStreamInputBytes];
                Reader = new Thread(ReadHost) { IsBackground = true, Name = "Brovan stdin reader" };
                Reader.Start();
            }

            private static void SignalChange()
            {
                TaskCompletionSource Previous = Interlocked.Exchange(ref ChangeSignal, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
                Previous.TrySetResult();
                Volatile.Read(ref Wake)?.Bump();
            }

            private static unsafe bool IsHostWriterClosed()
            {
                if (IsWindows)
                {
                    byte* Information = stackalloc byte[FilePipeLocalInformationBytes];
                    ulong* IoStatus = stackalloc ulong[2];
                    IntPtr Handle = NativeWinImports.GetStdHandle(NativeWinImports.StdInputHandle);
                    int Status = NativeWinImports.NtQueryInformationFile(Handle, IoStatus, Information, FilePipeLocalInformationBytes, FilePipeLocalInformation);
                    return Status >= 0 && *(uint*)(Information + NamedPipeStateOffset) == FilePipeClosingState;
                }

                NativeUnixImports.PollFd Entry = new NativeUnixImports.PollFd { Descriptor = 0, Events = PollIn };
                return NativeUnixImports.Poll(&Entry, 1, 0) > 0 && (Entry.ReturnedEvents & PollHangUp) != 0;
            }

            private static void ReadHost()
            {
                Stream Input = null;
                bool Live = true;
                while (Live)
                {
                    Demand.Wait();

                    bool Query, Read;
                    lock (Gate)
                    {
                        Query = QueryQueued;
                        Read = ReadQueued;
                    }

                    if (Query)
                    {
                        bool Closed = IsHostWriterClosed();
                        lock (Gate)
                        {
                            QueryQueued = false;
                            StateFresh = true;
                            WriterClosed |= Closed;
                        }

                        SignalChange();
                    }

                    if (!Read)
                        continue;

                    int Got;
                    try
                    {
                        Input ??= Console.OpenStandardInput();
                        Got = Input.Read(Buffer, 0, Buffer.Length);
                    }
                    catch (IOException Ex)
                    {
                        LogError($"Host standard input stopped: {Ex.Message}");
                        Got = 0;
                    }

                    Live = Got > 0;
                    lock (Gate)
                    {
                        ReadQueued = false;
                        Offset = 0;
                        Count = Live ? Got : 0;
                        HostEnded = !Live;
                        StateFresh = false;
                        WriterClosed |= !Live;
                    }

                    SignalChange();
                }
            }
        }

        public static class HostConsoleInput
        {
            private static readonly System.Collections.Concurrent.ConcurrentQueue<HostInputEvent> Events = new();
            private static readonly SemaphoreSlim Available = new SemaphoreSlim(0);
            private static TaskCompletionSource InputSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            private static volatile bool Producing;
            private static volatile bool InputEnded;
            private static bool OverflowReported;

            public static bool Active => Producing;

            public static bool Ended => InputEnded;

            // Read before checking for input, so input that arrives before the park still completes this task.
            public static Task NextInput => Volatile.Read(ref InputSignal).Task;

            public static void MarkProducing() => Producing = true;

            public static bool TryTake(out HostInputEvent Event)
            {
                Event = default;
                if (!Available.Wait(0))
                    return false;

                if (Events.TryDequeue(out Event))
                    return true;

                Available.Release();
                return false;
            }

            public static bool Take(out HostInputEvent Event)
            {
                Available.Wait();
                if (Events.TryDequeue(out Event))
                    return true;

                Available.Release();
                return false;
            }

            public static bool TryPeek(out HostInputEvent Event) => Events.TryPeek(out Event);

            public static bool Post(in HostInputEvent Event)
            {
                if (!HasRoom(1))
                    return false;

                Enqueue(in Event);
                Publish(1);
                return true;
            }

            // Reserve room for key-up so a press is never split.
            public static bool PostKey(HostInputEvent Key)
            {
                if (!HasRoom(Key.KeyDown ? 2 : 1))
                    return false;

                Core.Emulation.OS.Windows.Win32k.Win32kHelper.CompleteHostKey(ref Key);
                Enqueue(in Key);
                Publish(1);
                return true;
            }

            public static bool PostKeyPress(ushort VirtualKey, char Character, uint ControlKeyState)
            {
                if (!HasRoom(2))
                    return false;

                EnqueuePress(VirtualKey, Character, ControlKeyState);
                Publish(2);
                return true;
            }

            public static bool PostText(ReadOnlySpan<char> Text)
            {
                if (Text.IsEmpty || !HasRoom(Text.Length * 2))
                    return false;

                foreach (char Character in Text)
                    EnqueuePress(0, Character, 0);

                Publish(Text.Length * 2);
                return true;
            }

            private static void EnqueuePress(ushort VirtualKey, char Character, uint ControlKeyState)
            {
                HostInputEvent Down = HostInputEvent.Key(true, VirtualKey, Character, ControlKeyState);
                Core.Emulation.OS.Windows.Win32k.Win32kHelper.CompleteHostKey(ref Down);
                HostInputEvent Up = Down;
                Up.KeyDown = false;

                Enqueue(in Down);
                Enqueue(in Up);
            }

            private static void Publish(int Count)
            {
                Available.Release(Count);
                SignalInput();
            }

            private static bool HasRoom(int Count)
            {
                int Limit = Core.Settings.MemoryBudget.ConsoleInputRecords;
                if (Events.Count + Count <= Limit)
                    return true;

                if (!OverflowReported)
                {
                    OverflowReported = true;
                    LogError($"Host console input dropped events, the guest has not read {Limit} queued events.");
                }

                return false;
            }

            private static void Enqueue(in HostInputEvent Event) => Events.Enqueue(Event);

            public static void SignalInput()
            {
                TaskCompletionSource Previous = Interlocked.Exchange(ref InputSignal, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
                Previous.TrySetResult();
                HostEventQueue.WakeSignal?.Bump();
            }

            public static void End()
            {
                InputEnded = true;
                Available.Release();
                SignalInput();
            }
        }

        private static void ConsoleWrite(ReadOnlySpan<byte> Data, Stream Output, ConsoleFilter Filter, GuestConsoleOutputMode Mode)
        {
            if (Data.Length == 0)
                return;

            switch (Mode)
            {
                case GuestConsoleOutputMode.Suppressed:
                    return;

                case GuestConsoleOutputMode.Raw:
                    Output.Write(Data);
                    Output.Flush();
                    return;

                case GuestConsoleOutputMode.LightEscaped:
                    WriteFilteredConsoleBytes(Filter, Data, Output, true);
                    Output.Flush();
                    return;

                case GuestConsoleOutputMode.Escaped:
                default:
                    WriteFilteredConsoleBytes(Filter, Data, Output, false);
                    Output.Flush();
                    return;
            }
        }

        public static void ConsoleWrite(byte[] Data, GuestConsoleOutputMode Mode)
        {
            if (Data == null)
                return;

            ConsoleWrite(Data.AsSpan(), Mode);
        }

        public static void ConsoleWrite(ReadOnlySpan<byte> Data, GuestConsoleOutputMode Mode, bool StandardError = false)
        {
            if (StandardError)
            {
                Stderr ??= Console.OpenStandardError();
                ConsoleWrite(Data, Stderr, StderrFilter, Mode);
                return;
            }

            Stdout ??= Console.OpenStandardOutput();
            ConsoleWrite(Data, Stdout, StdoutFilter, Mode);
        }

        public static class IO
        {
            private static readonly object DriveMapLock = new();
            private static readonly Dictionary<char, string> DriveMappings = new();
            private static readonly HashSet<string> AllowedRoots = new(IsWindows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            private static readonly HashSet<string> ReadOnlyRoots = new(IsWindows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            private static readonly Dictionary<string, string> LinuxMountMappings = new(StringComparer.Ordinal);
            private static readonly Dictionary<string, WindowsMount> WindowsMountMappings = new(StringComparer.OrdinalIgnoreCase);

            private readonly record struct WindowsMount(string HostRoot, string[] Excluded);

            internal readonly record struct TrimEntry(string Path, long Bytes, DateTime WrittenUtc);

            internal static void TrimToBudget(List<TrimEntry> Entries, long Budget, TimeSpan Grace, Func<TrimEntry, bool> Delete)
            {
                long Total = 0;
                foreach (TrimEntry Entry in Entries)
                    Total += Entry.Bytes;

                if (Total <= Budget)
                    return;

                Entries.Sort((a, b) => a.WrittenUtc.CompareTo(b.WrittenUtc));
                DateTime Newest = DateTime.UtcNow - Grace;
                foreach (TrimEntry Entry in Entries)
                {
                    if (Total <= Budget)
                        break;

                    if (Entry.WrittenUtc > Newest)
                        continue;

                    if (Delete(Entry))
                        Total -= Entry.Bytes;
                }
            }

            internal static List<TrimEntry> FilesToTrim(string Directory, string Pattern)
            {
                FileInfo[] Files = new DirectoryInfo(Directory).GetFiles(Pattern);
                List<TrimEntry> Entries = new List<TrimEntry>(Files.Length);
                foreach (FileInfo File in Files)
                    Entries.Add(new TrimEntry(File.FullName, File.Length, File.LastWriteTimeUtc));

                return Entries;
            }

            public static string VirtualFileSystemRoot = Path.Combine(AppContext.BaseDirectory, "VirtualFS");
            public static string LinuxVirtualFileSystemRoot = Path.Combine(VirtualFileSystemRoot, "Linux");
            public static string LinuxCurrentDirectory = "/";
            public static string DefaultDriveLetter = "C";

            // Redirection is per guest thread, so each syscall sets it on the host thread that runs it.
            [ThreadStatic] private static byte t_wow64FileRedirect;
            public static bool Wow64FileRedirectDefault;

            public static bool Wow64FileRedirect
            {
                get => t_wow64FileRedirect == 0 ? Wow64FileRedirectDefault : t_wow64FileRedirect == 1;
                set => t_wow64FileRedirect = value ? (byte)1 : (byte)2;
            }

            // A name belongs to one of them.
            internal static SystemCopyChoice[] SystemCopies;

            // Made once per process, at start or at the first guest open of one of its names.
            internal sealed class SystemCopyChoice
            {
                private const int Undecided = 0;
                private const int VirtualCopies = 1;
                private const int SystemFiles = 2;

                private readonly HashSet<string> Names;
                private readonly Func<bool> DecideSystem;
                private readonly Action<bool> Decided;
                private int State;

                // Decided runs once, in the thread whose freeze won.
                internal SystemCopyChoice(HashSet<string> Names, Func<bool> DecideSystem, Action<bool> Decided)
                {
                    this.Names = Names;
                    this.DecideSystem = DecideSystem;
                    this.Decided = Decided;
                }

                internal bool? UsesSystemCopies => Volatile.Read(ref State) switch
                {
                    VirtualCopies => false,
                    SystemFiles => true,
                    _ => null,
                };

                internal bool TryDecide(bool UseSystem) =>
                    Interlocked.CompareExchange(ref State, UseSystem ? SystemFiles : VirtualCopies, Undecided) == Undecided;

                internal bool Covers(ReadOnlySpan<char> Name) => Names.GetAlternateLookup<ReadOnlySpan<char>>().Contains(Name);

                // Answers with the state that won, which another thread can have set.
                internal bool Freeze()
                {
                    if (Volatile.Read(ref State) == Undecided)
                    {
                        bool UseSystem = DecideSystem();
                        if (TryDecide(UseSystem))
                            Decided(UseSystem);
                    }

                    return Volatile.Read(ref State) == SystemFiles;
                }
            }

            public static void BeginGuest(BinaryFormat Format, BinaryArchitecture Architecture)
            {
                Wow64FileRedirectDefault = Format == BinaryFormat.PE && Architecture == BinaryArchitecture.x86;
                SystemCopies = null;

                if (Format == BinaryFormat.PE && !IsWindows)
                    UseImportedSystemRoot();
            }

            private static bool SystemRootReported;

            // An import can run in a live process, so each guest looks for the imported C:\Windows again.
            private static void UseImportedSystemRoot()
            {
                string Root = WindowsImageImporter.FindSystemRoot(AppContext.BaseDirectory, out bool Current);
                string Problem = null;

                if (Root == null)
                {
                    RemoveWindowsMountMapping(WindowsDirectoryPath);
                    Problem = "have no SystemRoot";
                }
                else if (!SetWindowsMountMapping(WindowsDirectoryPath, Root, WindowsImageImporter.LibraryFolders))
                {
                    Problem = "have a SystemRoot that could not be mounted";
                }
                else if (!Current)
                {
                    Problem = "have an older SystemRoot";
                }

                if (Problem != null && !SystemRootReported)
                {
                    SystemRootReported = true;
                    Utils.LogError($"[IO] The imported Windows files {Problem}. Import Windows again to update the registry, file dialogs and other parts that read C:\\Windows.");
                }

                ForgetChangedShippedDirectories();
            }

            private const string WindowsDirectoryPath = "C:\\Windows";
            private const string System32WindowsPath = "C:\\Windows\\System32";
            private const string SysWow64WindowsPath = "C:\\Windows\\SysWOW64";
            private const string SysnativeWindowsPath = "C:\\Windows\\Sysnative";

            private static readonly string[] Wow64RedirectExclusions =
            {
                "catroot", "catroot2", "driverstore", "drivers\\etc", "logfiles", "spool"
            };

            private static readonly char[] WindowsPathSeparators = { '\\', '/' };

            private const uint GENERIC_WRITE = 0x40000000;
            private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
            private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
            private const uint FSCTL_GET_REPARSE_POINT = 0x000900A8;
            private const uint FSCTL_SET_REPARSE_POINT = 0x000900A4;
            private const uint IO_REPARSE_TAG_LX_SYMLINK = 0xA000001D;
            private const uint LX_SYMLINK_VERSION = 2;
            private const int LX_SYMLINK_HEADER_SIZE = 12;
            private const int MAXIMUM_REPARSE_DATA_BUFFER_SIZE = 16 * 1024;
            private const int MaximumSymlinkHops = 40;

            static IO()
            {
                EnsureDriveMapping('C', Path.Combine(VirtualFileSystemRoot, "C"));
                EnsureDriveMapping('E', Path.Combine(VirtualFileSystemRoot, "E"));
                EnsureLinuxMountMapping("/", LinuxVirtualFileSystemRoot);

                try
                {
                    Directory.CreateDirectory(VirtualFileSystemRoot);
                    Directory.CreateDirectory(LinuxVirtualFileSystemRoot);
                    EnsureLinuxBaseFilesystem(LinuxVirtualFileSystemRoot);
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[IO] Failed to create the Virtual File System: {ex.Message}");
                }

                RefreshAllowedRoots();
            }

            private static void EnsureLinuxBaseFilesystem(string Root)
            {
                if (string.IsNullOrWhiteSpace(Root))
                    return;

                string[] Directories =
                {
                    "bin",
                    "boot",
                    "dev",
                    "etc",
                    "home",
                    "home/brovan",
                    "lib",
                    "lib64",
                    "media",
                    "mnt",
                    "opt",
                    "proc",
                    "root",
                    "run",
                    "sbin",
                    "srv",
                    "sys",
                    "tmp",
                    "usr",
                    "usr/bin",
                    "usr/lib",
                    "usr/lib64",
                    "usr/local",
                    "usr/local/bin",
                    "usr/sbin",
                    "var",
                    "var/cache",
                    "var/lib",
                    "var/log",
                    "var/run",
                    "var/tmp"
                };

                foreach (string DirectoryPath in Directories)
                    CreateLinuxDirectoryIfMissing(Root, DirectoryPath);

                WriteLinuxTextFileIfMissing(Root, "etc/passwd",
                    "root:x:0:0:root:/root:/bin/sh\n" +
                    "brovan:x:1000:1000:Brovan User:/home/brovan:/bin/sh\n" +
                    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n");

                WriteLinuxTextFileIfMissing(Root, "etc/group",
                    "root:x:0:\n" +
                    "brovan:x:1000:brovan\n" +
                    "nogroup:x:65534:\n");

                WriteLinuxTextFileIfMissing(Root, "etc/shadow",
                    "root:*:19700:0:99999:7:::\n" +
                    "brovan:*:19700:0:99999:7:::\n" +
                    "nobody:*:19700:0:99999:7:::\n");

                WriteLinuxTextFileIfMissing(Root, "etc/gshadow",
                    "root:*::\n" +
                    "brovan:*::brovan\n" +
                    "nogroup:*::\n");

                WriteLinuxTextFileIfMissing(Root, "etc/hostname", "brovan\n");

                WriteLinuxTextFileIfMissing(Root, "etc/hosts",
                    "127.0.0.1\tlocalhost\n" +
                    "127.0.1.1\tbrovan\n" +
                    "::1\tlocalhost ip6-localhost ip6-loopback\n" +
                    "ff02::1\tip6-allnodes\n" +
                    "ff02::2\tip6-allrouters\n");

                WriteLinuxTextFileIfMissing(Root, "etc/resolv.conf",
                    "nameserver 1.1.1.1\n" +
                    "nameserver 8.8.8.8\n" +
                    "options edns0 trust-ad\n");

                WriteLinuxTextFileIfMissing(Root, "etc/nsswitch.conf",
                    "passwd: files\n" +
                    "group: files\n" +
                    "shadow: files\n" +
                    "hosts: files dns\n" +
                    "networks: files\n" +
                    "protocols: files\n" +
                    "services: files\n" +
                    "ethers: files\n" +
                    "rpc: files\n");

                string OsRelease =
                    "NAME=\"Brovan Linux\"\n" +
                    "PRETTY_NAME=\"Brovan Linux\"\n" +
                    "ID=brovan\n" +
                    "VERSION_ID=\"1.0\"\n" +
                    "HOME_URL=\"https://github.com/AdvDebug/Brovan\"\n" +
                    "SUPPORT_URL=\"https://github.com/AdvDebug/Brovan\"\n" +
                    "BUG_REPORT_URL=\"https://github.com/AdvDebug/Brovan\"\n";

                WriteLinuxTextFileIfMissing(Root, "etc/os-release", OsRelease);
                WriteLinuxTextFileIfMissing(Root, "usr/lib/os-release", OsRelease);

                WriteLinuxTextFileIfMissing(Root, "etc/issue", "Brovan Linux \\n \\l\n");
                WriteLinuxTextFileIfMissing(Root, "etc/locale.conf", "LANG=C.UTF-8\n");
                WriteLinuxTextFileIfMissing(Root, "etc/profile", "export PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin\n");
                WriteLinuxTextFileIfMissing(Root, "etc/shells", "/bin/sh\n/bin/bash\n/usr/bin/sh\n/usr/bin/bash\n");
                WriteLinuxTextFileIfMissing(Root, "etc/fstab", "# <file system> <mount point> <type> <options> <dump> <pass>\n");
                WriteLinuxTextFileIfMissing(Root, "etc/mtab", "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\nsysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n");
                WriteLinuxTextFileIfMissing(Root, "etc/machine-id", CreateStableMachineId(Root) + "\n");

                WriteLinuxTextFileIfMissing(Root, "etc/protocols",
                    "ip 0 IP\n" +
                    "icmp 1 ICMP\n" +
                    "tcp 6 TCP\n" +
                    "udp 17 UDP\n" +
                    "ipv6 41 IPv6\n" +
                    "raw 255 RAW\n");

                WriteLinuxTextFileIfMissing(Root, "etc/services",
                    "tcpmux 1/tcp\n" +
                    "echo 7/tcp\n" +
                    "echo 7/udp\n" +
                    "domain 53/tcp\n" +
                    "domain 53/udp\n" +
                    "http 80/tcp www\n" +
                    "https 443/tcp\n");
            }

            private static void CreateLinuxDirectoryIfMissing(string Root, string RelativePath)
            {
                string HostPath = CombineLinuxRelativePath(Root, RelativePath);
                if (string.IsNullOrWhiteSpace(HostPath))
                    return;

                Directory.CreateDirectory(HostPath);
            }

            private static void WriteLinuxTextFileIfMissing(string Root, string RelativePath, string Content)
            {
                string HostPath = CombineLinuxRelativePath(Root, RelativePath);
                if (string.IsNullOrWhiteSpace(HostPath) || Path.Exists(HostPath))
                    return;

                string Parent = Path.GetDirectoryName(HostPath);
                if (!string.IsNullOrWhiteSpace(Parent))
                    Directory.CreateDirectory(Parent);

                File.WriteAllText(HostPath, Content, new UTF8Encoding(false));
            }

            private sealed class UbuntuRootfsPendingHardLink
            {
                public string EntryPath;
                public string LinkName;
                public UnixFileMode Mode;
                public DateTimeOffset ModificationTime;
            }

            private static string GetUbuntuBaseRootfsUrl(BinaryArchitecture Architecture)
            {
                return Architecture switch
                {
                    BinaryArchitecture.x64 => "https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04-base-amd64.tar.gz",
                    _ => null,
                };
            }

            private static bool IsUbuntuBaseRootfsInstalled()
            {
                string[] RequiredFiles =
                {
                    Path.Combine(LinuxVirtualFileSystemRoot, "lib64", "ld-linux-x86-64.so.2"),
                    Path.Combine(LinuxVirtualFileSystemRoot, "bin", "bash"),
                    Path.Combine(LinuxVirtualFileSystemRoot, "usr", "bin", "bash"),
                };

                for (int i = 0; i < RequiredFiles.Length; i++)
                {
                    string Resolved = ResolveSandboxLinks(RequiredFiles[i], true, SandboxRoots.Any);
                    if (!string.IsNullOrEmpty(Resolved) && File.Exists(Resolved))
                        return true;
                }

                return false;
            }
            public static bool EnsureUbuntuBaseRootfs(BinaryArchitecture Architecture)
            {
                if (IsUbuntuBaseRootfsInstalled())
                    return true;

                string RootfsUrl = GetUbuntuBaseRootfsUrl(Architecture);
                if (string.IsNullOrWhiteSpace(RootfsUrl))
                {
                    Utils.LogError($"[IO] Ubuntu Base rootfs is not available for architecture '{Architecture}'.");
                    return false;
                }

                try
                {
                    Directory.CreateDirectory(LinuxVirtualFileSystemRoot);
                    PrintHighlight("[+] Downloading Ubuntu Base rootfs...", true);

                    using HttpClient Client = new HttpClient();
                    Client.Timeout = TimeSpan.FromMinutes(30);

                    using HttpResponseMessage Response = Client.GetAsync(RootfsUrl, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
                    Response.EnsureSuccessStatusCode();

                    using Stream ResponseStream = Response.Content.ReadAsStreamAsync().GetAwaiter().GetResult();
                    using GZipStream GzipStream = new GZipStream(ResponseStream, CompressionMode.Decompress, leaveOpen: false);
                    using TarReader Reader = new TarReader(GzipStream);

                    List<UbuntuRootfsPendingHardLink> PendingHardLinks = new();
                    Dictionary<string, string> SymlinkTargetsByArchivePath = new(StringComparer.Ordinal);
                    TarEntry Entry;

                    while ((Entry = Reader.GetNextEntry()) != null)
                    {
                        string NormalizedEntryPath = NormalizeUbuntuRootfsArchivePath(Entry.Name);
                        if (string.IsNullOrWhiteSpace(NormalizedEntryPath))
                            continue;

                        // Entries below an already extracted symlink belong to the link target, and an entry whose
                        // prefix does not resolve would be written through that link.
                        if (!TryResolveUbuntuRootfsArchivePath(NormalizedEntryPath, SymlinkTargetsByArchivePath, out string EntryArchivePath))
                            continue;

                        string HostPath = ResolveUbuntuRootfsHostPath(EntryArchivePath);
                        if (string.IsNullOrWhiteSpace(HostPath))
                            continue;


                        if (Entry.EntryType == TarEntryType.Directory)
                        {
                            DeletePathIfExists(HostPath);
                            Directory.CreateDirectory(HostPath);
                            ApplyTarMetadata(HostPath, Entry, true);
                            continue;
                        }

                        if (Entry.EntryType == TarEntryType.SymbolicLink)
                        {
                            if (string.IsNullOrEmpty(Entry.LinkName))
                                continue;

                            string LinkParent = Path.GetDirectoryName(HostPath);
                            if (!string.IsNullOrWhiteSpace(LinkParent))
                                Directory.CreateDirectory(LinkParent);

                            DeletePathIfExists(HostPath);

                            if (!CreateSymbolicLinkPortable(HostPath, Entry.LinkName))
                            {
                                Utils.LogError($"[IO] Failed to create symlink '{EntryArchivePath}' -> '{Entry.LinkName}'.");
                                continue;
                            }

                            SymlinkTargetsByArchivePath[EntryArchivePath] = Entry.LinkName;
                            continue;
                        }

                        if (Entry.EntryType == TarEntryType.HardLink)
                        {
                            PendingHardLinks.Add(new UbuntuRootfsPendingHardLink
                            {
                                EntryPath = HostPath,
                                LinkName = Entry.LinkName,
                                Mode = Entry.Mode,
                                ModificationTime = Entry.ModificationTime,
                            });

                            continue;
                        }

                        if (Entry.EntryType != TarEntryType.RegularFile)
                            continue;

                        if (Entry.DataStream == null)
                            continue;

                        string Parent = Path.GetDirectoryName(HostPath);
                        if (!string.IsNullOrWhiteSpace(Parent))
                            Directory.CreateDirectory(Parent);

                        DeletePathIfExists(HostPath);

                        using (FileStream Output = new FileStream(HostPath, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            Entry.DataStream.CopyTo(Output);
                        }

                        ApplyTarMetadata(HostPath, Entry, false);
                    }

                    while (PendingHardLinks.Count > 0)
                    {
                        bool Progress = false;
                        List<UbuntuRootfsPendingHardLink> Remaining = new();

                        foreach (UbuntuRootfsPendingHardLink Link in PendingHardLinks)
                        {
                            if (TryMaterializeRootfsHardLink(Link, SymlinkTargetsByArchivePath))
                            {
                                Progress = true;
                                continue;
                            }

                            Remaining.Add(Link);
                        }

                        if (!Progress)
                        {
                            PendingHardLinks = Remaining;
                            break;
                        }

                        PendingHardLinks = Remaining;
                    }

                    if (PendingHardLinks.Count > 0)
                        Utils.LogError($"[IO] {PendingHardLinks.Count} rootfs hardlink(s) could not be resolved after retries.");

                    if (!IsUbuntuBaseRootfsInstalled())
                        Utils.LogError("[IO] Ubuntu Base rootfs download completed, but the expected interpreter file was still not found.");

                    return IsUbuntuBaseRootfsInstalled();
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[IO] Failed to download or extract Ubuntu Base rootfs: {ex.Message}");
                    return false;
                }
            }

            private static bool CreateHardLinkPortable(string LinkPath, string ExistingPath)
            {
                try
                {
                    if (IsWindows)
                        return NativeWinImports.CreateHardLinkW(LinkPath, ExistingPath, IntPtr.Zero);

                    return NativeUnixImports.Link(ExistingPath, LinkPath) == 0;
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[IO] Failed to create hardlink '{LinkPath}' -> '{ExistingPath}': {ex.Message}");
                    return false;
                }
            }

            /// <param name="TargetPath">guest target string to store in the link.</param>
            private static bool CreateSymbolicLinkPortable(string LinkPath, string TargetPath)
            {
                try
                {
                    if (IsWindows)
                        return CreateWindowsLxSymlink(LinkPath, TargetPath);

                    return NativeUnixImports.Symlink(TargetPath, LinkPath) == 0;
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[IO] Failed to create symlink '{LinkPath}' -> '{TargetPath}': {ex.Message}");
                    return false;
                }
            }

            // A NTFS symlink stores a host path and needs a privilege. The WSL LX reparse point keeps the
            // guest string as written and any user can set it.
            private static bool CreateWindowsLxSymlink(string LinkPath, string TargetPath)
            {
                byte[] Target = Encoding.UTF8.GetBytes(TargetPath);
                if (Target.Length > MAXIMUM_REPARSE_DATA_BUFFER_SIZE - LX_SYMLINK_HEADER_SIZE)
                    return false;

                byte[] ReparseBuffer = new byte[LX_SYMLINK_HEADER_SIZE + Target.Length];
                BitConverter.GetBytes(IO_REPARSE_TAG_LX_SYMLINK).CopyTo(ReparseBuffer, 0);
                BitConverter.GetBytes((ushort)(sizeof(uint) + Target.Length)).CopyTo(ReparseBuffer, 4);
                BitConverter.GetBytes(LX_SYMLINK_VERSION).CopyTo(ReparseBuffer, 8);
                Target.CopyTo(ReparseBuffer, LX_SYMLINK_HEADER_SIZE);

                using (SafeFileHandle Handle = NativeWinImports.CreateFileW(LinkPath, GENERIC_WRITE, FileShare.None, IntPtr.Zero, FileMode.CreateNew, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero))
                {
                    if (Handle.IsInvalid)
                        return false;

                    if (NativeWinImports.DeviceIoControl(Handle, FSCTL_SET_REPARSE_POINT, ReparseBuffer, ReparseBuffer.Length, IntPtr.Zero, 0, out _, IntPtr.Zero))
                        return true;
                }

                DeletePathIfExists(LinkPath);
                return false;
            }

            public static bool TryReadHostFile(string HostPath, int MaxBytes, out byte[] Data)
            {
                Data = null;
                try
                {
                    if (!File.Exists(HostPath))
                        return false;

                    // The writer can be a file of the guest that CloseHandleLater still has.
                    using FileStream Stream = new FileStream(HostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (Stream.Length == 0 || Stream.Length > MaxBytes)
                        return false;

                    byte[] Buffer = new byte[Stream.Length];
                    if (Stream.ReadAtLeast(Buffer, Buffer.Length, false) != Buffer.Length)
                        return false;

                    Data = Buffer;
                    return true;
                }
                catch (IOException)
                {
                    return false;
                }
                catch (UnauthorizedAccessException)
                {
                    return false;
                }
            }

            /// <param name="Target">receives the stored target, which stays relative when the link is relative.</param>
            public static bool TryReadHostSymlinkTarget(string HostPath, out string Target)
            {
                Target = null;
                if (string.IsNullOrWhiteSpace(HostPath))
                    return false;

                if (IsWindows)
                    return TryReadWindowsLxSymlinkTarget(HostPath, out Target);

                try
                {
                    Target = new FileInfo(HostPath).LinkTarget;
                }
                catch
                {
                    return false;
                }

                return !string.IsNullOrEmpty(Target);
            }

            private static bool TryReadWindowsLxSymlinkTarget(string HostPath, out string Target)
            {
                Target = null;

                using SafeFileHandle Handle = NativeWinImports.CreateFileW(HostPath, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (Handle.IsInvalid)
                    return false;

                byte[] ReparseBuffer = ArrayPool<byte>.Shared.Rent(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
                try
                {
                    if (!NativeWinImports.DeviceIoControl(Handle, FSCTL_GET_REPARSE_POINT, IntPtr.Zero, 0, ReparseBuffer, MAXIMUM_REPARSE_DATA_BUFFER_SIZE, out int BytesReturned, IntPtr.Zero))
                        return false;

                    if (BytesReturned < LX_SYMLINK_HEADER_SIZE ||
                        BitConverter.ToUInt32(ReparseBuffer, 0) != IO_REPARSE_TAG_LX_SYMLINK ||
                        BitConverter.ToUInt32(ReparseBuffer, 8) != LX_SYMLINK_VERSION)
                    {
                        return false;
                    }

                    int TargetLength = BitConverter.ToUInt16(ReparseBuffer, 4) - sizeof(uint);
                    if (TargetLength <= 0 || LX_SYMLINK_HEADER_SIZE + TargetLength > BytesReturned)
                        return false;

                    int End = LX_SYMLINK_HEADER_SIZE + TargetLength;
                    while (End > LX_SYMLINK_HEADER_SIZE && ReparseBuffer[End - 1] == 0)
                        End--;

                    Target = Encoding.UTF8.GetString(ReparseBuffer, LX_SYMLINK_HEADER_SIZE, End - LX_SYMLINK_HEADER_SIZE);
                    return Target.Length > 0;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(ReparseBuffer);
                }
            }

            private static void ApplyTarMetadata(string TargetPath, TarEntry Entry, bool IsDirectory)
            {
                if (Entry == null)
                    return;

                ApplyTarMetadata(TargetPath, Entry.Mode, Entry.ModificationTime, IsDirectory);
            }

            private static void ApplyTarMetadata(string TargetPath, UnixFileMode Mode, DateTimeOffset ModificationTime, bool IsDirectory)
            {
                if (string.IsNullOrWhiteSpace(TargetPath))
                    return;

                try
                {
                    if (ModificationTime != default)
                        File.SetLastWriteTimeUtc(TargetPath, ModificationTime.UtcDateTime);
                }
                catch
                {
                }

                if (IsWindows)
                    return;

                try
                {
                    FileSystemInfo Info = IsDirectory ? new DirectoryInfo(TargetPath) : new FileInfo(TargetPath);
                    Info.UnixFileMode = Mode;
                }
                catch
                {
                }
            }
            private static bool TryMaterializeRootfsHardLink(UbuntuRootfsPendingHardLink Link, IReadOnlyDictionary<string, string> SymlinkTargetsByArchivePath)
            {
                if (Link == null || string.IsNullOrWhiteSpace(Link.EntryPath) || string.IsNullOrWhiteSpace(Link.LinkName))
                    return false;

                if (!TryResolveUbuntuRootfsArchivePath(Link.LinkName, SymlinkTargetsByArchivePath, out string ResolvedArchivePath))
                {
                    Utils.LogError($"[IO] Failed to resolve hardlink target '{Link.LinkName}' for '{Link.EntryPath}'.");
                    return false;
                }

                string HardLinkTarget = ResolveUbuntuRootfsHostPath(ResolvedArchivePath);
                if (string.IsNullOrWhiteSpace(HardLinkTarget) || !File.Exists(HardLinkTarget))
                {
                    Utils.LogError($"[IO] Failed to resolve hardlink target '{Link.LinkName}' for '{Link.EntryPath}'.");
                    return false;
                }

                string HardLinkParent = Path.GetDirectoryName(Link.EntryPath);
                if (!string.IsNullOrWhiteSpace(HardLinkParent))
                    Directory.CreateDirectory(HardLinkParent);

                DeletePathIfExists(Link.EntryPath);

                if (!CreateHardLinkPortable(Link.EntryPath, HardLinkTarget))
                {
                    Utils.LogError($"[IO] Failed to create hardlink '{Link.EntryPath}' -> '{Link.LinkName}'.");
                    return false;
                }

                ApplyTarMetadata(Link.EntryPath, Link.Mode, Link.ModificationTime, false);
                return true;
            }

            private static string ResolveUbuntuRootfsArchiveLinkTarget(string LinkEntryPath, string LinkName)
            {
                if (string.IsNullOrWhiteSpace(LinkEntryPath) || string.IsNullOrWhiteSpace(LinkName))
                    return null;

                string NormalizedLinkName = LinkName.Replace('\\', '/').Trim();
                if (NormalizedLinkName.Length == 0)
                    return null;

                string RelativeEntryPath = NormalizeUbuntuRootfsArchivePath(LinkEntryPath);
                if (RelativeEntryPath == null)
                    return null;

                string CombinedPath = NormalizedLinkName.StartsWith("/", StringComparison.Ordinal)
                    ? NormalizedLinkName
                    : Path.Combine(Path.GetDirectoryName(RelativeEntryPath) ?? string.Empty, NormalizedLinkName).Replace('\\', '/');

                return NormalizeUbuntuRootfsArchivePath(CombinedPath);
            }

            private static bool TryResolveUbuntuRootfsArchivePath(string PathValue, IReadOnlyDictionary<string, string> SymlinkTargetsByArchivePath, out string ResolvedPath)
            {
                ResolvedPath = NormalizeUbuntuRootfsArchivePath(PathValue);
                if (ResolvedPath == null)
                    return false;

                if (ResolvedPath.Length == 0)
                    return true;

                HashSet<string> VisitedPaths = new(StringComparer.Ordinal);

                while (true)
                {
                    if (!VisitedPaths.Add(ResolvedPath))
                        return false;

                    string[] Parts = ResolvedPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                    bool AppliedLink = false;

                    for (int PrefixLength = Parts.Length; PrefixLength >= 1; PrefixLength--)
                    {
                        string Prefix = string.Join('/', Parts.Take(PrefixLength));
                        if (!SymlinkTargetsByArchivePath.TryGetValue(Prefix, out string LinkName))
                            continue;

                        string ResolvedPrefix = ResolveUbuntuRootfsArchiveLinkTarget(Prefix, LinkName);
                        if (string.IsNullOrWhiteSpace(ResolvedPrefix))
                            return false;

                        if (PrefixLength == Parts.Length)
                            ResolvedPath = ResolvedPrefix;
                        else
                        {
                            string Suffix = string.Join('/', Parts.Skip(PrefixLength));
                            ResolvedPath = string.IsNullOrWhiteSpace(Suffix) ? ResolvedPrefix : $"{ResolvedPrefix}/{Suffix}";
                            ResolvedPath = NormalizeUbuntuRootfsArchivePath(ResolvedPath);
                            if (ResolvedPath == null)
                                return false;
                        }

                        AppliedLink = true;
                        break;
                    }

                    if (!AppliedLink)
                        return true;
                }
            }
            private static string NormalizeUbuntuRootfsArchivePath(string PathValue)
            {
                if (string.IsNullOrWhiteSpace(PathValue))
                    return null;

                string Normalized = PathValue.Replace('\\', '/').Trim();
                if (Normalized.Length == 0)
                    return null;

                while (Normalized.StartsWith("./", StringComparison.Ordinal))
                    Normalized = Normalized.Substring(2);

                while (Normalized.StartsWith("/", StringComparison.Ordinal))
                    Normalized = Normalized.Substring(1);

                if (Normalized.Length == 0)
                    return string.Empty;

                List<string> Parts = new();
                foreach (string Part in Normalized.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (Part == ".")
                        continue;

                    if (Part == "..")
                    {
                        if (Parts.Count == 0)
                            return null;

                        Parts.RemoveAt(Parts.Count - 1);
                        continue;
                    }

                    Parts.Add(Part);
                }

                if (Parts.Count == 0)
                    return string.Empty;

                return string.Join('/', Parts);
            }

            private static string ResolveUbuntuRootfsHostPath(string RelativePath)
            {
                string Normalized = NormalizeUbuntuRootfsArchivePath(RelativePath);
                if (Normalized == null)
                    return null;

                string Root = Path.GetFullPath(LinuxVirtualFileSystemRoot);
                string Combined = string.IsNullOrEmpty(Normalized)
                    ? Root
                    : Path.GetFullPath(Path.Combine(Root, Normalized.Replace('/', Path.DirectorySeparatorChar)));

                StringComparison Comparison = IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                string RootPrefix = Root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (!(string.Equals(Combined, RootPrefix, Comparison) || Combined.StartsWith(RootPrefix + Path.DirectorySeparatorChar, Comparison)))
                    return null;

                return Combined;
            }

            private static void DeletePathIfExists(string PathValue)
            {
                if (string.IsNullOrWhiteSpace(PathValue))
                    return;

                try
                {
                    if (File.Exists(PathValue))
                    {
                        File.Delete(PathValue);
                        return;
                    }

                    if (Directory.Exists(PathValue))
                    {
                        try
                        {
                            FileAttributes Attributes = File.GetAttributes(PathValue);
                            if ((Attributes & FileAttributes.ReparsePoint) != 0)
                            {
                                Directory.Delete(PathValue);
                                return;
                            }
                        }
                        catch
                        {
                        }

                        Directory.Delete(PathValue, true);
                    }
                }
                catch
                {
                }
            }

            private static string CreateStableMachineId(string Root)
            {
                byte[] Hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(Root)));
                StringBuilder Builder = new();

                for (int i = 0; i < 16; i++)
                    Builder.Append(Hash[i].ToString("x2"));

                return Builder.ToString();
            }

            public static uint GetWindowsDriveMap()
            {
                uint Map = 1u << ('C' - 'A');

                for (int Index = 0; Index < 26; Index++)
                {
                    char Letter = (char)('A' + Index);

                    if (IsWindows && Directory.Exists($"{Letter}:\\"))
                    {
                        Map |= 1u << Index;
                        continue;
                    }

                    string Root;
                    bool Mapped;
                    lock (DriveMapLock)
                    {
                        Mapped = DriveMappings.TryGetValue(Letter, out Root) && !string.IsNullOrWhiteSpace(Root);
                        if (!Mapped)
                            Root = Path.Combine(VirtualFileSystemRoot, Letter.ToString());
                    }

                    try
                    {
                        if (!Directory.Exists(Root))
                            continue;

                        if (Mapped)
                        {
                            Map |= 1u << Index;
                            continue;
                        }

                        using IEnumerator<string> Entries = Directory.EnumerateFileSystemEntries(Root).GetEnumerator();
                        if (Entries.MoveNext())
                            Map |= 1u << Index;
                    }
                    catch
                    {
                        // A root the host refuses to list is not a drive the guest can use.
                    }
                }

                return Map;
            }

            public static bool SetWindowsMountMapping(string GuestDirectory, string HostRoot, string[] Excluded = null)
            {
                if (!EnsureWindowsMountMapping(GuestDirectory, HostRoot, Excluded))
                    return false;

                RefreshAllowedRoots();
                return true;
            }

            // A mount this process made for itself stays.
            public static bool AddWindowsMountMapping(string GuestDirectory, string HostRoot, string[] Excluded)
            {
                if (!EnsureWindowsMountMapping(GuestDirectory, HostRoot, Excluded, Replace: false))
                    return false;

                RefreshAllowedRoots();
                return true;
            }

            public static List<(string GuestDirectory, string HostRoot, string[] Excluded)> SnapshotWindowsMountMappings()
            {
                lock (DriveMapLock)
                {
                    List<(string, string, string[])> Mounts = new List<(string, string, string[])>(WindowsMountMappings.Count);
                    foreach (KeyValuePair<string, WindowsMount> Pair in WindowsMountMappings)
                        Mounts.Add((Pair.Key, Pair.Value.HostRoot, Pair.Value.Excluded));

                    return Mounts;
                }
            }

            public static void RemoveWindowsMountMapping(string GuestDirectory)
            {
                string NormalizedGuestDirectory = CanonicalizeWindowsAbsolutePath(GuestDirectory);
                if (string.IsNullOrEmpty(NormalizedGuestDirectory))
                    return;

                bool Removed;
                lock (DriveMapLock)
                {
                    Removed = WindowsMountMappings.Remove(NormalizedGuestDirectory);
                }

                if (Removed)
                    RefreshAllowedRoots();
            }

            /// <returns>the emulated windows path of the program image, or HostImagePath unchanged when nothing is mounted.</returns>
            /// <remarks>
            /// A host that is already a windows machine hands out paths the guest can use as-is, so nothing is mounted there.
            /// </remarks>
            public static string MountWindowsProgramDirectory(string HostImagePath, string GuestParentDirectory)
            {
                if (string.IsNullOrWhiteSpace(HostImagePath))
                    return HostImagePath;

                string OnDrive = ToGuestDrivePath(HostImagePath);
                if (OnDrive != null)
                    return OnDrive;

                if (IsWindowsRootedPath(HostImagePath))
                    return HostImagePath;

                string Mounted = ToGuestMountedPath(HostImagePath);
                if (Mounted != null)
                    return Mounted;

                string HostDirectory;
                try
                {
                    HostDirectory = Path.GetDirectoryName(Path.GetFullPath(HostImagePath));
                }
                catch
                {
                    return HostImagePath;
                }

                string GuestDirectory = MountHostDirectory(HostDirectory, GuestParentDirectory);
                return GuestDirectory == null ? HostImagePath : GuestDirectory + "\\" + Path.GetFileName(HostImagePath);
            }

            public static bool MountWindowsProgramRoot(string HostImagePath, string HostRoot, string GuestParentDirectory)
            {
                if (string.IsNullOrWhiteSpace(HostImagePath) || string.IsNullOrWhiteSpace(HostRoot)
                    || ToGuestDrivePath(HostImagePath) != null || IsWindowsRootedPath(HostImagePath))
                    return false;

                string Root;
                string Image;
                try
                {
                    Root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(HostRoot));
                    Image = Path.GetFullPath(HostImagePath);
                }
                catch (Exception Failure) when (Failure is ArgumentException or IOException or NotSupportedException
                    or System.Security.SecurityException)
                {
                    return false;
                }

                if (!Directory.Exists(Root) || !Image.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                    return false;

                return MountHostDirectory(Root, GuestParentDirectory) != null;
            }

            private static string MountHostDirectory(string HostDirectory, string GuestParentDirectory)
            {
                if (string.IsNullOrEmpty(HostDirectory))
                    return null;

                string Leaf = SanitizeWindowsPathComponent(Path.GetFileName(HostDirectory));
                string GuestDirectory = CanonicalizeWindowsAbsolutePath(GuestParentDirectory);
                if (string.IsNullOrEmpty(GuestDirectory))
                    return null;

                GuestDirectory = CanonicalizeWindowsAbsolutePath(GuestDirectory.TrimEnd('\\') + "\\" + Leaf);
                if (string.IsNullOrEmpty(GuestDirectory) || !SetWindowsMountMapping(GuestDirectory, HostDirectory))
                    return null;

                return GuestDirectory;
            }

            /// <returns>returns the emulated windows path, or null when the host path is not mounted.</returns>
            public static string ToGuestWindowsPath(string HostPath)
            {
                if (string.IsNullOrWhiteSpace(HostPath))
                    return null;

                string OnDrive = ToGuestDrivePath(HostPath);
                if (OnDrive != null)
                    return OnDrive;

                if (IsWindowsRootedPath(HostPath))
                    return HostPath;

                return ToGuestMountedPath(HostPath);
            }

            private static string ToGuestMountedPath(string HostPath)
            {
                string Full;
                try
                {
                    Full = ResolveSandboxLinks(Path.GetFullPath(HostPath), IncludeFinal: true, SandboxRoots.Any);
                }
                catch
                {
                    return null;
                }

                if (string.IsNullOrEmpty(Full))
                    return null;

                string BestGuest = null;
                string BestRoot = null;

                lock (DriveMapLock)
                {
                    foreach (KeyValuePair<string, WindowsMount> Pair in WindowsMountMappings)
                    {
                        string Root = Pair.Value.HostRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                        if (BestRoot != null && Root.Length <= BestRoot.Length)
                            continue;

                        string Rest = GuestPathUnderHostRoot(Full, Root);
                        if (Rest == null)
                            continue;

                        BestGuest = Rest.Length == 0 ? Pair.Key : Pair.Key + "\\" + Rest;
                        BestRoot = Root;
                    }
                }

                return BestGuest;
            }

            /// <returns>The rest of the path with guest separators, empty for the root itself, or null outside the root.</returns>
            private static string GuestPathUnderHostRoot(string FullHostPath, string HostRoot)
            {
                StringComparison Comparison = IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (!FullHostPath.StartsWith(HostRoot, Comparison))
                    return null;

                if (FullHostPath.Length == HostRoot.Length)
                    return string.Empty;

                if (FullHostPath[HostRoot.Length] != Path.DirectorySeparatorChar)
                    return null;

                return FullHostPath.Substring(HostRoot.Length + 1).Replace(Path.DirectorySeparatorChar, '\\');
            }

            private static string ToGuestDrivePath(string HostPath)
            {
                string Full;
                try
                {
                    Full = Path.GetFullPath(HostPath);
                }
                catch (ArgumentException)
                {
                    return null;
                }

                lock (DriveMapLock)
                {
                    foreach (KeyValuePair<char, string> Pair in DriveMappings)
                    {
                        if (string.IsNullOrWhiteSpace(Pair.Value))
                            continue;

                        string Rest = GuestPathUnderHostRoot(Full, Pair.Value.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                        if (Rest != null)
                            return Pair.Key + ":\\" + Rest;
                    }
                }

                return IsWindows ? null : ToGuestLibraryPath(Full);
            }

            // Off a Windows host the libraries folder is C:\Windows\System32 and its SysWOW64 folder C:\Windows\SysWOW64.
            private static string ToGuestLibraryPath(string FullHostPath)
            {
                string Rest = GuestPathUnderHostRoot(FullHostPath, WindowsLibsWow64Path);
                if (Rest != null)
                    return Rest.Length == 0 ? SysWow64WindowsPath : SysWow64WindowsPath + "\\" + Rest;

                Rest = GuestPathUnderHostRoot(FullHostPath, WindowsLibsPath);
                if (Rest != null)
                    return Rest.Length == 0 ? System32WindowsPath : System32WindowsPath + "\\" + Rest;

                return null;
            }

            /// <remarks>
            /// <see cref="Path.GetFileName(string)"/> only splits on the host separator, so it returns the whole
            /// backslash path unchanged on a linux host.
            /// </remarks>
            public static string GetWindowsFileName(string WinPath)
            {
                if (string.IsNullOrEmpty(WinPath))
                    return WinPath;

                int Separator = WinPath.LastIndexOfAny(WindowsPathSeparators);
                return Separator >= 0 ? WinPath.Substring(Separator + 1) : WinPath;
            }

            /// <returns>returns the directory portion, or null when the path has none.</returns>
            /// <remarks>
            /// <see cref="Path.GetDirectoryName(string)"/> only splits on the host separator, so it returns an empty
            /// string for a backslash path on a linux host.
            /// </remarks>
            public static string GetWindowsDirectoryName(string WinPath)
            {
                if (string.IsNullOrEmpty(WinPath))
                    return null;

                int Separator = WinPath.LastIndexOfAny(WindowsPathSeparators);
                if (Separator < 0)
                    return null;

                if (Separator == 2 && WinPath.Length >= 3 && WinPath[1] == ':')
                    return WinPath.Substring(0, 3);

                return Separator == 0 ? "\\" : WinPath.Substring(0, Separator);
            }

            /// <returns>returns the resolved host path, or null if the path is not allowed or cannot be resolved.</returns>
            /// <remarks>
            /// This method shouldn't be called when resolving for writes, for resolving writes use <see cref="ResolveVirtualHostPath"/> instead.
            /// </remarks>
            /// <param name="MissingVirtualPath">The unchecked path in VirtualFS that the caller just saw to be missing.</param>
            public static string ResolveHostPath(string EmulatedPath, BinaryFormat Format, bool CreateDirectories = false, bool PreserveFinalLink = false, bool NativeSystemView = false,
                bool FreezeSystemCopy = false, string MissingVirtualPath = null)
            {
                if (string.IsNullOrWhiteSpace(EmulatedPath))
                    return null;

                string Raw = EmulatedPath.Trim().TrimEnd('\0');
                if (Raw.Length == 0)
                    return null;

                if (Format == BinaryFormat.ELF)
                    return ResolveLinuxHostPath(Raw, CreateDirectories, PreserveFinalLink);

                if (Format != BinaryFormat.PE)
                    return GetNativeFullPath(Raw, CreateDirectories);

                string RawWinPath = Raw.Replace('/', '\\').Trim();

                if (RawWinPath.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase))
                {
                    string KnownDllLeaf = GetWindowsFileName(RawWinPath);
                    if (!string.IsNullOrEmpty(KnownDllLeaf))
                        RawWinPath = @"C:\Windows\System32\\" + KnownDllLeaf;
                }
                else if (RawWinPath.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase))
                {
                    string KnownDllLeaf = GetWindowsFileName(RawWinPath);
                    if (!string.IsNullOrEmpty(KnownDllLeaf))
                        RawWinPath = @"C:\Windows\SysWOW64\\" + KnownDllLeaf;
                }

                if (!LooksLikeAbsoluteWindowsPath(RawWinPath) && !RawWinPath.StartsWith("\\", StringComparison.Ordinal))
                {
                    string LeafOnly = GetWindowsFileName(RawWinPath);
                    if (!string.IsNullOrEmpty(LeafOnly) && string.Equals(LeafOnly, RawWinPath, StringComparison.OrdinalIgnoreCase))
                    {
                        if (Wow64FileRedirect && !NativeSystemView)
                        {
                            string Wow64LeafPath = TryResolveFromWindowsLibsRelative(WindowsLibsWow64Path, LeafOnly);
                            if (!string.IsNullOrEmpty(Wow64LeafPath))
                                return Wow64LeafPath;
                        }

                        string LeafLibPath = TryResolveFromWindowsLibsByLeaf(LeafOnly);
                        if (!string.IsNullOrEmpty(LeafLibPath))
                            return LeafLibPath;
                    }
                }

                string WinPath = NormalizeWindowsEmulatedPath(RawWinPath);
                if (string.IsNullOrEmpty(WinPath))
                    return null;

                if (!NativeSystemView)
                    WinPath = ApplyWow64FileRedirect(WinPath);

                string Unchecked = ReadsSystemCopy(WinPath, FreezeSystemCopy) ? null : GetUncheckedVirtualPath(WinPath);
                string VirtualPath = null;
                if (Unchecked != null && !string.Equals(Unchecked, MissingVirtualPath, StringComparison.Ordinal))
                {
                    VirtualPath = CheckSandboxedFullPath(Unchecked, CreateDirectories, PreserveFinalLink, ReadOnly: false, out _);
                    if (!string.IsNullOrEmpty(VirtualPath) && (CreateDirectories || HostPathExists(VirtualPath)))
                        return VirtualPath;
                }

                string Outside = ResolveOutsideVirtualFS(WinPath, CreateDirectories, PreserveFinalLink);
                return Outside != null || IsWindows
                    ? Outside
                    : VirtualPath ?? CheckSandboxedFullPath(Unchecked, CreateDirectories, PreserveFinalLink, ReadOnly: false, out _);
            }

            private static string ResolveOutsideVirtualFS(string WinPath, bool CreateDirectories, bool PreserveFinalLink)
            {
                string MountedPath = ResolveWindowsMountReadPath(WinPath, PreserveFinalLink);
                if (!string.IsNullOrEmpty(MountedPath) && HostPathExists(MountedPath))
                    return MountedPath;

                if (IsWindows)
                {
                    string Native = GetNativeFullPath(WinPath, CreateDirectories);

                    if (!CreateDirectories && !string.IsNullOrEmpty(Native) && HasShippedLocation(WinPath) && !HostPathExists(Native))
                    {
                        string Shipped = TryResolveFromWindowsLibs(WinPath);
                        if (!string.IsNullOrEmpty(Shipped))
                            return Shipped;
                    }

                    return Native;
                }

                string WindowsLibMapped = TryResolveFromWindowsLibs(WinPath);
                return string.IsNullOrEmpty(WindowsLibMapped) ? null : WindowsLibMapped;
            }

            // VirtualFS only, never a mounted folder.
            public static string ResolveOverlayHostPath(string WinPath)
            {
                string Normalized = string.IsNullOrWhiteSpace(WinPath) ? null : NormalizeWindowsEmulatedPath(WinPath.Trim());
                return string.IsNullOrEmpty(Normalized) ? null : ResolveVirtualHostPathInternal(Normalized, false);
            }

            /// <returns>returns the resolved virtual path, or null if the path cannot be mapped into the sandbox.</returns>
            public static string ResolveVirtualHostPath(string EmulatedPath, BinaryFormat Format, bool CreateDirectories = false, bool NativeSystemView = false,
                bool FreezeSystemCopy = false)
            {
                if (string.IsNullOrWhiteSpace(EmulatedPath))
                    return null;

                string Raw = EmulatedPath.Trim().TrimEnd('\0');
                if (Raw.Length == 0)
                    return null;

                if (Format == BinaryFormat.ELF)
                    return ResolveLinuxVirtualHostPath(Raw, CreateDirectories);

                if (Format != BinaryFormat.PE)
                    return GetNativeFullPath(Raw, CreateDirectories);

                string WinPath = NormalizeWindowsEmulatedPath(Raw);
                if (string.IsNullOrEmpty(WinPath))
                    return null;

                if (!NativeSystemView)
                    WinPath = ApplyWow64FileRedirect(WinPath);
                return ReadsSystemCopy(WinPath, FreezeSystemCopy) ? null : ResolveVirtualHostPathInternal(WinPath, CreateDirectories);
            }

            /// <summary>
            /// The path of a guest path in VirtualFS before its links are checked. It only serves to ask whether something is there:
            /// what it leads to counts after <see cref="CheckVirtualHostPath"/>.
            /// </summary>
            internal static string GetUncheckedVirtualHostPath(string GuestPath)
            {
                string WinPath = string.IsNullOrWhiteSpace(GuestPath) ? null : NormalizeWindowsEmulatedPath(GuestPath.Trim().TrimEnd('\0'));
                if (string.IsNullOrEmpty(WinPath))
                    return null;

                WinPath = ApplyWow64FileRedirect(WinPath);
                return ReadsSystemCopy(WinPath, true) ? null : GetUncheckedVirtualPath(WinPath);
            }

            /// <param name="Missing">whether the check met a name that is not there. A link can still come there, so such a result does not last.</param>
            internal static string CheckVirtualHostPath(string Unchecked, out bool Missing)
                => CheckSandboxedFullPath(Unchecked, CreateDirectories: false, PreserveFinalLink: false, ReadOnly: false, out Missing);

            private static string NormalizeWindowsEmulatedPath(string Raw)
            {
                if (string.IsNullOrWhiteSpace(Raw))
                    return null;

                string WinPath = Raw.Replace('/', '\\').Trim();

                if (WinPath.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase) ||
                    WinPath.StartsWith("\\\\.\\", StringComparison.OrdinalIgnoreCase))
                {
                    WinPath = WinPath.Substring(4);
                }
                else if (WinPath.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                {
                    WinPath = WinPath.Substring(4);
                }
                else if (WinPath.StartsWith("\\DosDevices\\", StringComparison.OrdinalIgnoreCase))
                {
                    WinPath = WinPath.Substring("\\DosDevices\\".Length);
                }

                string Trimmed = WinPath.TrimStart('\\');

                static bool EqualsIgnoreCase(string A, string B) =>
                    string.Equals(A, B, StringComparison.OrdinalIgnoreCase);

                static void SplitFirst(string Value, out string First, out string Rest)
                {
                    int Index = Value.IndexOf('\\');
                    if (Index < 0)
                    {
                        First = Value;
                        Rest = string.Empty;
                        return;
                    }

                    First = Value.Substring(0, Index);
                    Rest = Value.Substring(Index + 1);
                }

                SplitFirst(Trimmed, out string First, out string Rest);

                if (EqualsIgnoreCase(First, "System32"))
                {
                    Rest = Rest.TrimStart('\\');
                    WinPath = string.IsNullOrEmpty(Rest) ? @"C:\Windows\System32" : $@"C:\Windows\System32\{Rest}";
                }
                else if (EqualsIgnoreCase(First, "SysWow64"))
                {
                    Rest = Rest.TrimStart('\\');
                    WinPath = string.IsNullOrEmpty(Rest) ? @"C:\Windows\SysWOW64" : $@"C:\Windows\SysWOW64\{Rest}";
                }
                else if (EqualsIgnoreCase(First, "Windows"))
                {
                    SplitFirst(Rest, out string Second, out string Rest2);

                    if (EqualsIgnoreCase(Second, "System32"))
                    {
                        Rest2 = Rest2.TrimStart('\\');
                        WinPath = string.IsNullOrEmpty(Rest2) ? @"C:\Windows\System32" : $@"C:\Windows\System32\{Rest2}";
                    }
                    else if (EqualsIgnoreCase(Second, "SysWow64"))
                    {
                        Rest2 = Rest2.TrimStart('\\');
                        WinPath = string.IsNullOrEmpty(Rest2) ? @"C:\Windows\SysWOW64" : $@"C:\Windows\SysWOW64\{Rest2}";
                    }
                }

                if (WinPath.Length >= 2 && char.IsLetter(WinPath[0]) && WinPath[1] == ':')
                {
                    if (WinPath.Length == 2)
                        WinPath += "\\";
                    else if (WinPath[2] != '\\')
                        WinPath = WinPath.Substring(0, 2) + "\\" + WinPath.Substring(2).TrimStart('\\');
                }
                else if (!LooksLikeAbsoluteWindowsPath(WinPath))
                {
                    WinPath = DefaultDriveLetter + ":\\" + WinPath.TrimStart('\\');
                }
                else if (WinPath.StartsWith("\\", StringComparison.Ordinal))
                {
                    WinPath = DefaultDriveLetter + ":" + WinPath;
                }

                return CanonicalizeWindowsAbsolutePath(WinPath);
            }

            // Windows' own copy of a System32 or SysWOW64 path, apart from VirtualFS.
            internal static string ResolveSystemCopy(string WinPath) =>
                NormalizeWindowsEmulatedPath(WinPath) is string Canonical ? ResolveOutsideVirtualFS(Canonical, false, false) : null;

            internal static bool SystemCopyExists(string WinPath) =>
                ResolveSystemCopy(WinPath) is string HostPath && HostPathExists(HostPath);

            // Prefer VirtualFS and use the system directory view named by the guest path.
            internal static bool VirtualCopyExists(string WinPath) =>
                ResolveVirtualHostPath(WinPath, BinaryFormat.PE, NativeSystemView: true) is string HostPath && HostPathExists(HostPath);

            private static bool ReadsSystemCopy(string WinPath, bool Freeze)
            {
                SystemCopyChoice[] Choices = SystemCopies;
                if (Choices == null)
                    return false;

                int Separator = WinPath.LastIndexOf('\\');
                if (Separator <= 0 || !IsSystemDirectory(WinPath.AsSpan(0, Separator)))
                    return false;

                foreach (SystemCopyChoice Choice in Choices)
                {
                    if (Choice.Covers(WinPath.AsSpan(Separator + 1)))
                        return Freeze ? Choice.Freeze() : Choice.UsesSystemCopies == true;
                }

                return false;
            }

            internal static bool IsSystemDirectory(ReadOnlySpan<char> Folder) =>
                Folder.Equals(System32WindowsPath, StringComparison.OrdinalIgnoreCase) ||
                Folder.Equals(SysWow64WindowsPath, StringComparison.OrdinalIgnoreCase);

            /// <summary>
            /// Applies WOW64 file-system redirection to a canonical absolute Windows path.
            /// </summary>
            private static string ApplyWow64FileRedirect(string WinPath)
            {
                if (!Wow64FileRedirectDefault || string.IsNullOrEmpty(WinPath))
                    return WinPath;

                // NT: Sysnative leads to System32 also for a thread that turned the redirection off.
                if (IsUnderOrIs(WinPath, SysnativeWindowsPath))
                    return FromSysnative(WinPath);

                return Wow64FileRedirect ? RedirectSystem32(WinPath) : WinPath;
            }

            private static string RedirectSystem32(string WinPath)
            {
                if (!IsUnderOrIs(WinPath, System32WindowsPath))
                    return WinPath;

                string Rest = WinPath.Substring(System32WindowsPath.Length);
                foreach (string Excluded in Wow64RedirectExclusions)
                {
                    if (Rest.Length != 0 && IsUnderOrIs(Rest.Substring(1), Excluded))
                        return WinPath;
                }

                return SysWow64WindowsPath + Rest;
            }

            private static bool IsUnderOrIs(string WinPath, string Folder) =>
                WinPath.StartsWith(Folder, StringComparison.OrdinalIgnoreCase) && (WinPath.Length == Folder.Length || WinPath[Folder.Length] == '\\');

            // An open file keeps its copy of System32 when its thread turns the redirection on or off later.
            internal static string BindSystem32(string WinPath, bool Redirected)
            {
                if (!Wow64FileRedirectDefault)
                    return WinPath;

                if (Redirected && Wow64FileRedirect)
                    return RedirectSystem32(WinPath);

                return IsUnderOrIs(WinPath, System32WindowsPath) ? SysnativeWindowsPath + WinPath.Substring(System32WindowsPath.Length) : WinPath;
            }

            internal static string FromSysnative(string WinPath) =>
                IsUnderOrIs(WinPath, SysnativeWindowsPath) ? System32WindowsPath + WinPath.Substring(SysnativeWindowsPath.Length) : WinPath;

            private static string ResolveVirtualHostPathInternal(string WinPath, bool CreateDirectories, bool PreserveFinalLink = false)
                => CheckSandboxedFullPath(GetUncheckedVirtualPath(WinPath), CreateDirectories, PreserveFinalLink, ReadOnly: false, out _);

            private static string GetUncheckedVirtualPath(string WinPath)
            {
                if (string.IsNullOrWhiteSpace(WinPath))
                    return null;

                if (WinPath.Length < 2 || WinPath[1] != ':')
                    return null;

                char Drive = char.ToUpperInvariant(WinPath[0]);
                string DriveRelative = WinPath.Substring(2).TrimStart('\\');

                string Root = GetDriveRoot(Drive);
                if (string.IsNullOrEmpty(Root))
                    return null;

                return GetFullPathUnderRoots(ResolveExistingHostCase(CombineWindowsRelativePath(Root, DriveRelative)), ReadOnly: false);
            }

            // Mounted host directories are read-only layers beneath VirtualFS.
            private static string ResolveWindowsMountReadPath(string WinPath, bool PreserveFinalLink)
            {
                if (!TryResolveWindowsMount(WinPath, out string MountedHostPath))
                    return null;

                return GetSandboxedFullPath(ResolveExistingHostCase(MountedHostPath), CreateDirectories: false, PreserveFinalLink, ReadOnly: true);
            }

            private static readonly EnumerationOptions CaseInsensitiveComponentSearch = new EnumerationOptions
            {
                MatchCasing = MatchCasing.CaseInsensitive,
                MatchType = MatchType.Simple,
                RecurseSubdirectories = false,
                ReturnSpecialDirectories = false,
                IgnoreInaccessible = true,
            };

            private static string ResolveExistingHostCase(string HostPath)
            {
                if (IsWindows || string.IsNullOrEmpty(HostPath))
                    return HostPath;

                if (Path.Exists(HostPath))
                    return HostPath;

                string Root = Path.GetPathRoot(HostPath);
                if (string.IsNullOrEmpty(Root))
                    return HostPath;

                string Relative = HostPath.Substring(Root.Length);
                if (Relative.Length == 0)
                    return HostPath;

                string[] Components = Relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string Resolved = Root;
                bool Rewritten = false;

                for (int i = 0; i < Components.Length; i++)
                {
                    string Component = Components[i];
                    if (Component.Length == 0)
                        continue;

                    string Candidate = Path.Combine(Resolved, Component);
                    if (Path.Exists(Candidate))
                    {
                        Resolved = Candidate;
                        continue;
                    }

                    string Match = FindHostEntryIgnoringCase(Resolved, Component);
                    if (Match == null)
                    {
                        for (int j = i; j < Components.Length; j++)
                        {
                            if (Components[j].Length != 0)
                                Resolved = Path.Combine(Resolved, Components[j]);
                        }

                        return Rewritten ? Resolved : HostPath;
                    }

                    Resolved = Match;
                    Rewritten = true;
                }

                return Rewritten ? Resolved : HostPath;
            }

            private static string FindHostEntryIgnoringCase(string Directory, string Component)
            {
                if (Component.IndexOfAny(WildcardCharacters) >= 0)
                    return null;

                HashSet<string> Names = GetHostDirectoryNames(Directory);
                if (Names != null)
                    return Names.TryGetValue(Component, out string Name) ? Path.Combine(Directory, Name) : null;

                try
                {
                    foreach (string Entry in System.IO.Directory.EnumerateFileSystemEntries(Directory, Component, CaseInsensitiveComponentSearch))
                        return Entry;
                }
                catch
                {
                }

                return null;
            }

            private sealed class HostDirectoryNames
            {
                public string Directory;
                public DateTime LastWriteTimeUtc;
                public HashSet<string> Names;

                public int Weight => (Names?.Count ?? 0) + 1;
            }

            private static readonly object HostDirectoryNamesLock = new();
            private static readonly Dictionary<string, LinkedListNode<HostDirectoryNames>> HostDirectoryNamesCache = new(StringComparer.Ordinal);
            private static readonly LinkedList<HostDirectoryNames> HostDirectoryNamesOrder = new();
            private static int HostDirectoryNamesCount;

            // Some host filesystems store modification times in 2 seconds steps.
            private static readonly TimeSpan HostDirectorySettleTime = TimeSpan.FromSeconds(2);

            private static HashSet<string> GetHostDirectoryNames(string Directory)
            {
                DateTime Stamp;
                try
                {
                    Stamp = System.IO.Directory.GetLastWriteTimeUtc(Directory);
                }
                catch
                {
                    return null;
                }

                if (Stamp == DateTime.FromFileTimeUtc(0))
                    return null;

                lock (HostDirectoryNamesLock)
                {
                    if (HostDirectoryNamesCache.TryGetValue(Directory, out LinkedListNode<HostDirectoryNames> Cached))
                    {
                        if (Cached.Value.LastWriteTimeUtc == Stamp)
                        {
                            HostDirectoryNamesOrder.Remove(Cached);
                            HostDirectoryNamesOrder.AddFirst(Cached);
                            return Cached.Value.Names;
                        }

                        RemoveHostDirectoryNames(Cached);
                    }
                }

                if (DateTime.UtcNow - Stamp < HostDirectorySettleTime)
                    return null;

                int Budget = Core.Settings.MemoryBudget.HostDirectoryIndexNames;
                HashSet<string> Names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    FileSystemEnumerable<string> Entries = new FileSystemEnumerable<string>(Directory,
                        (ref FileSystemEntry Entry) => Entry.FileName.ToString(), CaseInsensitiveComponentSearch);
                    foreach (string Name in Entries)
                    {
                        if (Names.Count == Budget)
                        {
                            Names = null;
                            break;
                        }

                        Names.Add(Name);
                    }
                }
                catch
                {
                    return null;
                }

                lock (HostDirectoryNamesLock)
                {
                    if (HostDirectoryNamesCache.TryGetValue(Directory, out LinkedListNode<HostDirectoryNames> Raced))
                        RemoveHostDirectoryNames(Raced);

                    HostDirectoryNames Listing = new HostDirectoryNames
                    {
                        Directory = Directory,
                        LastWriteTimeUtc = Stamp,
                        Names = Names
                    };

                    while (HostDirectoryNamesOrder.Last != null && HostDirectoryNamesCount + Listing.Weight > Budget)
                        RemoveHostDirectoryNames(HostDirectoryNamesOrder.Last);

                    HostDirectoryNamesCache.Add(Directory, HostDirectoryNamesOrder.AddFirst(Listing));
                    HostDirectoryNamesCount += Listing.Weight;
                }

                return Names;
            }

            private static void RemoveHostDirectoryNames(LinkedListNode<HostDirectoryNames> Node)
            {
                HostDirectoryNamesOrder.Remove(Node);
                HostDirectoryNamesCache.Remove(Node.Value.Directory);
                HostDirectoryNamesCount -= Node.Value.Weight;
            }

            private static readonly char[] WildcardCharacters = { '*', '?' };

            private static bool TryResolveWindowsMount(string WinPath, out string HostPath)
            {
                HostPath = null;

                int BestLength = 0;
                string BestRoot = null;

                lock (DriveMapLock)
                {
                    foreach (KeyValuePair<string, WindowsMount> Pair in WindowsMountMappings)
                    {
                        string Mount = Pair.Key;
                        if (WinPath.Length < Mount.Length || Mount.Length <= BestLength)
                            continue;

                        if (WinPath.Length != Mount.Length && WinPath[Mount.Length] != '\\')
                            continue;

                        if (!WinPath.AsSpan(0, Mount.Length).Equals(Mount.AsSpan(), StringComparison.OrdinalIgnoreCase))
                            continue;

                        if (IsExcludedFromMount(WinPath, Mount.Length, Pair.Value.Excluded))
                            continue;

                        BestLength = Mount.Length;
                        BestRoot = Pair.Value.HostRoot;
                    }
                }

                if (BestRoot == null)
                    return false;

                string Relative = WinPath.Length == BestLength ? string.Empty : WinPath.Substring(BestLength + 1);
                HostPath = Relative.Length == 0 ? BestRoot : CombineWindowsRelativePath(BestRoot, Relative);
                return true;
            }

            private static bool IsExcludedFromMount(string WinPath, int MountLength, string[] Excluded)
            {
                if (Excluded == null || WinPath.Length == MountLength)
                    return false;

                ReadOnlySpan<char> Rest = WinPath.AsSpan(MountLength + 1);
                int Separator = Rest.IndexOf('\\');
                ReadOnlySpan<char> Child = Separator < 0 ? Rest : Rest.Slice(0, Separator);

                foreach (string Name in Excluded)
                {
                    if (Child.Equals(Name, StringComparison.OrdinalIgnoreCase))
                        return true;
                }

                return false;
            }

            internal static bool IsWindowsRootedPath(string PathValue)
            {
                if (string.IsNullOrEmpty(PathValue))
                    return false;

                if (PathValue.Length >= 3 && char.IsLetter(PathValue[0]) && PathValue[1] == ':' && (PathValue[2] == '\\' || PathValue[2] == '/'))
                    return true;

                return PathValue.StartsWith("\\\\", StringComparison.Ordinal);
            }

            private static string SanitizeWindowsPathComponent(string Component)
            {
                if (string.IsNullOrWhiteSpace(Component))
                    return "Program";

                Span<char> Buffer = stackalloc char[Component.Length];
                for (int i = 0; i < Component.Length; i++)
                {
                    char Value = Component[i];
                    bool Invalid = Value < ' ' || Value == '<' || Value == '>' || Value == ':' || Value == '"' ||
                                   Value == '/' || Value == '\\' || Value == '|' || Value == '?' || Value == '*';
                    Buffer[i] = Invalid ? '_' : Value;
                }

                string Sanitized = new string(Buffer).Trim().TrimEnd('.');
                return Sanitized.Length == 0 ? "Program" : Sanitized;
            }

            private static string CanonicalizeWindowsAbsolutePath(string WinPath)
            {
                if (string.IsNullOrWhiteSpace(WinPath))
                    return null;

                string Normalized = WinPath.Replace('/', '\\');

                if (Normalized.Length < 2 || !char.IsLetter(Normalized[0]) || Normalized[1] != ':')
                    return null;

                char Drive = char.ToUpperInvariant(Normalized[0]);
                string Relative = Normalized.Substring(2).TrimStart('\\');

                List<string> Parts = new();

                if (!string.IsNullOrEmpty(Relative))
                {
                    foreach (string Part in Relative.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (Part == ".")
                            continue;

                        if (Part == "..")
                        {
                            if (Parts.Count > 0)
                                Parts.RemoveAt(Parts.Count - 1);

                            continue;
                        }

                        Parts.Add(Part);
                    }
                }

                if (Parts.Count == 0)
                    return Drive + ":\\";

                return Drive + ":\\" + string.Join("\\", Parts);
            }

            public static byte[] ReadFile(string Path, BinaryFormat Format)
            {
                string HostPath = ResolveHostPath(Path, Format);
                if (string.IsNullOrEmpty(HostPath))
                    return null;

                if (!File.Exists(HostPath))
                    return null;

                return File.ReadAllBytes(HostPath);
            }

            public static bool FileExists(string Path, BinaryFormat Format)
            {
                string HostPath = ResolveHostPath(Path, Format);
                if (string.IsNullOrEmpty(HostPath))
                    return false;

                return File.Exists(HostPath);
            }

            public static bool DirectoryExists(string Path, BinaryFormat Format)
            {
                string HostPath = ResolveHostPath(Path, Format);
                if (string.IsNullOrEmpty(HostPath))
                    return false;

                return Directory.Exists(HostPath);
            }

            public static bool CreateDirectory(string Path, BinaryFormat Format)
            {
                string HostPath = ResolveVirtualHostPath(Path, Format, CreateDirectories: true);
                if (string.IsNullOrEmpty(HostPath))
                    return false;

                try
                {
                    Directory.CreateDirectory(HostPath);
                    return true;
                }
                catch
                {
                    return false;
                }
            }

            private static void EnsureDriveMapping(char DriveLetter, string HostRoot)
            {
                DriveLetter = char.ToUpperInvariant(DriveLetter);
                if (!char.IsLetter(DriveLetter))
                    return;

                if (string.IsNullOrWhiteSpace(HostRoot))
                    return;

                lock (DriveMapLock)
                {
                    DriveMappings[DriveLetter] = HostRoot;
                }

                try
                {
                    Directory.CreateDirectory(HostRoot);
                }
                catch
                {
                    Utils.LogError("[IO] Failed to create drive mapping directory.");
                }
            }

            private static bool EnsureWindowsMountMapping(string GuestDirectory, string HostRoot, string[] Excluded = null, bool Replace = true)
            {
                string NormalizedGuestDirectory = CanonicalizeWindowsAbsolutePath(GuestDirectory);

                // A drive root belongs to the drive map, and letting one in here would make every mount key need a
                // trailing-separator special case during lookup.
                if (string.IsNullOrEmpty(NormalizedGuestDirectory) || NormalizedGuestDirectory.Length <= 3 || string.IsNullOrWhiteSpace(HostRoot))
                    return false;

                string NormalizedHostRoot;
                try
                {
                    NormalizedHostRoot = ResolveSandboxLinks(Path.GetFullPath(HostRoot), IncludeFinal: true, SandboxRoots.Any);
                }
                catch
                {
                    return false;
                }

                if (string.IsNullOrEmpty(NormalizedHostRoot))
                    return false;

                lock (DriveMapLock)
                {
                    if (!Replace && WindowsMountMappings.ContainsKey(NormalizedGuestDirectory))
                        return false;

                    WindowsMountMappings[NormalizedGuestDirectory] = new WindowsMount(NormalizedHostRoot, Excluded);
                }

                try
                {
                    Directory.CreateDirectory(NormalizedHostRoot);
                }
                catch
                {
                    Utils.LogError("[IO] Failed to create windows mount mapping directory.");
                }

                return true;
            }

            private static void EnsureLinuxMountMapping(string MountPoint, string HostRoot)
            {
                string NormalizedMountPoint = NormalizeLinuxMountPoint(MountPoint);
                if (string.IsNullOrEmpty(NormalizedMountPoint) || string.IsNullOrWhiteSpace(HostRoot))
                    return;

                lock (DriveMapLock)
                {
                    LinuxMountMappings[NormalizedMountPoint] = HostRoot;
                }

                try
                {
                    Directory.CreateDirectory(HostRoot);
                }
                catch
                {
                    Utils.LogError("[IO] Failed to create linux mount mapping directory.");
                }
            }

            private static string NormalizeLinuxMountPoint(string MountPoint)
            {
                string Normalized = NormalizeLinuxEmulatedPath(MountPoint);
                if (string.IsNullOrEmpty(Normalized))
                    return null;

                if (Normalized.Length > 1)
                    Normalized = Normalized.TrimEnd('/');

                return Normalized;
            }

            private static string ResolveLinuxHostPath(string EmulatedPath, bool CreateDirectories, bool PreserveFinalLink)
            {
                string LinuxPath = NormalizeLinuxEmulatedPath(EmulatedPath);
                if (string.IsNullOrEmpty(LinuxPath))
                    return null;

                string VirtualHostPath = ResolveLinuxVirtualHostPathInternal(LinuxPath, CreateDirectories, PreserveFinalLink);
                if (CreateDirectories || LinuxPath == "/")
                    return VirtualHostPath;

                if (LinuxHostPathExists(VirtualHostPath))
                    return VirtualHostPath;

                foreach (string AliasPath in EnumerateLinuxPathAliases(LinuxPath))
                {
                    if (string.Equals(AliasPath, LinuxPath, StringComparison.Ordinal))
                        continue;

                    string AliasVirtualHostPath = ResolveLinuxVirtualHostPathInternal(AliasPath, false, PreserveFinalLink);
                    if (LinuxHostPathExists(AliasVirtualHostPath))
                        return AliasVirtualHostPath;
                }

                if (IsLinux)
                {
                    string NativeHostPath = GetNativeFullPath(LinuxPath, false);
                    if (LinuxHostPathExists(NativeHostPath))
                        return NativeHostPath;

                    foreach (string AliasPath in EnumerateLinuxPathAliases(LinuxPath))
                    {
                        if (string.Equals(AliasPath, LinuxPath, StringComparison.Ordinal))
                            continue;

                        string AliasNativeHostPath = GetNativeFullPath(AliasPath, false);
                        if (LinuxHostPathExists(AliasNativeHostPath))
                            return AliasNativeHostPath;
                    }
                }

                return VirtualHostPath;
            }

            private static string ResolveLinuxVirtualHostPath(string EmulatedPath, bool CreateDirectories)
            {
                string LinuxPath = NormalizeLinuxEmulatedPath(EmulatedPath);
                if (string.IsNullOrEmpty(LinuxPath))
                    return null;

                return ResolveLinuxVirtualHostPathInternal(LinuxPath, CreateDirectories, PreserveFinalLink: false);
            }

            private static bool LinuxHostPathExists(string HostPath)
            {
                if (string.IsNullOrWhiteSpace(HostPath))
                    return false;

                return Path.Exists(HostPath);
            }

            private static IEnumerable<string> EnumerateLinuxPathAliases(string LinuxPath)
            {
                if (string.IsNullOrWhiteSpace(LinuxPath) || !LinuxPath.StartsWith("/", StringComparison.Ordinal))
                    yield break;

                yield return LinuxPath;

                if (LinuxPath.StartsWith("/lib64/", StringComparison.Ordinal))
                    yield return "/usr" + LinuxPath;
                else if (LinuxPath.StartsWith("/usr/lib64/", StringComparison.Ordinal))
                    yield return LinuxPath.Substring(4);

                if (LinuxPath.StartsWith("/lib/", StringComparison.Ordinal))
                    yield return "/usr" + LinuxPath;
                else if (LinuxPath.StartsWith("/usr/lib/", StringComparison.Ordinal))
                    yield return LinuxPath.Substring(4);
            }

            private static string NormalizeLinuxEmulatedPath(string Raw)
            {
                if (string.IsNullOrWhiteSpace(Raw))
                    return null;

                string LinuxPath = Raw.Replace('\\', '/').Trim().TrimEnd(' ');
                if (LinuxPath.Length == 0)
                    return null;

                if (!LinuxPath.StartsWith("/", StringComparison.Ordinal))
                {
                    string CurrentDirectory = string.IsNullOrWhiteSpace(LinuxCurrentDirectory) ? "/" : LinuxCurrentDirectory;
                    if (!CurrentDirectory.StartsWith("/", StringComparison.Ordinal))
                        CurrentDirectory = "/" + CurrentDirectory;

                    LinuxPath = CurrentDirectory.TrimEnd('/') + "/" + LinuxPath;
                }

                List<string> Parts = new();
                foreach (string Part in LinuxPath.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (Part == ".")
                        continue;

                    if (Part == "..")
                    {
                        if (Parts.Count > 0)
                            Parts.RemoveAt(Parts.Count - 1);

                        continue;
                    }

                    Parts.Add(Part);
                }

                if (Parts.Count == 0)
                    return "/";

                return "/" + string.Join('/', Parts);
            }

            private static string ResolveLinuxVirtualHostPathInternal(string LinuxPath, bool CreateDirectories, bool PreserveFinalLink = false)
            {
                return GetSandboxedFullPath(MapLinuxPathToHostPath(LinuxPath), CreateDirectories, PreserveFinalLink);
            }

            /// <summary>
            /// Maps an absolute linux path to its host path through the mount table, without resolving links.
            /// </summary>
            private static string MapLinuxPathToHostPath(string LinuxPath)
            {
                if (string.IsNullOrWhiteSpace(LinuxPath) || !LinuxPath.StartsWith("/", StringComparison.Ordinal))
                    return null;

                string MountPoint = "/";
                string HostRoot = LinuxVirtualFileSystemRoot;

                lock (DriveMapLock)
                {
                    foreach (KeyValuePair<string, string> Pair in LinuxMountMappings)
                    {
                        string CandidateMount = Pair.Key;
                        if (string.IsNullOrWhiteSpace(CandidateMount) || string.IsNullOrWhiteSpace(Pair.Value))
                            continue;

                        bool IsMatch = LinuxPath == CandidateMount ||
                                       LinuxPath.StartsWith(CandidateMount + "/", StringComparison.Ordinal) ||
                                       CandidateMount == "/";
                        if (!IsMatch)
                            continue;

                        if (CandidateMount.Length > MountPoint.Length || (CandidateMount.Length == MountPoint.Length && !string.Equals(HostRoot, Pair.Value, StringComparison.Ordinal)))
                        {
                            MountPoint = CandidateMount;
                            HostRoot = Pair.Value;
                        }
                    }
                }

                string RelativePath = LinuxPath == MountPoint ? string.Empty : LinuxPath.Substring(MountPoint.Length).TrimStart('/');
                return string.IsNullOrEmpty(RelativePath) ? HostRoot : CombineLinuxRelativePath(HostRoot, RelativePath);
            }

            private static string CombineLinuxRelativePath(string Root, string LinuxRelative)
            {
                if (string.IsNullOrWhiteSpace(Root))
                    return null;

                if (string.IsNullOrWhiteSpace(LinuxRelative))
                    return Root;

                string[] Parts = LinuxRelative.Split('/', StringSplitOptions.RemoveEmptyEntries);
                string Result = Root;

                for (int i = 0; i < Parts.Length; i++)
                    Result = Path.Combine(Result, Parts[i]);

                return Result;
            }

            private static string GetDriveRoot(char DriveLetter)
            {
                DriveLetter = char.ToUpperInvariant(DriveLetter);

                lock (DriveMapLock)
                {
                    if (DriveMappings.TryGetValue(DriveLetter, out string Root) && !string.IsNullOrWhiteSpace(Root))
                        return Root;
                }

                // The new root must reach AllowedRoots at once, or every write through it is sandboxed out.
                string DefaultRoot = Path.Combine(VirtualFileSystemRoot, DriveLetter.ToString());
                EnsureDriveMapping(DriveLetter, DefaultRoot);
                RefreshAllowedRoots();
                return DefaultRoot;
            }

            private static void RefreshAllowedRoots()
            {
                lock (DriveMapLock)
                {
                    AllowedRoots.Clear();
                    ReadOnlyRoots.Clear();

                    foreach (KeyValuePair<char, string> Pair in DriveMappings)
                    {
                        if (string.IsNullOrWhiteSpace(Pair.Value))
                            continue;

                        try
                        {
                            AllowedRoots.Add(Path.GetFullPath(Pair.Value));
                        }
                        catch
                        {
                        }
                    }

                    foreach (KeyValuePair<string, string> Pair in LinuxMountMappings)
                    {
                        if (string.IsNullOrWhiteSpace(Pair.Value))
                            continue;

                        try
                        {
                            AllowedRoots.Add(Path.GetFullPath(Pair.Value));
                        }
                        catch
                        {
                        }
                    }

                    foreach (KeyValuePair<string, WindowsMount> Pair in WindowsMountMappings)
                    {
                        if (string.IsNullOrWhiteSpace(Pair.Value.HostRoot))
                            continue;

                        try
                        {
                            ReadOnlyRoots.Add(Path.GetFullPath(Pair.Value.HostRoot));
                        }
                        catch
                        {
                        }
                    }

                    try
                    {
                        ReadOnlyRoots.Add(Path.GetFullPath(WindowsLibsPath));
                    }
                    catch
                    {
                    }
                }
            }

            private static string GetFullPathUnderRoots(string CandidatePath, bool ReadOnly)
            {
                if (string.IsNullOrWhiteSpace(CandidatePath))
                    return null;

                string Full;
                try
                {
                    Full = Path.GetFullPath(CandidatePath);
                }
                catch
                {
                    return null;
                }

                return IsUnderAllowedRoots(Full, ReadOnly) ? Full : null;
            }

            private static string GetSandboxedFullPath(string CandidatePath, bool CreateDirectories, bool PreserveFinalLink = false, bool ReadOnly = false)
                => CheckSandboxedFullPath(GetFullPathUnderRoots(CandidatePath, ReadOnly), CreateDirectories, PreserveFinalLink, ReadOnly, out _);

            private static string CheckSandboxedFullPath(string Full, bool CreateDirectories, bool PreserveFinalLink, bool ReadOnly, out bool Missing)
            {
                Missing = false;
                if (string.IsNullOrEmpty(Full))
                    return null;

                // The final component cannot be gated on the path existing: a path below a symlinked directory only
                // exists once the walk has resolved that directory.
                bool IncludeFinal = !PreserveFinalLink;
                SandboxRoots Roots = ReadOnly ? SandboxRoots.Readable : SandboxRoots.Writable;
                string Resolved = ResolveSandboxLinks(Full, IncludeFinal, Roots, out Missing);
                if (string.IsNullOrEmpty(Resolved) || !IsUnderAllowedRoots(Resolved, ReadOnly))
                    return null;

                if (CreateDirectories)
                {
                    try
                    {
                        string Dir = Path.GetDirectoryName(Resolved);
                        if (!string.IsNullOrEmpty(Dir))
                            Directory.CreateDirectory(Dir);
                    }
                    catch
                    {
                        return null;
                    }

                    Resolved = ResolveSandboxLinks(Resolved, IncludeFinal, Roots, out Missing);
                    if (string.IsNullOrEmpty(Resolved) || !IsUnderAllowedRoots(Resolved, ReadOnly))
                        return null;
                }

                return Resolved;
            }

            private static readonly PathCache<string> SandboxLinkCache = new PathCache<string>(StringComparer.Ordinal);

            // At the budget the cache is cleared, not trimmed. An entry is cheap to rebuild, and a reset follows the
            // paths in use now.
            internal sealed class PathCache<TValue>
            {
                private readonly System.Collections.Concurrent.ConcurrentDictionary<string, TValue> Entries;
                private int Inserts;

                public PathCache(StringComparer Comparer)
                {
                    Entries = new System.Collections.Concurrent.ConcurrentDictionary<string, TValue>(Comparer);
                }

                public bool TryGetValue(string Key, out TValue Value) => Entries.TryGetValue(Key, out Value);

                public bool ContainsKey(string Key) => Entries.ContainsKey(Key);

                // An invalidation moves Generation before it clears. If it moved after the caller read Seen, the value
                // may be stale and the insert is taken back.
                public void Add(string Key, TValue Value, ref int Generation, int Seen)
                {
                    if (Volatile.Read(ref Inserts) >= Core.Settings.MemoryBudget.SandboxPathCacheEntries)
                        Clear();

                    Interlocked.Increment(ref Inserts);
                    Entries[Key] = Value;
                    if (Volatile.Read(ref Generation) != Seen)
                        Entries.TryRemove(new KeyValuePair<string, TValue>(Key, Value));
                }

                public void Clear()
                {
                    Volatile.Write(ref Inserts, 0);
                    Entries.Clear();
                }
            }

            // A probe scope caches host path queries. Open one only in a handler that changes nothing on the host.
            [ThreadStatic] private static Dictionary<string, FileInfo> ProbeScopeEntries;
            [ThreadStatic] private static int ProbeScopeDepth;

            public readonly struct ProbeScope : IDisposable
            {
                public void Dispose()
                {
                    if (--ProbeScopeDepth == 0)
                        ProbeScopeEntries.Clear();
                }
            }

            public static ProbeScope BeginProbeScope()
            {
                ProbeScopeEntries ??= new Dictionary<string, FileInfo>(StringComparer.Ordinal);
                ProbeScopeDepth++;
                return default;
            }

            public static void ForgetScopedProbes() => ProbeScopeEntries?.Clear();

            public static FileInfo GetHostInfo(string HostPath)
            {
                if (ProbeScopeDepth == 0)
                    return new FileInfo(HostPath);

                if (!ProbeScopeEntries.TryGetValue(HostPath, out FileInfo Info))
                {
                    Info = new FileInfo(HostPath);
                    ProbeScopeEntries[HostPath] = Info;
                }

                return Info;
            }

            public static bool HostPathExists(string HostPath)
            {
                if (ProbeScopeDepth == 0 || string.IsNullOrEmpty(HostPath))
                    return Path.Exists(HostPath);

                try
                {
                    return TryGetHostAttributes(GetHostInfo(HostPath), out _);
                }
                catch (ArgumentException)
                {
                    return false;
                }
            }

            public static void ProbeHostEntry(string HostPath, out bool IsFile, out bool IsDirectory, out FileAttributes Attributes)
            {
                bool Exists;
                try
                {
                    Exists = TryGetHostAttributes(GetHostInfo(HostPath), out Attributes);
                }
                catch (Exception Ex) when (Ex is ArgumentException || Ex is IOException)
                {
                    Exists = false;
                    Attributes = 0;
                }

                if (!Exists)
                    Attributes = 0;

                IsDirectory = Exists && (Attributes & FileAttributes.Directory) != 0;
                IsFile = Exists && !IsDirectory;
            }

            private static readonly System.Collections.Concurrent.ConcurrentQueue<SafeFileHandle> PendingCloses = new();
            private static readonly object PendingCloseLock = new();
            private static readonly AutoResetEvent PendingCloseSignal = new(false);
            private static int CloserStarted;

            /// <summary>
            /// Closes a host handle on a background thread, because nothing the guest sees waits for it.
            /// <see cref="FlushPendingCloses"/> runs before anything renames or removes a host entry.
            /// </summary>
            public static void CloseHandleLater(SafeFileHandle Handle)
            {
                if (Handle == null)
                    return;

                PendingCloses.Enqueue(Handle);
                if (Interlocked.Exchange(ref CloserStarted, 1) == 0)
                    new Thread(CloseQueuedHandles) { IsBackground = true, Name = "HostHandleCloser" }.Start();

                PendingCloseSignal.Set();
            }

            // NT skips IOCP delivery when the event's low bit is set.
            public static IntPtr OverlappedEvent(EventWaitHandle Event)
                => new IntPtr(Event.SafeWaitHandle.DangerousGetHandle().ToInt64() | 1);

            /// <summary>
            /// Closes every queued host handle before it returns. A file system without POSIX delete keeps a removed
            /// name until its last handle closes.
            /// </summary>
            public static void FlushPendingCloses()
            {
                lock (PendingCloseLock)
                {
                    while (PendingCloses.TryDequeue(out SafeFileHandle Handle))
                        Handle.Dispose();
                }
            }

            private static void CloseQueuedHandles()
            {
                while (true)
                {
                    PendingCloseSignal.WaitOne();
                    while (true)
                    {
                        lock (PendingCloseLock)
                        {
                            if (!PendingCloses.TryDequeue(out SafeFileHandle Handle))
                                break;

                            Handle.Dispose();
                        }
                    }
                }
            }

            public enum HostEntryKind
            {
                Unknown,
                // The parent directory exists.
                Missing,
                // A directory on the way is missing.
                MissingPath,
                File,
                Directory
            }

            private const int MaxPlainHostPath = 248;

            // \\?\ skips Win32 path normalization.
            private static bool TryGetExtendedHostPath(string HostPath, out string Extended)
            {
                string Full;
                try
                {
                    Full = Path.GetFullPath(HostPath);
                }
                catch (ArgumentException)
                {
                    Extended = null;
                    return false;
                }

                if (Full.StartsWith(@"\\?\", StringComparison.Ordinal) || Full.StartsWith(@"\\.\", StringComparison.Ordinal))
                    Extended = Full;
                else if (Full.StartsWith(@"\\", StringComparison.Ordinal))
                    Extended = @"\\?\UNC\" + Full.Substring(2);
                else
                    Extended = @"\\?\" + Full;

                return true;
            }

            private static readonly TimeSpan StagingGrace = TimeSpan.FromDays(1);
            private static int StagingSwept;

            // Outside every guest drive, and on the volume of the store, so that a move out of it is one step.
            private static string NewStagingPath(string Extension)
            {
                string Folder = Path.Combine(VirtualFileSystemRoot, "Staging");
                Directory.CreateDirectory(Folder);
                if (Interlocked.Exchange(ref StagingSwept, 1) == 0)
                {
                    foreach (FileInfo Abandoned in new DirectoryInfo(Folder).GetFiles("*.tmp"))
                    {
                        if (DateTime.UtcNow - Abandoned.CreationTimeUtc > StagingGrace)
                            DropStaged(Abandoned.FullName);
                    }
                }

                return Path.Combine(Folder, Guid.NewGuid().ToString("N") + Extension);
            }

            private static void DropStaged(string Staged)
            {
                try
                {
                    bool Folder = Directory.Exists(Staged);
                    if (!Folder && !File.Exists(Staged))
                        return;

                    File.SetAttributes(Staged, FileAttributes.Normal);
                    if (Folder)
                        Directory.Delete(Staged);
                    else
                        File.Delete(Staged);
                }
                catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                {
                    Utils.LogError($"[IO] {Staged} stays: {Error.Message}");
                }
            }

            /// <summary>
            /// Has Write fill a file that no guest can name, and moves it to Target. When either fails, Target is as it was.
            /// </summary>
            internal static void PlaceHostFile(string Target, bool Replace, Action<string> Write)
            {
                string Staged = NewStagingPath(".tmp");
                try
                {
                    Write(Staged);
                    if (Replace)
                        ReplaceHostFile(Staged, Target);
                    else
                        MoveToFreeHostName(Staged, Target);
                }
                catch
                {
                    DropStaged(Staged);
                    throw;
                }
            }

            // Fails when Target exists. File.Move on Unix looks for it first, and replaces one that comes after the look.
            internal static void MoveToFreeHostName(string Source, string Target)
            {
                if (!IsWindows && CreateHardLinkPortable(Target, Source))
                    File.Delete(Source);
                else
                    File.Move(Source, Target);
            }

            // The attributes and the times are those of a new file.
            internal static void CopyHostContents(string Source, string Destination)
            {
                const int CopyBufferSize = 81920;
                using FileStream From = new FileStream(Source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using FileStream To = new FileStream(Destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                From.CopyTo(To, CopyBufferSize);
            }

            // Target names the new file or still the old one, never nothing, and an open handle keeps the old one.
            internal static void ReplaceHostFile(string Source, string Target)
            {
                if (!TryReplaceOpenHostFile(Source, Target))
                    File.Move(Source, Target, true);
            }

            // MoveFileEx refuses a target that is open. False on a file system without POSIX renames too.
            private static unsafe bool TryReplaceOpenHostFile(string Source, string Target)
            {
                if (!IsWindows || !TryGetExtendedHostPath(Source, out Source) || !TryGetExtendedHostPath(Target, out Target))
                    return false;

                const uint Delete = 0x10000;
                const uint Synchronize = 0x100000;
                const uint FileFlagOpenReparsePoint = 0x00200000;
                const int FileRenameInfoEx = 22;
                const uint ReplaceIfExists = 0x1;
                const uint PosixSemantics = 0x2;
                const uint IgnoreReadOnlyAttribute = 0x40;
                const int NameLengthOffset = 16;
                const int NameOffset = 20;

                using SafeFileHandle Handle = NativeWinImports.CreateFileW(Source, Delete | Synchronize, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
                    FileMode.Open, FileFlagOpenReparsePoint, IntPtr.Zero);
                if (Handle.IsInvalid)
                    return false;

                // FILE_RENAME_INFO with a null after the name.
                byte[] Information = new byte[NameOffset + (Target.Length + 1) * sizeof(char)];
                BitConverter.TryWriteBytes(Information, ReplaceIfExists | PosixSemantics | IgnoreReadOnlyAttribute);
                BitConverter.TryWriteBytes(Information.AsSpan(NameLengthOffset), Target.Length * sizeof(char));
                MemoryMarshal.AsBytes(Target.AsSpan()).CopyTo(Information.AsSpan(NameOffset));
                fixed (byte* Pointer = Information)
                    return NativeWinImports.SetFileInformationByHandle(Handle, FileRenameInfoEx, Pointer, (uint)Information.Length);
            }

            /// <summary>
            /// Moves a directory to a name that a file or an empty directory may have. That one comes back when the move fails.
            /// </summary>
            internal static void ReplaceWithHostDirectory(string Source, string Target)
            {
                string Aside = Path.Exists(Target) ? NewStagingPath(".old") : null;
                if (Aside != null)
                    Directory.Move(Target, Aside);

                try
                {
                    Directory.Move(Source, Target);
                }
                catch
                {
                    if (Aside != null)
                        Directory.Move(Aside, Target);
                    throw;
                }

                if (Aside != null)
                    DropStaged(Aside);
            }

            // The errors that a cut or a longer file raises on every host.
            internal const int DiskFullResult = unchecked((int)0x80070070);
            internal const int UserMappedFileResult = unchecked((int)0x800704C8);

            // A page behind the end of its file ends a Unix process that touches it, and Unix lets anyone cut a mapped file. So each
            // mapping holds one byte far behind the data, by the lock of its open file, and a change of the length needs that byte alone.
            private const long MappedByte = 1L << 62;

            // One change at a time, so a byte that is not free always means a mapping.
            private const long ChangeByte = MappedByte + 1;

            private static unsafe int LockByte(SafeFileHandle File, long Byte, bool Alone, bool Wait)
            {
                const int SetLock = 37, SetLockWait = 38, Interrupted = 4;
                const short ReadLock = 0, WriteLock = 1;
                NativeUnixImports.FileLock Lock = new NativeUnixImports.FileLock { Type = Alone ? WriteLock : ReadLock, Start = Byte, Length = 1 };
                while (NativeUnixImports.Fcntl((int)File.DangerousGetHandle(), Wait ? SetLockWait : SetLock, &Lock) != 0)
                {
                    int Error = Marshal.GetLastPInvokeError();
                    if (Error != Interrupted)
                        return Error;
                }

                return 0;
            }

            private static unsafe void UnlockByte(SafeFileHandle File, long Byte)
            {
                const int SetLock = 37;
                const short Unlock = 2;
                NativeUnixImports.FileLock Lock = new NativeUnixImports.FileLock { Type = Unlock, Start = Byte, Length = 1 };
                NativeUnixImports.Fcntl((int)File.DangerousGetHandle(), SetLock, &Lock);
            }

            // Until File closes, no guest process cuts it. A Windows host refuses the cut of a mapped file by itself.
            internal static void HoldFileLength(SafeFileHandle File)
            {
                int Error = IsWindows ? 0 : LockByte(File, MappedByte, false, true);
                if (Error != 0)
                    Utils.LogError($"[IO] The host cannot lock the length of a mapped file, errno {Error}.");
            }

            // Every change of a length that the guest makes. A cut under a mapping fails as on a Windows host.
            internal static void SetFileLength(SafeFileHandle File, long Length)
            {
                if (IsWindows)
                {
                    RandomAccess.SetLength(File, Length);
                    return;
                }

                if (TrySetLengthAlone(File, Length))
                    return;

                long Present = RandomAccess.GetLength(File);
                if (Length < Present)
                    throw new IOException("A section of the file is mapped.", UserMappedFileResult);

                // Another section can make the file longer still, and this never cuts.
                if (Length > Present)
                    ReserveFileSpace(File, Present, Length);
            }

            // False when a mapping holds the length.
            private static bool TrySetLengthAlone(SafeFileHandle File, long Length)
            {
                const int TryAgain = 11, AccessDenied = 13;
                bool HasTurn = LockByte(File, ChangeByte, true, true) == 0;
                int Error = LockByte(File, MappedByte, true, false);
                try
                {
                    if (Error is TryAgain or AccessDenied)
                        return false;

                    RandomAccess.SetLength(File, Length);
                    return true;
                }
                finally
                {
                    if (Error == 0)
                        UnlockByte(File, MappedByte);
                    if (HasTurn)
                        UnlockByte(File, ChangeByte);
                }
            }

            // Makes the file longer where End is behind it, and never shorter. A Unix file grows with holes, and a store through a mapping
            // into a hole on a full disk ends the process. A Windows host does all of it when it makes the section.
            internal static void ReserveFileSpace(SafeFileHandle File, long Start, long End)
            {
                const int KeepSize = 1, NoSpace = 28;
                if (IsWindows)
                    return;

                // fallocate moves the times of the file, also when it has nothing to do.
                long Length = RandomAccess.GetLength(File);
                if (Length >= End && TryGetHandleMetadata(File, out _, out _, out _, out _, out _, out long Allocated) && Allocated >= Length)
                    return;

                // The space comes first, so a full disk leaves the length as it was.
                int Error = Allocate(File, KeepSize, Start, End);
                if (Error == 0)
                    Error = Allocate(File, 0, Start, End);

                if (Error == NoSpace)
                {
                    // What the disk had room for lies behind the end of the file now, and only a new length frees it.
                    TrySetLengthAlone(File, RandomAccess.GetLength(File));
                    throw new IOException("The disk is full.", DiskFullResult);
                }

                if (Error != 0)
                    AppendZeros(File, End);
            }

            private static int Allocate(SafeFileHandle File, int Mode, long Start, long End)
            {
                const int Interrupted = 4;
                while (NativeUnixImports.Fallocate((int)File.DangerousGetHandle(), Mode, Start, End - Start) != 0)
                {
                    int Error = Marshal.GetLastPInvokeError();
                    if (Error != Interrupted)
                        return Error;
                }

                return 0;
            }

            // For a file system without fallocate. What another writer adds meanwhile stays.
            private static void AppendZeros(SafeFileHandle File, long End)
            {
                const int NoSpace = 28;
                byte[] Zeros = new byte[64 * 1024];
                long Before = RandomAccess.GetLength(File);
                long Reached = Before;
                bool Alone = true;
                try
                {
                    for (long Length = Before; Length < End; Length = RandomAccess.GetLength(File))
                    {
                        Alone &= Length == Reached;
                        int Count = (int)Math.Min(Zeros.Length, End - Length);
                        RandomAccess.Write(File, Zeros.AsSpan(0, Count), Length);
                        Reached = Length + Count;
                    }
                }
                catch (IOException Error) when (Error.HResult == NoSpace)
                {
                    if (Alone && RandomAccess.GetLength(File) <= Reached + Zeros.Length)
                        TrySetLengthAlone(File, Before);
                    throw new IOException(Error.Message, DiskFullResult);
                }
            }

            internal static void FlushMappedRange(IntPtr Start, long Length)
            {
                const int Synchronous = 4;
                if (IsWindows)
                {
                    if (!NativeWinImports.FlushViewOfFile(Start, (nuint)Length))
                        throw new Win32Exception(Marshal.GetLastPInvokeError());
                    return;
                }

                long Lead = (long)Start & (Environment.SystemPageSize - 1);
                if (NativeUnixImports.Msync(Start - (nint)Lead, (nuint)(Length + Lead), Synchronous) != 0)
                    throw new IOException($"The host did not flush a view, errno {Marshal.GetLastPInvokeError()}.");
            }

            // The reference keeps the file open for the flush when its owner closes the handle first.
            internal static Action TakeFlush(SafeFileHandle Held)
            {
                bool Referenced = false;
                Held.DangerousAddRef(ref Referenced);
                return () =>
                {
                    try
                    {
                        // The API refuses a handle that was closed, although the reference keeps its file open.
                        using SafeFileHandle Borrowed = new SafeFileHandle(Held.DangerousGetHandle(), false);
                        RandomAccess.FlushToDisk(Borrowed);
                    }
                    finally
                    {
                        Held.DangerousRelease();
                    }
                };
            }

            /// <summary>
            /// Opens a host entry once to learn what it is, and returns the handle for a file or a directory. Unknown
            /// means the host cannot answer this way and the caller probes by path instead.
            /// </summary>
            public static unsafe HostEntryKind TryOpenHostEntry(string HostPath, bool ReadData, out SafeFileHandle Handle, out FileAttributes Attributes)
            {
                Handle = null;
                Attributes = 0;

                if (!IsWindows || string.IsNullOrEmpty(HostPath))
                    return HostEntryKind.Unknown;

                if (HostPath.Length >= MaxPlainHostPath && !TryGetExtendedHostPath(HostPath, out HostPath))
                    return HostEntryKind.Unknown;

                const uint FileReadAttributes = 0x80;
                const uint Synchronize = 0x100000;
                const uint GenericRead = 0x80000000;
                const uint FileFlagBackupSemantics = 0x02000000;
                const uint FileFlagOpenReparsePoint = 0x00200000;
                const int FileBasicInfo = 0;

                SafeFileHandle Opened = NativeWinImports.CreateFileW(HostPath, ReadData ? GenericRead : FileReadAttributes | Synchronize,
                    FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
                if (Opened.IsInvalid)
                {
                    int Error = Marshal.GetLastPInvokeError();
                    Opened.Dispose();
                    return MissingKind(Error);
                }

                long* Basic = stackalloc long[5];
                if (!NativeWinImports.GetFileInformationByHandleEx(Opened, FileBasicInfo, Basic, 40))
                {
                    Opened.Dispose();
                    return HostEntryKind.Unknown;
                }

                Attributes = (FileAttributes)(uint)Basic[4];

                // A link is the sandbox walk's to resolve.
                if ((Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    Opened.Dispose();
                    Attributes = 0;
                    return HostEntryKind.Unknown;
                }

                Handle = Opened;
                return (Attributes & FileAttributes.Directory) != 0 ? HostEntryKind.Directory : HostEntryKind.File;
            }

            private const int ErrorFileNotFound = 2;
            private const int ErrorPathNotFound = 3;
            private const int ErrorNoMoreFiles = 18;

            private static HostEntryKind MissingKind(int Error) => Error switch
            {
                ErrorFileNotFound => HostEntryKind.Missing,
                ErrorPathNotFound => HostEntryKind.MissingPath,
                _ => HostEntryKind.Unknown
            };

            internal readonly record struct HostEntryData(FileAttributes Attributes, long CreationTime, long LastAccessTime, long LastWriteTime, long Length)
            {
                // WIN32_FIND_DATAW begins with the fields of WIN32_FILE_ATTRIBUTE_DATA.
                internal static unsafe HostEntryData Read(uint* Data) => new HostEntryData((FileAttributes)Data[0], Join(Data[2], Data[1]), Join(Data[4], Data[3]),
                    Join(Data[6], Data[5]), Join(Data[7], Data[8]));

                private static long Join(uint High, uint Low) => (long)High << 32 | Low;
            }

            /// <summary>
            /// Asks the host once what a path names. Missing says that its folder exists, MissingPath that it does not, and Unknown
            /// that there is no entry the host could describe, or that a probe of this scope found none.
            /// </summary>
            internal static unsafe HostEntryKind QueryHostEntry(string HostPath, out HostEntryData Data)
            {
                Data = default;
                if (string.IsNullOrEmpty(HostPath))
                    return HostEntryKind.Unknown;

                if (ProbeScopeDepth != 0 && ProbeScopeEntries.TryGetValue(HostPath, out FileInfo Probed))
                    return Describe(Probed, out Data);

                string Plain = HostPath;
                if (IsWindows && !Path.EndsInDirectorySeparator(HostPath) && (HostPath.Length < MaxPlainHostPath || TryGetExtendedHostPath(HostPath, out Plain)))
                {
                    const int GetFileExInfoStandard = 0;
                    uint* Found = stackalloc uint[9];
                    if (NativeWinImports.GetFileAttributesExW(Plain, GetFileExInfoStandard, Found))
                    {
                        Data = HostEntryData.Read(Found);
                        return (Data.Attributes & FileAttributes.Directory) != 0 ? HostEntryKind.Directory : HostEntryKind.File;
                    }

                    HostEntryKind Kind = MissingKind(Marshal.GetLastPInvokeError());
                    if (Kind != HostEntryKind.Unknown)
                        return Kind;
                }

                return Describe(GetHostInfo(HostPath), out Data);
            }

            private static HostEntryKind Describe(FileInfo Info, out HostEntryData Data)
            {
                Data = default;
                if (!TryGetHostAttributes(Info, out FileAttributes Attributes))
                    return HostEntryKind.Unknown;

                bool IsDirectory = (Attributes & FileAttributes.Directory) != 0;
                Data = new HostEntryData(Attributes, Info.CreationTimeUtc.ToFileTimeUtc(), Info.LastAccessTimeUtc.ToFileTimeUtc(), Info.LastWriteTimeUtc.ToFileTimeUtc(),
                    IsDirectory ? 0 : Math.Max(Info.Length, 0));
                return IsDirectory ? HostEntryKind.Directory : HostEntryKind.File;
            }

            /// <summary>
            /// Lists the entries of a folder that match a name or a name prefix with a trailing '*', which the host looks up in its
            /// directory index, by long or by 8.3 name. False when the host cannot, and the caller reads the whole folder.
            /// </summary>
            internal static unsafe bool TryListHostMatches(string HostDirectory, string Pattern, out List<(string Name, string ShortName, HostEntryData Data)> Matches)
            {
                Matches = null;
                if (!IsWindows || !TryGetExtendedHostPath(HostDirectory, out string Folder))
                    return false;

                const int FindExInfoStandard = 0;
                const int FindExSearchNameMatch = 0;
                const uint FindFirstExLargeFetch = 2;
                const int FindDataBytes = 592;
                const int NameOffset = 44;
                const int ShortNameOffset = 564;
                IntPtr InvalidHandle = new IntPtr(-1);

                Matches = new List<(string Name, string ShortName, HostEntryData Data)>();
                byte* Buffer = stackalloc byte[FindDataBytes];
                uint* Found = (uint*)Buffer;
                IntPtr Find = NativeWinImports.FindFirstFileExW(Path.TrimEndingDirectorySeparator(Folder) + "\\" + Pattern, FindExInfoStandard, Found,
                    FindExSearchNameMatch, IntPtr.Zero, FindFirstExLargeFetch);
                if (Find == InvalidHandle)
                    return Marshal.GetLastPInvokeError() is ErrorFileNotFound or ErrorNoMoreFiles;

                try
                {
                    do
                    {
                        string Name = new string((char*)(Buffer + NameOffset));
                        if (Name is not ("." or ".."))
                            Matches.Add((Name, new string((char*)(Buffer + ShortNameOffset)), HostEntryData.Read(Found)));
                    }
                    while (NativeWinImports.FindNextFileW(Find, Found));

                    return Marshal.GetLastPInvokeError() == ErrorNoMoreFiles;
                }
                finally
                {
                    NativeWinImports.FindClose(Find);
                }
            }

            // Copy and timestamp tools can set the write time, but not the change time or the file id.
            public readonly record struct HostFileStamp(ulong Volume, ulong IdLow, ulong IdHigh, long ChangeTime, long WriteTime, long Size)
            {
                internal bool IsKnown => (Volume | IdLow | IdHigh) != 0;

                internal bool IsSameFile(in HostFileStamp Other) => Volume == Other.Volume && IdLow == Other.IdLow && IdHigh == Other.IdHigh;
            }

            private static bool StatxMissing;

            internal static unsafe bool TryStatx(int DirectoryFd, string Path, int Flags, uint Mask, byte* Buffer)
            {
                const int ENOSYS = 38;
                if (StatxMissing)
                    return false;

                try
                {
                    if (NativeUnixImports.Statx(DirectoryFd, Path, Flags, Mask, Buffer) == 0)
                        return true;

                    if (Marshal.GetLastPInvokeError() == ENOSYS)
                        StatxMissing = true;
                }
                catch (EntryPointNotFoundException)
                {
                    StatxMissing = true;
                }

                return false;
            }

            // Device and inode of an open descriptor, or of a path when Descriptor is negative. The device is major << 32
            // | minor from either source, so a statx answer compares with a stat answer.
            internal static unsafe bool TryGetUnixFileIdentity(int Descriptor, string HostPath, out ulong Device, out ulong Inode)
            {
                const int AtFdCwd = -100, AtEmptyPath = 0x1000;
                const uint StatxIno = 0x100;

                Device = 0;
                Inode = 0;
                byte* Buffer = stackalloc byte[256];
                bool ByDescriptor = Descriptor >= 0;

                if ((ByDescriptor ? TryStatx(Descriptor, string.Empty, AtEmptyPath, StatxIno, Buffer) : TryStatx(AtFdCwd, HostPath, 0, StatxIno, Buffer))
                    && (*(uint*)Buffer & StatxIno) != 0)
                {
                    Device = ((ulong)*(uint*)(Buffer + 136) << 32) | *(uint*)(Buffer + 140);
                    Inode = *(ulong*)(Buffer + 32);
                    return true;
                }

                // x86_64 and arm64 place st_dev and st_ino at the same offsets.
                Architecture Arch = RuntimeInformation.ProcessArchitecture;
                if (Arch != Architecture.X64 && Arch != Architecture.Arm64)
                    return false;

                try
                {
                    if ((ByDescriptor ? NativeUnixImports.Fstat(Descriptor, Buffer) : NativeUnixImports.Stat(HostPath, Buffer)) != 0)
                        return false;
                }
                catch (EntryPointNotFoundException)
                {
                    return false;
                }

                // glibc and bionic dev_t encoding.
                ulong Encoded = *(ulong*)Buffer;
                ulong Major = ((Encoded >> 8) & 0xFFF) | ((Encoded >> 32) & ~0xFFFUL);
                ulong Minor = (Encoded & 0xFF) | ((Encoded >> 12) & ~0xFFUL);
                Device = (Major << 32) | (Minor & 0xFFFFFFFF);
                Inode = *(ulong*)(Buffer + 8);
                return true;
            }

            // The volume and file id of an open handle on Windows, the device and inode on Linux and Android.
            internal static unsafe bool TryGetHandleIdentity(SafeFileHandle Handle, out ulong Volume, out ulong IdLow, out ulong IdHigh)
            {
                Volume = 0;
                IdLow = 0;
                IdHigh = 0;
                if (Handle == null || Handle.IsInvalid || Handle.IsClosed)
                    return false;

                if (IsWindows)
                {
                    const int FileIdInfo = 18;
                    ulong* Id = stackalloc ulong[3];
                    if (!NativeWinImports.GetFileInformationByHandleEx(Handle, FileIdInfo, Id, 24))
                        return false;

                    Volume = Id[0];
                    IdLow = Id[1];
                    IdHigh = Id[2];
                    return true;
                }

                bool Added = false;
                try
                {
                    Handle.DangerousAddRef(ref Added);
                    return TryGetUnixFileIdentity((int)Handle.DangerousGetHandle(), null, out Volume, out IdLow);
                }
                finally
                {
                    if (Added)
                        Handle.DangerousRelease();
                }
            }

            public static unsafe bool TryGetHostFileStamp(string HostPath, out HostFileStamp Stamp)
            {
                Stamp = default;
                try
                {
                    if (IsWindows)
                    {
                        using SafeFileHandle Handle = File.OpenHandle(HostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        const int FileBasicInfo = 0, FileIdInfo = 18;
                        long* Basic = stackalloc long[5];
                        ulong* Id = stackalloc ulong[3];
                        if (!NativeWinImports.GetFileInformationByHandleEx(Handle, FileBasicInfo, Basic, 40)
                            || !NativeWinImports.GetFileInformationByHandleEx(Handle, FileIdInfo, Id, 24))
                            return false;

                        // FAT keeps no change time.
                        if (Basic[3] == 0)
                            return false;

                        Stamp = new HostFileStamp(Id[0], Id[1], Id[2], Basic[3], Basic[2], RandomAccess.GetLength(Handle));
                        return true;
                    }

                    byte* Buffer = stackalloc byte[256];
                    const int AtFdCwd = -100;
                    const uint StatxBasicStats = 0x7FF, StatxNeeded = 0x3C0;
                    if (TryStatx(AtFdCwd, HostPath, 0, StatxBasicStats, Buffer))
                    {
                        if ((*(uint*)Buffer & StatxNeeded) != StatxNeeded)
                            return false;

                        ulong Device = ((ulong)*(uint*)(Buffer + 136) << 32) | *(uint*)(Buffer + 140);
                        Stamp = new HostFileStamp(Device, *(ulong*)(Buffer + 32), 0,
                            *(long*)(Buffer + 96) * 1_000_000_000 + *(uint*)(Buffer + 104),
                            *(long*)(Buffer + 112) * 1_000_000_000 + *(uint*)(Buffer + 120),
                            *(long*)(Buffer + 40));
                        return true;
                    }

                    if (!StatxMissing)
                        return false;

                    // x86_64 and arm64 place these stat fields at the same offsets.
                    Architecture Arch = RuntimeInformation.ProcessArchitecture;
                    if ((Arch != Architecture.X64 && Arch != Architecture.Arm64) || NativeUnixImports.Stat(HostPath, Buffer) != 0)
                        return false;

                    Stamp = new HostFileStamp(*(ulong*)Buffer, *(ulong*)(Buffer + 8), 0,
                        *(long*)(Buffer + 104) * 1_000_000_000 + *(long*)(Buffer + 112),
                        *(long*)(Buffer + 88) * 1_000_000_000 + *(long*)(Buffer + 96),
                        *(long*)(Buffer + 48));
                    return true;
                }
                catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException || Ex is EntryPointNotFoundException || Ex is DllNotFoundException)
                {
                    return false;
                }
            }

            /// <summary>
            /// Reads the attributes, the FILETIME timestamps, the length and the allocation size of an open host
            /// file or directory. The allocation size is -1 when the host does not report it.
            /// </summary>
            public static unsafe bool TryGetHandleMetadata(SafeFileHandle Handle, out FileAttributes Attributes, out long CreationTime, out long LastAccessTime, out long LastWriteTime, out long Length, out long AllocationSize)
            {
                Attributes = 0;
                CreationTime = 0;
                LastAccessTime = 0;
                LastWriteTime = 0;
                Length = 0;
                AllocationSize = -1;

                if (IsWindows)
                {
                    // File.Get*(SafeFileHandle) each go through GetFileInformationByHandle, which also queries the
                    // volume. One FileNetworkOpenInformation query answers all of it.
                    const int FileNetworkOpenInformation = 34;
                    ulong* IoStatus = stackalloc ulong[2];
                    long* NetworkOpen = stackalloc long[7];
                    if (NativeWinImports.NtQueryInformationFile(Handle, IoStatus, NetworkOpen, 56, FileNetworkOpenInformation) < 0)
                        return false;

                    CreationTime = NetworkOpen[0];
                    LastAccessTime = NetworkOpen[1];
                    LastWriteTime = NetworkOpen[2];
                    Length = NetworkOpen[5];
                    AllocationSize = NetworkOpen[4];
                    Attributes = (FileAttributes)(uint)NetworkOpen[6];
                    return true;
                }

                try
                {
                    // .NET's ReadOnly and Hidden rules depend on the caller and the name.
                    FileAttributes HandleAttributes = File.GetAttributes(Handle);
                    if (!TryGetHandleTimes(Handle, out long Creation, out long LastAccess, out long LastWrite, out long FileLength, out AllocationSize))
                    {
                        Creation = File.GetCreationTimeUtc(Handle).ToFileTimeUtc();
                        LastAccess = File.GetLastAccessTimeUtc(Handle).ToFileTimeUtc();
                        LastWrite = File.GetLastWriteTimeUtc(Handle).ToFileTimeUtc();
                        FileLength = (HandleAttributes & FileAttributes.Directory) != 0 ? 0 : RandomAccess.GetLength(Handle);
                    }
                    else if ((HandleAttributes & FileAttributes.Directory) != 0)
                    {
                        FileLength = 0;
                    }

                    Attributes = HandleAttributes;
                    CreationTime = Creation;
                    LastAccessTime = LastAccess;
                    LastWriteTime = LastWrite;
                    Length = FileLength;
                    return true;
                }
                catch (Exception Ex) when (Ex is IOException || Ex is UnauthorizedAccessException)
                {
                    return false;
                }
            }

            private static readonly long MaxFileTime = DateTime.MaxValue.ToFileTimeUtc();

            // .NET throws for a time out of FILETIME range.
            private static unsafe bool TryReadStatxTime(byte* Timestamp, out long FileTime)
            {
                const long UnixEpochFileTime = 116444736000000000;
                const long MaxSeconds = 253402300799;

                long Seconds = *(long*)Timestamp;
                FileTime = 0;
                if (Seconds < -11644473600 || Seconds > MaxSeconds)
                    return false;

                FileTime = Seconds * 10_000_000 + *(uint*)(Timestamp + 8) / 100 + UnixEpochFileTime;
                return FileTime >= 0 && FileTime <= MaxFileTime;
            }

            // .NET's rule: the creation time is the older of ctime and mtime, not the birth time.
            private static unsafe bool TryGetHandleTimes(SafeFileHandle Handle, out long CreationTime, out long LastAccessTime, out long LastWriteTime, out long Length, out long AllocationSize)
            {
                const int AtEmptyPath = 0x1000;
                const uint StatxBasicStats = 0x7FF, StatxNeeded = 0x6E0;

                CreationTime = 0;
                LastAccessTime = 0;
                LastWriteTime = 0;
                Length = 0;
                AllocationSize = -1;
                if (StatxMissing)
                    return false;

                byte* Buffer = stackalloc byte[256];
                bool Added = false;
                try
                {
                    Handle.DangerousAddRef(ref Added);
                    if (!TryStatx((int)Handle.DangerousGetHandle(), string.Empty, AtEmptyPath, StatxBasicStats, Buffer))
                        return false;
                }
                finally
                {
                    if (Added)
                        Handle.DangerousRelease();
                }

                if ((*(uint*)Buffer & StatxNeeded) != StatxNeeded
                    || !TryReadStatxTime(Buffer + 64, out LastAccessTime)
                    || !TryReadStatxTime(Buffer + 96, out long ChangeTime)
                    || !TryReadStatxTime(Buffer + 112, out LastWriteTime))
                    return false;

                CreationTime = Math.Min(ChangeTime, LastWriteTime);
                Length = *(long*)(Buffer + 40);
                return TryGetBlockBytes(*(ulong*)(Buffer + 48), out AllocationSize);
            }

            private static bool TryGetBlockBytes(ulong Blocks, out long Bytes)
            {
                bool Fits = Blocks <= long.MaxValue / 512;
                Bytes = Fits ? (long)Blocks * 512 : -1;
                return Fits;
            }

            public static unsafe bool TryGetHostAllocationSize(string Path, out long AllocationSize)
            {
                AllocationSize = -1;
                if (IsWindows)
                {
                    HostEntryKind Kind = TryOpenHostEntry(Path, false, out SafeFileHandle Handle, out _);
                    if (Handle == null)
                        return false;
                    try
                    {
                        return Kind == HostEntryKind.File
                            && TryGetHandleMetadata(Handle, out _, out _, out _, out _, out _, out AllocationSize)
                            && AllocationSize >= 0;
                    }
                    finally
                    {
                        CloseHandleLater(Handle);
                    }
                }

                const int AtFdCwd = -100;
                const uint StatxBlocks = 0x400;
                byte* Buffer = stackalloc byte[256];
                if (TryStatx(AtFdCwd, Path, 0, StatxBlocks, Buffer))
                    return (*(uint*)Buffer & StatxBlocks) != 0 && TryGetBlockBytes(*(ulong*)(Buffer + 48), out AllocationSize);

                if (!StatxMissing)
                    return false;

                // x86_64 and arm64 place st_blocks at the same offset.
                Architecture Arch = RuntimeInformation.ProcessArchitecture;
                return (Arch == Architecture.X64 || Arch == Architecture.Arm64) && NativeUnixImports.Stat(Path, Buffer) == 0
                    && TryGetBlockBytes(*(ulong*)(Buffer + 64), out AllocationSize);
            }

            public static bool TryGetHostAttributes(FileInfo Info, out FileAttributes Attributes)
            {
                try
                {
                    Attributes = Info.Attributes;
                }
                catch (IOException)
                {
                    // An invalid name cannot exist, so it reads as missing.
                    Attributes = (FileAttributes)(-1);
                    return false;
                }
                catch (UnauthorizedAccessException)
                {
                    Attributes = 0;
                    return false;
                }

                // FileSystemInfo.Attributes is -1 for a missing entry.
                return (int)Attributes != -1;
            }

            /// <summary>
            /// Drops the memoized reparse-point walks. Call whenever a link or a directory in the sandbox changes shape.
            /// </summary>
            public static void InvalidateSandboxLinkCache()
            {
                Interlocked.Increment(ref SandboxLinkGeneration);
                SandboxLinkCache.Clear();
                SandboxPlainComponents.Clear();
            }

            private static int SandboxLinkGeneration;

            // Components known to exist and not be reparse points. All walks share them.
            private static readonly PathCache<byte> SandboxPlainComponents = new PathCache<byte>(StringComparer.Ordinal);

            private enum SandboxRoots : byte
            {
                Any,
                Writable,
                Readable,
            }

            private static readonly string[] SandboxRootsKeys = { "0", "1", "2" };

            private static string ResolveSandboxLinks(string FullPath, bool IncludeFinal, SandboxRoots Roots)
                => ResolveSandboxLinks(FullPath, IncludeFinal, Roots, out _);

            private static string ResolveSandboxLinks(string FullPath, bool IncludeFinal, SandboxRoots Roots, out bool Missing)
            {
                Missing = false;
                if (string.IsNullOrEmpty(FullPath))
                    return ResolveSandboxLinks(FullPath, IncludeFinal, Roots, 0, out Missing);

                string Key = string.Concat(IncludeFinal ? "1" : "0", SandboxRootsKeys[(int)Roots], FullPath);
                if (SandboxLinkCache.TryGetValue(Key, out string Cached))
                    return Cached;

                int Generation = Volatile.Read(ref SandboxLinkGeneration);
                string Resolved = ResolveSandboxLinks(FullPath, IncludeFinal, Roots, 0, out Missing);

                // A link can still come where nothing is.
                if (!Missing)
                    SandboxLinkCache.Add(Key, Resolved, ref SandboxLinkGeneration, Generation);
                return Resolved;
            }

            private static string ResolveSandboxLinks(string FullPath, bool IncludeFinal, SandboxRoots Roots, int Hops, out bool Missing)
            {
                Missing = false;
                if (string.IsNullOrWhiteSpace(FullPath) || Hops > MaximumSymlinkHops)
                    return null;

                string Normalized;
                try
                {
                    Normalized = Path.GetFullPath(FullPath);
                }
                catch
                {
                    return null;
                }

                string Root = Path.GetPathRoot(Normalized);
                if (string.IsNullOrEmpty(Root))
                    return null;

                string Relative = Normalized.Substring(Root.Length);
                string[] Parts = Relative.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries);

                if (Parts.Length == 0)
                    return Normalized;

                string Current = Root;
                for (int i = 0; i < Parts.Length; i++)
                {
                    Current = Path.Combine(Current, Parts[i]);

                    bool IsFinal = i == Parts.Length - 1;
                    if ((IsFinal && !IncludeFinal) || Missing)
                        continue;

                    if (IsWindows && SandboxPlainComponents.ContainsKey(Current))
                        continue;

                    int Generation = Volatile.Read(ref SandboxLinkGeneration);
                    if (!TryGetHostAttributes(GetHostInfo(Current), out FileAttributes Attributes))
                    {
                        // An unreadable entry can still hold a link below it.
                        Missing = (int)Attributes == -1;
                        continue;
                    }

                    if ((Attributes & FileAttributes.ReparsePoint) == 0)
                    {
                        if (IsWindows)
                            SandboxPlainComponents.Add(Current, 0, ref SandboxLinkGeneration, Generation);
                        continue;
                    }

                    string Target;
                    if (TryReadHostSymlinkTarget(Current, out string LinkTarget))
                        Target = CombineHostLinkTarget(Current, LinkTarget);
                    else if (IsWindows)
                        Target = ResolveLinkTarget(Current, Attributes);
                    else
                        continue;

                    string Resolved = ResolveSandboxLinks(Target, true, Roots, Hops + 1, out Missing);
                    if (string.IsNullOrEmpty(Resolved) || !IsAcceptedLinkTarget(Current, Resolved, Roots))
                        return null;

                    Current = Resolved;
                }

                try
                {
                    return Path.GetFullPath(Current);
                }
                catch
                {
                    return null;
                }
            }

            private static string CombineHostLinkTarget(string LinkPath, string LinkTarget)
            {
                if (string.IsNullOrWhiteSpace(LinkPath) || string.IsNullOrWhiteSpace(LinkTarget))
                    return null;

                string Normalized = LinkTarget.Trim();
                if (Normalized.Length == 0)
                    return null;

                try
                {
                    if (Normalized[0] == '/' || Normalized[0] == '\\')
                    {
                        // A link inside a linux mount holds a guest path, so it follows the mount table and not the host root.
                        if (IsLinuxMountHostPath(LinkPath))
                            return MapLinuxPathToHostPath("/" + Normalized.Replace('\\', '/').TrimStart('/'));

                        return Path.GetFullPath(Normalized);
                    }

                    string Parent = Path.GetDirectoryName(LinkPath);
                    if (string.IsNullOrEmpty(Parent))
                        return null;

                    return Path.GetFullPath(Path.Combine(Parent, Normalized.Replace('/', Path.DirectorySeparatorChar)));
                }
                catch
                {
                    return null;
                }
            }

            private static bool IsAcceptedLinkTarget(string LinkPath, string TargetPath, SandboxRoots Roots)
            {
                if (Roots != SandboxRoots.Any && !IsUnderAllowedRoots(TargetPath, Roots == SandboxRoots.Readable))
                    return false;

                // A link the guest wrote inside a linux mount must not reach the windows drives or the host.
                return !IsLinuxMountHostPath(LinkPath) || IsLinuxMountHostPath(TargetPath);
            }

            private static bool IsLinuxMountHostPath(string HostPath)
            {
                lock (DriveMapLock)
                {
                    foreach (KeyValuePair<string, string> Pair in LinuxMountMappings)
                    {
                        if (IsSameOrUnderRoot(Pair.Value, HostPath))
                            return true;
                    }
                }

                return false;
            }

            private static bool IsSameOrUnderRoot(string Root, string FullPath)
            {
                if (string.IsNullOrWhiteSpace(Root) || string.IsNullOrWhiteSpace(FullPath))
                    return false;

                string RootFullPath;
                try
                {
                    RootFullPath = Path.GetFullPath(Root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                }
                catch
                {
                    return false;
                }

                StringComparison Comparison = IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                return string.Equals(FullPath, RootFullPath, Comparison) ||
                       FullPath.StartsWith(RootFullPath + Path.DirectorySeparatorChar, Comparison);
            }

            private static string ResolveLinkTarget(string PathValue, FileAttributes Attributes)
            {
                try
                {
                    FileSystemInfo Target = (Attributes & FileAttributes.Directory) != 0
                        ? Directory.ResolveLinkTarget(PathValue, true)
                        : File.ResolveLinkTarget(PathValue, true);

                    if (Target == null || string.IsNullOrWhiteSpace(Target.FullName))
                        return null;

                    return Path.GetFullPath(Target.FullName);
                }
                catch
                {
                    return null;
                }
            }

            /// <summary>
            /// Resolves an emulated path to the host location outside the sandbox overlay.
            /// </summary>
            /// <remarks>
            /// Directory enumeration has to show both the overlay and what the host already has there.
            /// </remarks>
            public static string ResolveNativeHostPath(string EmulatedPath)
            {
                if (string.IsNullOrWhiteSpace(EmulatedPath))
                    return null;

                string WinPath = NormalizeWindowsEmulatedPath(EmulatedPath.Trim().TrimEnd('\0').Replace('/', '\\'));
                if (string.IsNullOrEmpty(WinPath))
                    return null;

                WinPath = ApplyWow64FileRedirect(WinPath);
                string MountedPath = ResolveWindowsMountReadPath(WinPath, PreserveFinalLink: false);
                if (!string.IsNullOrEmpty(MountedPath))
                    return MountedPath;

                return IsWindows ? GetNativeFullPath(WinPath, false) : null;
            }

            private static string GetNativeFullPath(string CandidatePath, bool CreateDirectories)
            {
                if (string.IsNullOrWhiteSpace(CandidatePath))
                    return null;

                string Full;
                try
                {
                    Full = Path.GetFullPath(CandidatePath);
                }
                catch
                {
                    return null;
                }

                if (CreateDirectories)
                {
                    try
                    {
                        string Dir = Path.GetDirectoryName(Full);
                        if (!string.IsNullOrEmpty(Dir))
                            Directory.CreateDirectory(Dir);
                    }
                    catch
                    {
                    }
                }

                return Full;
            }

            private static bool IsUnderAllowedRoots(string FullPath, bool IncludeReadOnly = false)
            {
                if (string.IsNullOrWhiteSpace(FullPath))
                    return false;

                string Normalized;
                try
                {
                    Normalized = Path.GetFullPath(FullPath);
                }
                catch
                {
                    return false;
                }

                lock (DriveMapLock)
                {
                    return IsUnderAnyRoot(Normalized, AllowedRoots) || (IncludeReadOnly && IsUnderAnyRoot(Normalized, ReadOnlyRoots));
                }
            }

            // VirtualFS fills its drive roots on first use, so a drive no one resolved yet counts through the root itself.
            public static bool IsGuestWritable(string HostPath)
            {
                if (string.IsNullOrWhiteSpace(HostPath))
                    return true;

                string Normalized;
                try
                {
                    Normalized = Path.GetFullPath(HostPath);
                }
                catch
                {
                    return true;
                }

                if (IsUnderRoot(Normalized, VirtualFileSystemRoot))
                    return true;

                lock (DriveMapLock)
                {
                    return IsUnderAnyRoot(Normalized, AllowedRoots);
                }
            }

            private static bool IsUnderAnyRoot(string Normalized, HashSet<string> Roots)
            {
                foreach (string Root in Roots)
                {
                    if (IsUnderRoot(Normalized, Root))
                        return true;
                }

                return false;
            }

            internal static bool IsUnderRoot(string Normalized, string Root)
            {
                if (string.IsNullOrWhiteSpace(Root))
                    return false;

                StringComparison Comparison = IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                string RootNorm = Root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return Normalized.StartsWith(RootNorm + Path.DirectorySeparatorChar, Comparison) || string.Equals(Normalized, RootNorm, Comparison);
            }

            // Path.Combine discards the base if a component is rooted.
            private static string CombineWindowsRelativePath(string Root, string WindowsRelative)
            {
                if (string.IsNullOrWhiteSpace(Root))
                    return null;

                if (string.IsNullOrWhiteSpace(WindowsRelative))
                    return Root;

                string[] Parts = WindowsRelative.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                string Result = Root;

                for (int i = 0; i < Parts.Length; i++)
                {
                    if (Path.IsPathRooted(Parts[i]))
                        return null;

                    Result = Path.Combine(Result, Parts[i]);
                }

                return Result;
            }

            private static bool LooksLikeAbsoluteWindowsPath(string WinPath)
            {
                if (string.IsNullOrEmpty(WinPath))
                    return false;

                if (WinPath.Length >= 3 && char.IsLetter(WinPath[0]) && WinPath[1] == ':' && WinPath[2] == '\\')
                    return true;

                if (WinPath.StartsWith("\\\\", StringComparison.Ordinal))
                    return true;

                if (WinPath.StartsWith("\\", StringComparison.Ordinal))
                    return true;

                return false;
            }

            private const string System32Prefix = "C:\\Windows\\System32\\";
            private const string SysWow64Prefix = "C:\\Windows\\SysWOW64\\";

            private static bool HasShippedLocation(string Normalized)
            {
                return Normalized.StartsWith(System32Prefix, StringComparison.OrdinalIgnoreCase)
                    || Normalized.StartsWith(SysWow64Prefix, StringComparison.OrdinalIgnoreCase)
                    || Normalized.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase)
                    || Normalized.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase);
            }

            private static string TryResolveFromWindowsLibs(string WinPath)
            {
                if (string.IsNullOrWhiteSpace(WinPath))
                    return null;

                string Normalized = WinPath.Replace('/', '\\');
                if (!HasShippedLocation(Normalized))
                    return null;

                if (Normalized.StartsWith(System32Prefix, StringComparison.OrdinalIgnoreCase))
                {
                    string Rel = Normalized.Substring(System32Prefix.Length);
                    return TryResolveFromWindowsLibsRelative(WindowsLibsPath, Rel);
                }

                if (Normalized.StartsWith(SysWow64Prefix, StringComparison.OrdinalIgnoreCase))
                {
                    string Rel = Normalized.Substring(SysWow64Prefix.Length);
                    return TryResolveFromWindowsLibsRelative(WindowsLibsWow64Path, Rel);
                }

                if (Normalized.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase))
                    return TryResolveFromWindowsLibsRelative(WindowsLibsPath, GetWindowsFileName(Normalized));

                if (Normalized.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase))
                    return TryResolveFromWindowsLibsRelative(WindowsLibsWow64Path, GetWindowsFileName(Normalized));

                return null;
            }

            private static string TryResolveFromWindowsLibsRelative(string BaseDir, string WindowsRelative)
            {
                if (string.IsNullOrWhiteSpace(BaseDir) || string.IsNullOrWhiteSpace(WindowsRelative))
                    return null;

                string Candidate = CombineWindowsRelativePath(BaseDir, WindowsRelative);
                if (string.IsNullOrWhiteSpace(Candidate))
                    return null;

                string Full = GetSandboxedFullPath(Candidate, CreateDirectories: false, ReadOnly: true);
                if (!string.IsNullOrEmpty(Full) && HostPathExists(Full))
                    return Full;

                // A relative name resolves only in its own folder, not to another language's or architecture's file.
                string Resolved = ResolveShippedRelativeCase(BaseDir, WindowsRelative);
                return Resolved == null ? null : GetSandboxedFullPath(Resolved, CreateDirectories: false, ReadOnly: true);
            }

            private static string ResolveShippedRelativeCase(string BaseDir, string WindowsRelative)
            {
                string Current = BaseDir;
                string[] Components = WindowsRelative.Split(WindowsPathSeparators, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < Components.Length; i++)
                {
                    if (Components[i] == "." || Components[i] == "..")
                        return null;

                    ShippedEntry Entry = FindShippedEntry(Current, Components[i]);
                    if (Entry.FullPath == null || (i < Components.Length - 1 && !Entry.IsDirectory))
                        return null;

                    Current = Entry.FullPath;
                }

                return Current;
            }

            private static string TryResolveFromWindowsLibsByLeaf(string Leaf)
            {
                if (string.IsNullOrWhiteSpace(Leaf))
                    return null;

                string Found = ResolveShippedLibraryCase(WindowsLibsPath, Leaf) ?? ResolveShippedLibraryCase(WindowsLibsWow64Path, Leaf);
                return Found == null ? null : GetSandboxedFullPath(Found, CreateDirectories: false, ReadOnly: true);
            }
        }
    }

    public class CrossGenerator
    {
        public static byte[] GenerateMap()
        {
            Dictionary<string, string> ApiSetMap = HelperFunctions.ApiSetMap;
            Dictionary<ApiSetOverrideKey, string> ApiSetOverrideMap = HelperFunctions.ApiSetOverrideMap;
            if (ApiSetMap == null)
                throw new ArgumentNullException(nameof(ApiSetMap));

            ApiSetOverrideMap ??= new Dictionary<ApiSetOverrideKey, string>();

            Dictionary<string, ApiSetContractBuild> ContractTable = new(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, string> Pair in ApiSetMap)
            {
                string ContractName = NormalizeContractName(Pair.Key);
                string HostName = NormalizeHostName(Pair.Value);

                if (string.IsNullOrWhiteSpace(ContractName) || string.IsNullOrWhiteSpace(HostName))
                    continue;

                ApiSetContractBuild Contract = GetOrCreateContract(ContractTable, ContractName);
                Contract.DefaultHostName = HostName;
            }

            foreach (KeyValuePair<ApiSetOverrideKey, string> Pair in ApiSetOverrideMap)
            {
                string ContractName = NormalizeContractName(Pair.Key.ContractName);
                string ImportingModuleName = NormalizeHostName(Pair.Key.ImportingModuleName);
                string HostName = NormalizeHostName(Pair.Value);

                if (string.IsNullOrWhiteSpace(ContractName) || string.IsNullOrWhiteSpace(ImportingModuleName) || string.IsNullOrWhiteSpace(HostName))
                    continue;

                ApiSetContractBuild Contract = GetOrCreateContract(ContractTable, ContractName);
                Contract.OverrideHosts[ImportingModuleName] = HostName;
            }

            List<ApiSetContractBuild> Contracts = ContractTable.Values
                .Where(Contract => !string.IsNullOrWhiteSpace(Contract.DefaultHostName) || Contract.OverrideHosts.Count != 0)
                .OrderBy(Contract => Contract.ContractName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            int ContractCount = Contracts.Count;

            int TotalValueCount = 0;
            for (int Index = 0; Index < ContractCount; Index++)
            {
                int ValueCount = Contracts[Index].OverrideHosts.Count + (string.IsNullOrWhiteSpace(Contracts[Index].DefaultHostName) ? 0 : 1);
                TotalValueCount += ValueCount;
            }

            // ApiSet schema v6 (header + entry table + hash table + value table + UTF-16 string pool)
            const int NamespaceSize = 28;
            const int NamespaceEntrySize = 24;
            const int HashEntrySize = 8;
            const int ValueEntrySize = 20;

            int EntryOffset = NamespaceSize;
            int HashOffset = EntryOffset + (ContractCount * NamespaceEntrySize);
            int ValuesOffset = HashOffset + (ContractCount * HashEntrySize);
            int StringPoolOffset = ValuesOffset + (TotalValueCount * ValueEntrySize);

            using MemoryStream Stream = new();
            using BinaryWriter Writer = new(Stream, Encoding.Unicode, leaveOpen: true);

            Stream.SetLength(StringPoolOffset);

            Dictionary<string, ApiSetString> StringTable = new(StringComparer.OrdinalIgnoreCase);

            ApiSetString AddString(string Value)
            {
                if (StringTable.TryGetValue(Value, out ApiSetString Cached))
                    return Cached;

                uint Offset = checked((uint)Stream.Length);
                byte[] Bytes = Encoding.Unicode.GetBytes(Value);

                Writer.Seek((int)Stream.Length, SeekOrigin.Begin);
                Writer.Write(Bytes);

                ApiSetString Result = new(Offset, checked((uint)Bytes.Length));
                StringTable[Value] = Result;
                return Result;
            }

            for (int Index = 0; Index < ContractCount; Index++)
            {
                AddString(Contracts[Index].ContractName);

                foreach (KeyValuePair<string, string> OverridePair in Contracts[Index].OverrideHosts.OrderBy(Pair => Pair.Key, StringComparer.OrdinalIgnoreCase))
                {
                    AddString(OverridePair.Key);
                    AddString(OverridePair.Value);
                }

                if (!string.IsNullOrWhiteSpace(Contracts[Index].DefaultHostName))
                    AddString(Contracts[Index].DefaultHostName);
            }

            const uint HashFactor = 0x1F;

            // hash table is sorted by hash, each entry points back into the namespace entry array by index.
            List<ApiSetHashItem> HashItems = new(ContractCount);
            for (int Index = 0; Index < ContractCount; Index++)
            {
                uint HashedLengthBytes = ComputeHashedLengthBytes(Contracts[Index].ContractName);
                uint Hash = ComputeApiSetHash(Contracts[Index].ContractName, HashedLengthBytes, HashFactor);
                HashItems.Add(new ApiSetHashItem(Hash, checked((uint)Index)));
            }

            HashItems.Sort((A, B) => A.Hash.CompareTo(B.Hash));

            uint TotalSize = checked((uint)Stream.Length);

            Writer.Seek(0, SeekOrigin.Begin);
            Writer.Write((uint)6);
            Writer.Write(TotalSize);
            Writer.Write((uint)0);
            Writer.Write((uint)ContractCount);
            Writer.Write((uint)EntryOffset);
            Writer.Write((uint)HashOffset);
            Writer.Write(HashFactor);

            int CurrentValueIndex = 0;

            for (int ContractIndex = 0; ContractIndex < ContractCount; ContractIndex++)
            {
                ApiSetContractBuild Contract = Contracts[ContractIndex];

                ApiSetString NameString = StringTable[Contract.ContractName];
                uint HashedLengthBytes = ComputeHashedLengthBytes(Contract.ContractName);

                int ValueCount = Contract.OverrideHosts.Count + (string.IsNullOrWhiteSpace(Contract.DefaultHostName) ? 0 : 1);
                uint ValueOffset = checked((uint)(ValuesOffset + (CurrentValueIndex * ValueEntrySize)));

                int EntryBase = EntryOffset + (ContractIndex * NamespaceEntrySize);
                Writer.Seek(EntryBase, SeekOrigin.Begin);

                Writer.Write((uint)0);
                Writer.Write(NameString.Offset);
                Writer.Write(NameString.ByteLength);
                Writer.Write(HashedLengthBytes);
                Writer.Write(ValueOffset);
                Writer.Write(checked((uint)ValueCount));

                foreach (KeyValuePair<string, string> OverridePair in Contract.OverrideHosts.OrderBy(Pair => Pair.Key, StringComparer.OrdinalIgnoreCase))
                {
                    ApiSetString ImportingModuleString = StringTable[OverridePair.Key];
                    ApiSetString HostString = StringTable[OverridePair.Value];

                    int ValueBase = ValuesOffset + (CurrentValueIndex * ValueEntrySize);
                    Writer.Seek(ValueBase, SeekOrigin.Begin);

                    Writer.Write((uint)0);
                    Writer.Write(ImportingModuleString.Offset);
                    Writer.Write(ImportingModuleString.ByteLength);
                    Writer.Write(HostString.Offset);
                    Writer.Write(HostString.ByteLength);

                    CurrentValueIndex++;
                }

                if (!string.IsNullOrWhiteSpace(Contract.DefaultHostName))
                {
                    ApiSetString HostString = StringTable[Contract.DefaultHostName];

                    int ValueBase = ValuesOffset + (CurrentValueIndex * ValueEntrySize);
                    Writer.Seek(ValueBase, SeekOrigin.Begin);

                    Writer.Write((uint)0);
                    Writer.Write((uint)0);
                    Writer.Write((uint)0);
                    Writer.Write(HostString.Offset);
                    Writer.Write(HostString.ByteLength);

                    CurrentValueIndex++;
                }
            }

            for (int Index = 0; Index < ContractCount; Index++)
            {
                int HashBase = HashOffset + (Index * HashEntrySize);
                Writer.Seek(HashBase, SeekOrigin.Begin);

                Writer.Write(HashItems[Index].Hash);
                Writer.Write(HashItems[Index].Index);
            }

            return Stream.ToArray();
        }

        private static ApiSetContractBuild GetOrCreateContract(Dictionary<string, ApiSetContractBuild> ContractTable, string ContractName)
        {
            if (!ContractTable.TryGetValue(ContractName, out ApiSetContractBuild Contract))
            {
                Contract = new ApiSetContractBuild(ContractName);
                ContractTable[ContractName] = Contract;
            }

            return Contract;
        }

        private static string NormalizeContractName(string Name)
        {
            Name = (Name ?? string.Empty).Trim();

            if (Name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                Name = Name[..^4];

            return Name.ToLowerInvariant();
        }

        private static string NormalizeHostName(string Name)
        {
            Name = (Name ?? string.Empty).Trim();

            if (!Name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                Name += ".dll";

            return Name.ToLowerInvariant();
        }

        private static uint ComputeHashedLengthBytes(string ContractNameWithoutDll)
        {
            if (string.IsNullOrEmpty(ContractNameWithoutDll))
                return 0;

            int LastDash = ContractNameWithoutDll.LastIndexOf('-');
            if (LastDash <= 0)
                return checked((uint)(ContractNameWithoutDll.Length * 2));

            string Tail = ContractNameWithoutDll[(LastDash + 1)..];
            bool TailIsDigits = Tail.Length > 0 && Tail.All(char.IsDigit);

            if (TailIsDigits)
                return checked((uint)(LastDash * 2));

            return checked((uint)(ContractNameWithoutDll.Length * 2));
        }

        private static uint ComputeApiSetHash(string ContractNameWithoutDll, uint HashedLengthBytes, uint HashFactor)
        {
            string DllName = (ContractNameWithoutDll ?? string.Empty) + ".dll";
            int HashedLengthChars = checked((int)(HashedLengthBytes / 2));
            int Limit = Math.Min(DllName.Length, HashedLengthChars);

            uint Hash = 0;

            for (int Index = 0; Index < Limit; Index++)
            {
                char CharValue = DllName[Index];

                if (CharValue >= 'A' && CharValue <= 'Z')
                    CharValue = (char)(CharValue + 0x20);

                Hash = unchecked((Hash * HashFactor) + CharValue);
            }

            return Hash;
        }

        private sealed class ApiSetContractBuild
        {
            public readonly string ContractName;
            public string DefaultHostName;
            public readonly Dictionary<string, string> OverrideHosts;

            public ApiSetContractBuild(string ContractName)
            {
                this.ContractName = ContractName;
                DefaultHostName = string.Empty;
                OverrideHosts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }
        }

        private readonly struct ApiSetHashItem
        {
            public readonly uint Hash;
            public readonly uint Index;

            public ApiSetHashItem(uint Hash, uint Index)
            {
                this.Hash = Hash;
                this.Index = Index;
            }
        }

        private readonly struct ApiSetString
        {
            public readonly uint Offset;
            public readonly uint ByteLength;

            public ApiSetString(uint Offset, uint ByteLength)
            {
                this.Offset = Offset;
                this.ByteLength = ByteLength;
            }
        }
    }

    [Flags]
    public enum LinuxSignal
    {
        None = 0,

        SIGHUP = 1 << 0,
        SIGINT = 1 << 1,
        SIGQUIT = 1 << 2,
        SIGILL = 1 << 3,
        SIGTRAP = 1 << 4,
        SIGABRT = 1 << 5,
        SIGBUS = 1 << 6,
        SIGFPE = 1 << 7,
        SIGKILL = 1 << 8,
        SIGUSR1 = 1 << 9,
        SIGSEGV = 1 << 10,
        SIGUSR2 = 1 << 11,
        SIGPIPE = 1 << 12,
        SIGALRM = 1 << 13,
        SIGTERM = 1 << 14,
        SIGSTKFLT = 1 << 15,
        SIGCHLD = 1 << 16,
        SIGCONT = 1 << 17,
        SIGSTOP = 1 << 18,
        SIGTSTP = 1 << 19,
        SIGTTIN = 1 << 20,
        SIGTTOU = 1 << 21,
        SIGURG = 1 << 22,
        SIGXCPU = 1 << 23,
        SIGXFSZ = 1 << 24,
        SIGVTALRM = 1 << 25,
        SIGPROF = 1 << 26,
        SIGWINCH = 1 << 27,
        SIGIO = 1 << 28,
        SIGPWR = 1 << 29,
        SIGSYS = 1 << 30,

        FatalException = SIGILL | SIGBUS | SIGFPE | SIGSEGV
    }

    public static unsafe class LinuxNativeCrashHandler
    {
        private const int SA_SIGINFO = 0x00000004;
        private const int SA_RESETHAND = unchecked((int)0x80000000);

        private const int SIGILL = 4;
        private const int SIGTRAP = 5;
        private const int SIGABRT = 6;
        private const int SIGBUS = 7;
        private const int SIGFPE = 8;
        private const int SIGSEGV = 11;
        private const int SIGSYS = 31;

        private const int SEGV_MAPERR = 1;
        private const int SEGV_ACCERR = 2;

        private const int REG_RIP = 16;
        private const int REG_ERR = 19;
        private const int REG_TRAPNO = 20;

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate void CrashCallback(int sig, ulong faultAddress, ulong rip, IntPtr modulePathUtf8, ulong moduleBase, IntPtr symbolNameUtf8, ulong symbolAddress, int siCode, long trapNo, long err);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void SigActionHandler(int sig, SigInfo* info, void* ucontext);

        private static CrashCallback? _UserCallback;
        private static SigActionHandler? _SignalHandler;

        public static void Install(CrashCallback callback, LinuxSignal signals)
        {
            if (!OperatingSystem.IsLinux())
                return;

            _UserCallback = callback;
            _SignalHandler = OnSignal;

            var sa = default(SigAction);
            sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
            sa.sa_sigaction = Marshal.GetFunctionPointerForDelegate(_SignalHandler);

            foreach (var entry in SignalMap)
            {
                if ((signals & entry.Flag) != 0)
                    Register(entry.Number, &sa);
            }
        }

        public static string GetSegvReason(int siCode)
        {
            return siCode switch
            {
                SEGV_MAPERR => "UNMAPPED",
                SEGV_ACCERR => "PROTECTION",
                _ => $"CODE_{siCode}"
            };
        }

        public static string GetPageFaultAccess(long trapNo, long err)
        {
            if (trapNo != 14)
                return "UNKNOWN";

            bool isWrite = (err & (1 << 1)) != 0;
            bool isExec = (err & (1 << 4)) != 0;

            if (isExec) return "EXECUTE";
            return isWrite ? "WRITE" : "READ";
        }

        private static void Register(int sig, SigAction* sa)
        {
            if (sigaction(sig, sa, null) != 0)
                throw new InvalidOperationException($"sigaction({sig}) failed errno={Marshal.GetLastPInvokeError()}");
        }

        private static void OnSignal(int sig, SigInfo* info, void* uctx)
        {
            var cb = _UserCallback;
            if (cb == null)
            {
                _exit(128 + sig);
                return;
            }

            ulong fault = (ulong)(nuint)info->si_addr;

            ulong rip = 0;
            long err = 0;
            long trapNo = 0;
            TryGetContext(uctx, out rip, out err, out trapNo);

            IntPtr modulePath = IntPtr.Zero;
            ulong moduleBase = 0;
            IntPtr symbolName = IntPtr.Zero;
            ulong symbolAddr = 0;

            if (rip != 0 && dladdr((IntPtr)(nuint)rip, out var di) != 0)
            {
                modulePath = di.dli_fname;
                moduleBase = (ulong)(nuint)di.dli_fbase;
                symbolName = di.dli_sname;
                symbolAddr = (ulong)(nuint)di.dli_saddr;
            }

            cb(sig, fault, rip, modulePath, moduleBase, symbolName, symbolAddr, info->si_code, trapNo, err);

            _exit(128 + sig);
        }

        private static void TryGetContext(void* uctx, out ulong rip, out long err, out long trapNo)
        {
            rip = 0;
            err = 0;
            trapNo = 0;

            try
            {
                var ctx = (UContext64*)uctx;
                rip = (ulong)ctx->uc_mcontext.gregs[REG_RIP];
                err = ctx->uc_mcontext.gregs[REG_ERR];
                trapNo = ctx->uc_mcontext.gregs[REG_TRAPNO];
            }
            catch
            {
            }
        }

        private readonly struct SignalEntry
        {
            public readonly LinuxSignal Flag;
            public readonly int Number;

            public SignalEntry(LinuxSignal flag, int number)
            {
                Flag = flag;
                Number = number;
            }
        }

        private static readonly SignalEntry[] SignalMap =
        {
        new(LinuxSignal.SIGILL, SIGILL),
        new(LinuxSignal.SIGTRAP, SIGTRAP),
        new(LinuxSignal.SIGBUS, SIGBUS),
        new(LinuxSignal.SIGFPE, SIGFPE),
        new(LinuxSignal.SIGSEGV, SIGSEGV),
        new(LinuxSignal.SIGSYS, SIGSYS),
    };

        [StructLayout(LayoutKind.Sequential)]
        private struct SigInfo
        {
            public int si_signo;
            public int si_errno;
            public int si_code;
            public void* si_addr;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SigSet
        {
            public fixed ulong __val[16];
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SigAction
        {
            public IntPtr sa_sigaction;
            public SigSet sa_mask;
            public int sa_flags;
            public IntPtr sa_restorer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DlInfo
        {
            public IntPtr dli_fname;
            public IntPtr dli_fbase;
            public IntPtr dli_sname;
            public IntPtr dli_saddr;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StackT
        {
            public void* ss_sp;
            public int ss_flags;
            public nuint ss_size;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MContext64
        {
            public fixed long gregs[23];
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UContext64
        {
            public ulong uc_flags;
            public void* uc_link;
            public StackT uc_stack;
            public MContext64 uc_mcontext;
        }

        [DllImport("libc", SetLastError = true)]
        private static extern int sigaction(int signum, SigAction* act, SigAction* oldact);

        [DllImport("libc", SetLastError = true)]
        private static extern int dladdr(IntPtr addr, out DlInfo info);

        [DllImport("libc", SetLastError = true)]
        private static extern void _exit(int status);
    }
}
