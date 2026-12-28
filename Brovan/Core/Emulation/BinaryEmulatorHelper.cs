using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.Linux;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation
{
    /// <summary>
    /// Windows syscall handling interface.
    /// </summary>
    public interface IWinSyscall
    {
        /// <remarks>
        /// x64 arguments are R10 (moved from RCX), RDX, R8, R9, then the stack. x86 arguments are on the
        /// stack after two return addresses (ESP+8), or after one (ESP+4) on a direct blob startup.
        /// </remarks>
        public NTSTATUS Handle(BinaryEmulator Instance);

        public WinSyscallDomain Domain => WinSyscallDomain.KernelLock;

        // For a Resolved call: KernelLock, Scheduler or Self, answered before the dispatch takes a lock.
        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) => WinSyscallDomain.KernelLock;
    }

    public enum WinSyscallDomain : byte
    {
        KernelLock,

        // The handler touches only scheduler state and guest memory. It runs under SchedulerLock, and under KernelLock
        // instead when the work around it needs that lock.
        Scheduler,

        // The objects the call names decide, through IWinSyscall.ResolveDomain.
        Resolved,

        // The handler takes the locks it needs and runs with none held.
        Self,
    }

    public enum SyscallAbi
    {
        X86,
        X64
    }

    public struct LinuxSyscallContext
    {
        public SyscallAbi Abi;
        public ulong Arg0;
        public ulong Arg1;
        public ulong Arg2;
        public ulong Arg3;
        public ulong Arg4;
        public ulong Arg5;
    }

    public struct WinSyscallEntry
    {
        public uint Number;
        public string Name;
        public IWinSyscall Handler;
        public WinSyscallDomain Domain;
    }

    public sealed class SyscallDispatchTable<TEntry> where TEntry : struct
    {
        public static readonly SyscallDispatchTable<TEntry> Empty = new SyscallDispatchTable<TEntry>(Array.Empty<ushort>(), new TEntry[1]);

        private readonly ushort[] _indexMap;
        private readonly TEntry[] _entries;

        internal SyscallDispatchTable(ushort[] IndexMap, TEntry[] Entries)
        {
            _indexMap = IndexMap;
            _entries = Entries;
        }

        public TEntry Lookup(uint Number)
        {
            ushort[] Map = _indexMap;
            return _entries[Number < (uint)Map.Length ? Map[Number] : 0];
        }

        public ReadOnlySpan<TEntry> Entries => _entries.AsSpan(1);
    }

    /// <summary>
    /// Linux syscall handling interface.
    /// </summary>
    public interface ILinuxSyscall
    {
        /// <summary>
        /// Handler for Linux syscalls.
        /// </summary>
        /// <param name="Instance">the emulator's instance.</param>
        /// <remarks>
        /// <para>
        /// The convention for x64 linux syscalls by parameter order is RDI, RSI, RDX, R10, R8, R9.
        /// </para>
        /// <para>
        /// The convention for x86 linux syscalls by parameter order is EBX, ECX, EDX, ESI, EDI, EBP.
        /// </para>
        /// </remarks>
        public void Handle(BinaryEmulator Instance, LinuxSyscallsHelper Helper, LinuxSyscallContext Context);
    }

    public enum GuestOsKind
    {
        Windows,
        Linux,
        Generic
    }

    public interface IGuestEnvironment
    {
        GuestOsKind Os { get; }

        bool SupportsConcurrentSyscalls { get; }

        void Initialize(BinaryEmulator Instance, BinaryFile Binary);
        void Start(BinaryEmulator Instance);

        // Runs at emulator dispose, after the backend has stopped and before it is disposed.
        void Shutdown(BinaryEmulator Instance) { }

        // Runs once, with no lock held, when the scheduler returned after the guest ended (MarkGuestEnded), not
        // after a debugger pause or a run limit.
        void OnGuestEnded(BinaryEmulator Instance) { }

        GuestEndDescription DescribeEnd(BinaryEmulator Instance, uint Status) => default;

        string DescribeGuest(BinaryEmulator Instance) => null;

        int ReportedProcessors => Math.Clamp(Environment.ProcessorCount, 1, 64);

        string DescribeGuestKernel() => null;

        // True when an ended guest cannot run again, so the debugger's run after the end is refused.
        bool StaysEnded => false;

        bool TryHandleSyscall(BinaryEmulator Instance);
        bool TryHandleInterrupt(BinaryEmulator Instance, uint InterruptNumber);

        // Core sends this vector down the syscall path, not the interrupt path.
        uint SyscallGateVector => uint.MaxValue;

        // The guest kernel reads x86 arguments only where the WOW64 gate puts them.
        bool PassesArgumentsToGuestKernel(BinaryEmulator Instance) => true;
        bool TryHandleSyscallGate(BinaryEmulator Instance, uint Vector) => false;

        // False when the thread's active wait is checked and completed from scheduler state alone, under SchedulerLock.
        bool WaitNeedsKernelLock(BinaryEmulator Instance, EmulatedThread Thread) => true;

        bool RaisableFromUserMode(uint Vector);
        void HandlePrivilegedInstruction(BinaryEmulator Instance);
        void HandleInvalidInstruction(BinaryEmulator Instance);
        bool HandleInvalidMemory(BinaryEmulator Instance, BackendMemoryAccessType Type, ulong Address, uint Size, ulong Value);
        bool EndsThreadOnNullFetch(uint ThreadId);

        ulong CreateInitialThread(BinaryEmulator Instance);
        EmulatedThread CreateEmulatedThread(BinaryEmulator Instance, ulong StartAddress, string Name = null!, ulong Parameter = 0, ulong? StackSizeOverride = null, int BasePriority = 8);
        // Runs without KernelLock on SMP: with thread residency it writes only the processor's registers.
        void OnThreadContextLoaded(BinaryEmulator Instance, EmulatedThread Thread);
        // Runs under KernelLock after a thread ended its own slice.
        void OnThreadTerminated(BinaryEmulator Instance, EmulatedThread Thread);
        // Checkable under the scheduler lock, but KernelLock sees more. The answer can change while the wait lasts.
        bool WaitPrefersKernelLock(BinaryEmulator Instance, EmulatedThread Thread) => false;

        // False while a guest callback that runs inside its processor's run reads state that other workers change.
        bool InRunCallbacksAllowWorkers(BinaryEmulator Instance) => true;
        // Runs under SchedulerLock alone, after the state is Terminated.
        void OnThreadEnded(BinaryEmulator Instance, EmulatedThread Thread) { }
        // Runs from the debugger while emulation is stopped.
        void OnDebuggerRegistersWritten(BinaryEmulator Instance, EmulatedThread Thread) { }
        // Runs under SchedulerLock and reads only scheduler state.
        bool HasPendingGuestWork(BinaryEmulator Instance, EmulatedThread Thread);

        // Runs between slices. True when finished host work needs a wakeup scan.
        bool PollHostWork(BinaryEmulator Instance) => false;

        // Runs on any thread without KernelLock and never blocks, because the caller can hold SchedulerLock.
        int HostWorkDelayMs(BinaryEmulator Instance, Span<int> PerClient = default) => HostWorkDelay.Due;

        string[] HostWorkNames => Array.Empty<string>();

        // True while host work or another process can still wake a thread, so the scheduler waits instead of ending.
        bool AwaitsHostWork(BinaryEmulator Instance) => false;

        void OnTerminationRequested(BinaryEmulator Instance) { }

        // Runs without KernelLock, and work that needs it takes BinaryEmulator.EnterKernelLockScope.
        void RefreshGuestClock(BinaryEmulator Instance) { }

        bool IsHandleSignaled(BinaryEmulator Instance, ulong Handle) => false;

        // False while the thread cannot park in guest ring 0.
        bool TryGetSegmentBase(EmulatedThread Thread, out ulong Base)
        {
            Base = 0;
            return false;
        }

        // An APC, an exception or a loader thunk changes the registers before the first instruction of a slice.
        bool NeedsLiveRegisters(EmulatedThread Thread) => true;

        bool WaitsInHost(EmulatedThread Thread) => false;

        // Both under SchedulerLock, while the thread has its place and its word.
        void OnPlaceOpened(BinaryEmulator Instance, EmulatedThread Thread) { }

        void OnPlaceClosing(BinaryEmulator Instance, EmulatedThread Thread) { }

        // Under SchedulerLock. The thread gets the wait that its system call would have started in the host.
        void OnParkedThreadTaken(BinaryEmulator Instance, EmulatedThread Thread, GuestWaitClient Client, ulong Argument, long Deadline, bool Expired) { }

        // The run can end with another thread than Thread, or with none. CurrentThread says which.
        bool ExecuteThreadSlice(BinaryEmulator Instance, EmulatedThread Thread, uint QuantumInstructions, out bool State);
        void OnThreadWaitSatisfied(BinaryEmulator Instance, EmulatedThread Thread);
    }

    public interface IGuestMemory
    {
        // Overlap, not containment.
        bool IsRegionMapped(ulong Address, ulong Size);

        bool ReadMemory(ulong Address, Span<byte> Destination);

        bool WriteMemory(ulong Address, ReadOnlySpan<byte> Source);

        IntPtr GetHostPointer(ulong Address, ulong Size);

        IntPtr PinBacking(IntPtr HostPointer, ulong Size) => IntPtr.Zero;

        void UnpinBacking(IntPtr Pin) { }

        bool RebackRegionWithHostMemory(ulong BaseAddress, ulong Size, IntPtr HostPointer);

        // See IEmulationBackend.ViewsAdoptedFiles.
        bool ViewsAdoptedFiles => false;

        // See IEmulationBackend.AdoptViewableStorage. The backend disposes Owner once the storage is released and no guest page shows it.
        IntPtr AdoptViewableStorage(IntPtr HostPointer, ulong Size, IDisposable Owner, Microsoft.Win32.SafeHandles.SafeFileHandle File) => IntPtr.Zero;

        void ReleaseSharedStorage(IntPtr Storage) { }

        // Contents are lost.
        bool RestoreRegionBacking(ulong BaseAddress, ulong Size);

        // The range must be committed private memory. False leaves it unchanged.
        bool MirrorHostMemory(ulong Address, ulong Size, IntPtr HostPointer, out ulong Token)
        {
            Token = 0;
            return false;
        }

        // False when the mirror is gone, so the caller copies instead.
        bool FlushMirror(ulong Address, ulong Token, bool KeepWritable = false) => false;

        bool InvalidateMirror(ulong Address, ulong Token) => false;

        bool UnmirrorHostMemory(ulong Address, ulong Token) => false;

        LogFlags GuestLogFlags { get; }

        void TriggerEventMessage(string Message, LogFlags Flags);

        FrameStats Frames { get; }

        // The hold keeps the host window for a guest surface until ReleaseHostWindowHold.
        IntPtr EnsureHostWindowHandle(ulong GuestHwnd, out object Hold);

        // Comes before the first present, which covers what the guest drew into the window.
        void BeginHostPresentation(object Hold);

        void ReleaseHostWindowHold(object Hold);

        OS.SharedHelpers.DpiAwareness GetHostWindowAwareness(object Hold);

        IntPtr HostXcbConnection();

        // Takes ownership of Host and retains Source for imports. Release Hold with ReleaseGpuShare.
        bool TryShareGpuObject(GpuShareKind Kind, SafeHandle Host, object Source, bool NtSharing, out uint GlobalHandle, out object Hold);

        // Access uses DXGI shared resource flags.
        ulong OpenGpuShareHandle(object Hold, uint Access);

        // Release a non-null reference with ReleaseGpuShare.
        object? ReferenceGpuShare(GpuShareKind Kind, ulong GuestValue, bool NtHandle, out SafeHandle? Host, out object? Source, out uint GlobalHandle);

        void ReleaseGpuShare(object Hold);
    }

    public enum GpuShareKind : byte
    {
        Memory,
        Semaphore,
    }

    [Flags]
    public enum SpecialProtections
    {
        None = 0,
        Guard = 1 << 0
    }

    [Flags]
    public enum AllocationType
    {
        None = 1 << 0,
        Reserved = 1 << 1,
        Commited = 1 << 2,
        Image = 1 << 3,
    }

    public struct MemoryRegion : IEquatable<MemoryRegion>
    {
        /// <summary>
        /// The base address of the memory region.
        /// </summary>
        public ulong BaseAddress;

        /// <summary>
        /// The size of the memory region.
        /// </summary>
        public ulong Size;

        public ulong RequestedSize;

        public ulong AllocationBase;

        // Without the PAGE_TARGETS_* and enclave bits, which say how to make a change and not what the pages are.
        private const uint PageProtectionBits = 0x7FF;

        public uint AllocationProtect
        {
            readonly get => field;
            set => field = value & PageProtectionBits;
        }

        public uint Protect
        {
            readonly get => field;
            set => field = value & PageProtectionBits;
        }

        public bool IsReserved;
        public bool IsCommitted;

        // NT: secured VAD.
        public bool IsSecured;

        // NT: a view of a SEC_NO_CHANGE section.
        public bool IsNoChange;

        public bool IsWriteWatch;

        // NT: placeholder VAD, and an allocation that replaced one.
        public bool IsPlaceholder;
        public bool FromPlaceholder;

        /// <summary>
        /// Initial memory protections when the region was allocated.
        /// </summary>
        public MemoryProtection InitialProtections;

        /// <summary>
        /// Memory protections.
        /// </summary>
        public MemoryProtection Protections;

        /// <summary>
        /// Special protections for the memory region (other than read, write or execute)
        /// </summary>
        public SpecialProtections SpecialProtections;

        /// <summary>
        /// Allocation flags for the memory region.
        /// </summary>
        public AllocationType Flags;

        /// <summary>
        /// Indicates the start and end of the poisoned memory. will only be set if the page size is not aligned.
        /// </summary>
        public ValueTuple<ulong, ulong> PoisonedMemory;

        public readonly bool Equals(MemoryRegion Other)
        {
            return BaseAddress == Other.BaseAddress
                && Size == Other.Size
                && RequestedSize == Other.RequestedSize
                && AllocationBase == Other.AllocationBase
                && AllocationProtect == Other.AllocationProtect
                && Protect == Other.Protect
                && IsReserved == Other.IsReserved
                && IsCommitted == Other.IsCommitted
                && IsSecured == Other.IsSecured
                && IsNoChange == Other.IsNoChange
                && IsWriteWatch == Other.IsWriteWatch
                && IsPlaceholder == Other.IsPlaceholder
                && FromPlaceholder == Other.FromPlaceholder
                && InitialProtections == Other.InitialProtections
                && Protections == Other.Protections
                && SpecialProtections == Other.SpecialProtections
                && Flags == Other.Flags
                && PoisonedMemory.Item1 == Other.PoisonedMemory.Item1
                && PoisonedMemory.Item2 == Other.PoisonedMemory.Item2;
        }

        public override readonly bool Equals(object? Obj) => Obj is MemoryRegion Other && Equals(Other);

        public override readonly int GetHashCode() => HashCode.Combine(BaseAddress, Size, AllocationBase, Protect, Flags);
    }

    public readonly struct FreedRange
    {
        public readonly ulong BaseAddress;
        public readonly ulong Size;

        public FreedRange(ulong BaseAddress, ulong Size)
        {
            this.BaseAddress = BaseAddress;
            this.Size = Size;
        }
    }

    public class EmulatorSnapshot
    {
        public Dictionary<Registers, ulong> Registers { get; set; }
        public Dictionary<ulong, byte[]> MemoryRegions { get; set; }
        public HashSet<ulong> OriginalRegionAddresses { get; set; }
    }

    /// <summary>
    /// <see cref="Socket"/> wrapper to enforce the network policies.
    /// </summary>

    public class BrovanSocket : IDisposable
    {
        private readonly Socket _socket;
        private readonly NetworkAccessPolicy _policy;

        // .NET calls a socket disconnected after a shutdown of one direction, and names no peer from then on.
        private EndPoint? _shutPeer;

        public BrovanSocket(AddressFamily Family, SocketType Type, ProtocolType protocolType, NetworkAccessPolicy AccessPolicy)
        {
            _policy = AccessPolicy ?? throw new ArgumentNullException(nameof(AccessPolicy));
            if (!_policy.HasAnyAccess())
                throw new UnauthorizedAccessException("Session does not have any socket access.");

            _socket = new Socket(Family, Type, protocolType);
        }

        private BrovanSocket(Socket socket, NetworkAccessPolicy AccessPolicy)
        {
            _socket = socket ?? throw new ArgumentNullException(nameof(socket));
            _policy = AccessPolicy ?? throw new ArgumentNullException(nameof(AccessPolicy));
            if (!_policy.HasAnyAccess())
                throw new UnauthorizedAccessException("Session does not have any socket access.");
        }

        // For Socket.Select only.
        internal Socket Selectable => _socket;

        public int Available => _socket.Available;
        public bool Blocking { get => _socket.Blocking; set => _socket.Blocking = value; }
        public bool Connected => _shutPeer != null || _socket.Connected;
        public bool IsBound => _socket.IsBound;
        public bool DontFragment { get => _socket.DontFragment; set => _socket.DontFragment = value; }
        public bool DualMode { get => _socket.DualMode; set => _socket.DualMode = value; }
        public bool ExclusiveAddressUse { get => _socket.ExclusiveAddressUse; set => _socket.ExclusiveAddressUse = value; }
        public EndPoint RemoteEndPoint
        {
            get
            {
                EndPoint Remote = _shutPeer ?? _socket.RemoteEndPoint;
                EnsureCanAccessEndpoint(Remote);
                return Remote;
            }
        }

        public EndPoint LocalEndPoint
        {
            get
            {
                EndPoint Local = _socket.LocalEndPoint;
                if (_policy.Mode != NetworkAccessMode.Full)
                    EnsureCanBindEndpoint(Local);

                return Local;
            }
        }

        // As MIB_TCP_STATE numbers it, or 0 when the host gives none.
        public uint TcpState
        {
            get
            {
                const uint IocInOut = 0xC0000000;
                const uint IocVendor = 0x18000000;
                const int SioTcpInfo = unchecked((int)(IocInOut | IocVendor | 39));
                const int TcpInfoBytes = 88;
                const int TcpInfoOption = 11;
                try
                {
                    if (OperatingSystem.IsWindows())
                    {
                        byte[] Info = new byte[TcpInfoBytes];
                        _socket.IOControl(SioTcpInfo, new byte[sizeof(uint)], Info);
                        uint State = BinaryPrimitives.ReadUInt32LittleEndian(Info);
                        return State < 11 ? State + 1 : 0;
                    }

                    Span<byte> First = stackalloc byte[sizeof(ulong)];
                    _socket.GetRawSocketOption((int)SocketOptionLevel.Tcp, TcpInfoOption, First);

                    // Linux: ESTABLISHED, SYN_SENT, SYN_RECV, FIN_WAIT1, FIN_WAIT2, TIME_WAIT, CLOSE, CLOSE_WAIT, LAST_ACK, LISTEN, CLOSING, NEW_SYN_RECV.
                    ReadOnlySpan<byte> States = [0, 5, 3, 4, 6, 7, 11, 1, 8, 10, 2, 9, 4];
                    return First[0] < States.Length ? States[First[0]] : 0u;
                }
                catch (SocketException)
                {
                    return 0;
                }
            }
        }

        public AddressFamily AddressFamily => _socket.AddressFamily;
        public SocketType SocketType => _socket.SocketType;
        public ProtocolType ProtocolType => _socket.ProtocolType;
        public int AvailableBytes => _socket.Available;
        public int SendBufferSize { get => _socket.SendBufferSize; set => _socket.SendBufferSize = value; }
        public int ReceiveBufferSize { get => _socket.ReceiveBufferSize; set => _socket.ReceiveBufferSize = value; }
        public int SendTimeout { get => _socket.SendTimeout; set => _socket.SendTimeout = value; }
        public int ReceiveTimeout { get => _socket.ReceiveTimeout; set => _socket.ReceiveTimeout = value; }
        public LingerOption LingerState { get => _socket.LingerState; set => _socket.LingerState = value; }
        public bool NoDelay { get => _socket.NoDelay; set => _socket.NoDelay = value; }
        public short Ttl { get => _socket.Ttl; set => _socket.Ttl = value; }

        private void EnsureCanAccessEndpoint(EndPoint? endPoint)
        {
            if (endPoint == null)
                return;

            if (!_policy.IsEndpointAllowed(endPoint))
                throw new SecurityException("The remote endpoint is not whitelisted.");
        }

        private void EnsureCanAccessAddress(IPAddress? address)
        {
            if (address == null)
                return;

            if (!_policy.IsAddressAllowed(address))
                throw new SecurityException("The remote endpoint is not whitelisted.");
        }

        private void EnsureCanAccessAddresses(IEnumerable<IPAddress>? addresses)
        {
            if (addresses == null)
                return;

            foreach (IPAddress Address in addresses)
                EnsureCanAccessAddress(Address);
        }

        private void EnsureCanAccessHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return;

            try
            {
                IPAddress[] Resolved = Dns.GetHostAddresses(host);
                EnsureCanAccessAddresses(Resolved);
            }
            catch (SocketException)
            {
            }
            catch (ArgumentException)
            {
            }
        }

        private void EnsureCanBindEndpoint(EndPoint? endPoint)
        {
            if (endPoint == null)
                return;

            if (!_policy.IsLocalBindAllowed(endPoint))
                throw new SecurityException("The local endpoint is not whitelisted.");
        }

        private void EnsureCurrentRemoteAllowed()
        {
            EndPoint? remoteEndPoint = null;
            try
            {
                remoteEndPoint = _shutPeer ?? _socket.RemoteEndPoint;
            }
            catch (SocketException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                throw;
            }

            if (remoteEndPoint != null && !_policy.IsEndpointAllowed(remoteEndPoint))
                throw new SecurityException("The remote endpoint is not whitelisted.");
        }

        public void Connect(EndPoint endPoint)
        {
            EnsureCanAccessEndpoint(endPoint);
            _socket.Connect(endPoint);
        }

        public void Connect(IPAddress address, int port) => Connect(new IPEndPoint(address, port));

        public void Connect(string host, int port)
        {
            EnsureCanAccessHost(host);
            _socket.Connect(host, port);
        }

        public void Connect(string host, int port, string? localIP)
        {
            if (!string.IsNullOrWhiteSpace(localIP) && IPAddress.TryParse(localIP, out IPAddress? LocalAddress))
                EnsureCanBindEndpoint(new IPEndPoint(LocalAddress!, 0));

            EnsureCanAccessHost(host);
            _socket.Connect(host, port);
        }

        public void Connect(IPAddress[] addresses, int port)
        {
            EnsureCanAccessAddresses(addresses);
            _socket.Connect(addresses, port);
        }

        public IAsyncResult BeginConnect(EndPoint remoteEP, AsyncCallback? callback, object? state)
        {
            EnsureCanAccessEndpoint(remoteEP);
            return _socket.BeginConnect(remoteEP, callback, state);
        }

        public IAsyncResult BeginConnect(IPAddress address, int port, AsyncCallback? callback, object? state)
            => BeginConnect(new IPEndPoint(address, port), callback, state);

        public IAsyncResult BeginConnect(IPAddress[] addresses, int port, AsyncCallback? callback, object? state)
        {
            EnsureCanAccessAddresses(addresses);
            return _socket.BeginConnect(addresses, port, callback, state);
        }

        public IAsyncResult BeginConnect(string host, int port, AsyncCallback? callback, object? state)
        {
            EnsureCanAccessHost(host);
            return _socket.BeginConnect(host, port, callback, state);
        }

        public void EndConnect(IAsyncResult asyncResult) => _socket.EndConnect(asyncResult);

        public Task ConnectAsync(EndPoint remoteEP)
        {
            EnsureCanAccessEndpoint(remoteEP);
            return _socket.ConnectAsync(remoteEP);
        }

        public ValueTask ConnectAsync(EndPoint remoteEP, CancellationToken cancellationToken)
        {
            EnsureCanAccessEndpoint(remoteEP);
            return _socket.ConnectAsync(remoteEP, cancellationToken);
        }

        public Task ConnectAsync(IPAddress address, int port)
            => ConnectAsync(new IPEndPoint(address, port));

        public ValueTask ConnectAsync(IPAddress address, int port, CancellationToken cancellationToken)
            => ConnectAsync(new IPEndPoint(address, port), cancellationToken);

        public Task ConnectAsync(IPAddress[] addresses, int port)
        {
            EnsureCanAccessAddresses(addresses);
            return _socket.ConnectAsync(addresses, port);
        }

        public ValueTask ConnectAsync(IPAddress[] addresses, int port, CancellationToken cancellationToken)
        {
            EnsureCanAccessAddresses(addresses);
            return _socket.ConnectAsync(addresses, port, cancellationToken);
        }

        public Task ConnectAsync(string host, int port)
        {
            EnsureCanAccessHost(host);
            return _socket.ConnectAsync(host, port);
        }

        public ValueTask ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            EnsureCanAccessHost(host);
            return _socket.ConnectAsync(host, port, cancellationToken);
        }

        public bool ConnectAsync(SocketAsyncEventArgs args)
        {
            EnsureCanAccessEndpoint(args?.RemoteEndPoint);
            return _socket.ConnectAsync(args);
        }

        public BrovanSocket Accept()
        {
            Socket accepted = _socket.Accept();
            try
            {
                return new BrovanSocket(accepted, _policy);
            }
            catch
            {
                try { accepted.Dispose(); } catch { }
                throw;
            }
        }

        public int Send(ReadOnlySpan<byte> data)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Send(data);
        }

        public int Send(byte[] data)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Send(data);
        }

        public int Send(ReadOnlySpan<byte> data, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Send(data, flags);
        }

        public int Send(byte[] data, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Send(data, flags);
        }

        public int Send(byte[] data, int offset, int size, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Send(data, offset, size, flags);
        }

        public int Send(ReadOnlySpan<byte> data, SocketFlags flags, out SocketError error)
        {
            EnsureCurrentRemoteAllowed();
            int Sent = _socket.Send(data, flags, out error);
            return FailedBefore(error) ? _socket.Send(data, flags, out error) : Sent;
        }

        // A Linux host fails a datagram send with the unreachable port of an earlier one.
        private bool FailedBefore(SocketError error) =>
            error == SocketError.ConnectionRefused && _socket.SocketType == SocketType.Dgram && !OperatingSystem.IsWindows();

        public bool SendAsync(SocketAsyncEventArgs args)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.SendAsync(args);
        }

        public int SendTo(byte[] data, int offset, int size, SocketFlags flags, EndPoint remoteEP)
        {
            EnsureCanAccessEndpoint(remoteEP);
            return _socket.SendTo(data, offset, size, flags, remoteEP);
        }

        public int Receive(Span<byte> data, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Receive(data, flags);
        }

        public int Receive(byte[] data, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Receive(data, flags);
        }

        public int Receive(byte[] data, int offset, int size, SocketFlags flags)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Receive(data, offset, size, flags);
        }

        public int Receive(Span<byte> data, SocketFlags flags, out SocketError error)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.Receive(data, flags, out error);
        }

        public bool ReceiveAsync(SocketAsyncEventArgs args)
        {
            EnsureCurrentRemoteAllowed();
            return _socket.ReceiveAsync(args);
        }

        public int SendTo(ReadOnlySpan<byte> data, EndPoint remoteEP, out SocketError error)
        {
            EnsureCanAccessEndpoint(remoteEP);
            int Sent = TrySendTo(data, remoteEP, out error);
            return FailedBefore(error) ? TrySendTo(data, remoteEP, out error) : Sent;
        }

        private int TrySendTo(ReadOnlySpan<byte> data, EndPoint remoteEP, out SocketError error)
        {
            error = SocketError.Success;
            try
            {
                return _socket.SendTo(data, SocketFlags.None, remoteEP);
            }
            catch (SocketException Ex)
            {
                error = Ex.SocketErrorCode;
                return 0;
            }
        }

        /// <returns>False when the policy refuses the sender, whose datagram is dropped.</returns>
        public bool TryReceiveFrom(Span<byte> buffer, SocketFlags flags, out int received, out IPEndPoint? from, out SocketError error)
        {
            SocketAddress Name = new SocketAddress(_socket.AddressFamily);
            received = 0;
            from = null;
            error = SocketError.Success;
            try
            {
                received = _socket.ReceiveFrom(buffer, flags, Name);
            }
            catch (SocketException Ex)
            {
                error = Ex.SocketErrorCode;
            }

            if (Name.Size >= SocketAddress.GetMaximumAddressSize(_socket.AddressFamily) && Name.Family == _socket.AddressFamily)
                from = (IPEndPoint)new IPEndPoint(IPAddress.Any, 0).Create(Name);

            if (error != SocketError.Success)
            {
                // The host names no sender for most errors.
                if (from is { Port: 0 })
                    from = null;

                return true;
            }

            if (from != null && _policy.IsEndpointAllowed(from))
                return true;

            buffer.Slice(0, received).Clear();
            received = 0;
            if ((flags & SocketFlags.Peek) != 0)
                TryReceiveFrom(buffer, SocketFlags.None, out _, out _, out _);

            return false;
        }

        /// <returns>True when the next datagram came from a sender the policy refuses, and is gone.</returns>
        public bool DropRefusedDatagram()
        {
            if (_policy.Mode == NetworkAccessMode.Full)
                return false;

            byte[] Datagram = System.Buffers.ArrayPool<byte>.Shared.Rent(ushort.MaxValue);
            try
            {
                return !TryReceiveFrom(Datagram, SocketFlags.Peek, out _, out _, out _);
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(Datagram);
            }
        }

        // Only a Windows host reports an unreachable port on a socket that is not connected.
        public void ReportUnreachable(bool enabled)
        {
            const int SioUdpConnReset = unchecked((int)0x9800000C);
            if (OperatingSystem.IsWindows())
                _socket.IOControl(SioUdpConnReset, BitConverter.GetBytes(enabled ? 1 : 0), null);
        }

        // A Linux host does not show an unreachable port as readable, but the next receive takes it.
        public bool HasUnreachable => !OperatingSystem.IsWindows() && _socket.SocketType == SocketType.Dgram && _socket.Poll(0, SelectMode.SelectError);

        public void DropUnreachable() => _socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error);

        public int ReceiveFrom(byte[] buffer, int offset, int size, SocketFlags flags, ref EndPoint remoteEP)
        {
            int Received = _socket.ReceiveFrom(buffer, offset, size, flags, ref remoteEP);
            if (remoteEP != null && !_policy.IsEndpointAllowed(remoteEP))
            {
                if (Received > 0)
                    Array.Clear(buffer, offset, Received);

                throw new SecurityException("The remote endpoint is not whitelisted.");
            }

            return Received;
        }

        public object GetSocketOption(SocketOptionLevel level, SocketOptionName optionName) => _socket.GetSocketOption(level, optionName);
        public byte[] GetSocketOption(SocketOptionLevel level, SocketOptionName optionName, int optionLength) => _socket.GetSocketOption(level, optionName, optionLength);
        public void SetSocketOption(SocketOptionLevel level, SocketOptionName optionName, bool optionValue) => _socket.SetSocketOption(level, optionName, optionValue);
        public void SetSocketOption(SocketOptionLevel level, SocketOptionName optionName, int optionValue) => _socket.SetSocketOption(level, optionName, optionValue);
        public void SetSocketOption(SocketOptionLevel level, SocketOptionName optionName, byte[] optionValue) => _socket.SetSocketOption(level, optionName, optionValue);

        public void Bind(EndPoint localEP)
        {
            EnsureCanBindEndpoint(localEP);
            _socket.Bind(localEP);
        }

        public void Listen(int backlog)
        {
            if (!_policy.HasAnyAccess())
                throw new UnauthorizedAccessException("Session does not have any socket access.");

            if (_policy.Mode != NetworkAccessMode.Full)
            {
                EndPoint? localEndPoint = null;
                try
                {
                    localEndPoint = _socket.LocalEndPoint;
                }
                catch (SocketException)
                {
                }

                if (localEndPoint == null || !_policy.IsEndpointAllowed(localEndPoint))
                    throw new SecurityException("The local endpoint is not whitelisted.");
            }

            _socket.Listen(backlog);
        }

        public bool Poll(int microSeconds, SelectMode mode) => _socket.Poll(microSeconds, mode);

        public void Shutdown(SocketShutdown how)
        {
            EnsureCurrentRemoteAllowed();
            EndPoint? Peer = _shutPeer ?? (_socket.Connected ? _socket.RemoteEndPoint : null);
            _socket.Shutdown(how);
            _shutPeer = Peer;
        }

        public void Disconnect(bool reuseSocket)
        {
            EnsureCurrentRemoteAllowed();
            _socket.Disconnect(reuseSocket);
            _shutPeer = null;
        }

        public void Close() => _socket.Close();
        public void Close(int timeout) => _socket.Close(timeout);
        public void Dispose() => _socket.Dispose();
    }

    public readonly struct ApiSetOverrideKey : IEquatable<ApiSetOverrideKey>
    {
        public readonly string ContractName;
        public readonly string ImportingModuleName;

        public ApiSetOverrideKey(string ContractName, string ImportingModuleName)
        {
            this.ContractName = ContractName ?? string.Empty;
            this.ImportingModuleName = ImportingModuleName ?? string.Empty;
        }

        public bool Equals(ApiSetOverrideKey Other)
        {
            return string.Equals(ContractName, Other.ContractName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(ImportingModuleName, Other.ImportingModuleName, StringComparison.OrdinalIgnoreCase);
        }

        public override bool Equals(object Obj)
        {
            return Obj is ApiSetOverrideKey Other && Equals(Other);
        }

        public override int GetHashCode()
        {
            int Hash1 = StringComparer.OrdinalIgnoreCase.GetHashCode(ContractName);
            int Hash2 = StringComparer.OrdinalIgnoreCase.GetHashCode(ImportingModuleName);
            return unchecked((Hash1 * 397) ^ Hash2);
        }
    }

    /// <summary>
    /// Helper functions for handling windows emulation
    /// </summary>
    public class HelperFunctions
    {
        /// <summary>
        /// Internal mapping of known API Set DLLs to their actual host DLLs.
        /// </summary>
        public static readonly Dictionary<string, string> ApiSetMap = new()
        {
            ["api-ms-onecoreuap-print-render-l1-1-0.dll"] = "printrenderapihost.dll",
            ["api-ms-win-appmodel-advertisingid-l1-1-0.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-identity-l1-2-0.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-lifecyclepolicy-l1-1-0.dll"] = "rmclient.dll",
            ["api-ms-win-appmodel-runtime-internal-l1-1-11.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-runtime-l1-1-7.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-state-l1-1-2.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-state-l1-2-0.dll"] = "kernel.appcore.dll",
            ["api-ms-win-appmodel-unlock-l1-1-0.dll"] = "kernel.appcore.dll",
            ["api-ms-win-audiocore-spatial-config-l1-1-0.dll"] = "windows.media.devices.dll",
            ["api-ms-win-base-bootconfig-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-base-util-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-composition-redirection-l1-1-0.dll"] = "dwmredir.dll",
            ["api-ms-win-composition-windowmanager-l1-1-0.dll"] = "udwm.dll",
            ["api-ms-win-containers-cmclient-l1-1-1.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmclient-l1-2-0.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmclient-l1-3-0.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmclient-l1-4-0.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmclient-l1-5-3.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmdiagclient-l1-1-2.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmservicingclient-l1-1-1.dll"] = "cmclient.dll",
            ["api-ms-win-containers-cmservicingclient-l1-2-2.dll"] = "cmclient.dll",
            ["api-ms-win-core-apiquery-l1-1-2.dll"] = "ntdll.dll",
            ["api-ms-win-core-apiquery-l2-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-appcompat-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-appinit-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-atoms-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-backgroundtask-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-bicltapi-l1-1-6.dll"] = "bi.dll",
            ["api-ms-win-core-biplmapi-l1-1-5.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-biplmapi-l1-2-0.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-biptcltapi-l1-1-7.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-calendar-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-com-l1-1-3.dll"] = "combase.dll",
            ["api-ms-win-core-com-l2-1-1.dll"] = "coml2.dll",
            ["api-ms-win-core-com-midlproxystub-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-core-com-private-l1-1-1.dll"] = "combase.dll",
            ["api-ms-win-core-com-private-l1-2-0.dll"] = "combase.dll",
            ["api-ms-win-core-com-private-l1-3-1.dll"] = "combase.dll",
            ["api-ms-win-core-comm-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-commandlinetoargv-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-ansi-l2-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-console-internal-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l1-2-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l2-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l2-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l3-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-console-l3-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-crt-l1-1-0.dll"] = "ntdll.dll",
            ["api-ms-win-core-crt-l2-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-datetime-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-debug-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-debug-minidump-l1-1-0.dll"] = "dbgcore.dll",
            ["api-ms-win-core-delayload-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-enclave-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-errorhandling-l1-1-3.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-featurestaging-l1-1-1.dll"] = "shcore.dll",
            ["api-ms-win-core-featuretoggles-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-fibers-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-fibers-l2-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-file-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-file-ansi-l2-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-file-fromapp-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-file-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-file-l1-2-5.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-file-l2-1-4.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-firmware-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-guard-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-handle-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-heap-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-heap-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-heap-l2-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-heap-obsolete-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-interlocked-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-interlocked-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-io-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-ioring-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-job-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-job-l2-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-kernel32-legacy-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-kernel32-legacy-l1-1-6.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-kernel32-private-l1-1-2.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-kernel32-private-l1-2-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-largeinteger-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-libraryloader-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-libraryloader-l1-2-3.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-libraryloader-l2-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-libraryloader-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-localization-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-l1-2-4.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-l2-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-obsolete-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-obsolete-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-obsolete-l1-3-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localization-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-localregistry-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-marshal-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-core-memory-l1-1-9.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-misc-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-multipleproviderrouter-l1-1-0.dll"] = "mpr.dll",
            ["api-ms-win-core-namedpipe-ansi-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-namedpipe-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-namedpipe-l1-2-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-namespace-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-namespace-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-normalization-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-path-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-pcw-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-perfcounters-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-perfcounters-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-privateprofile-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-processenvironment-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-processenvironment-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-processenvironment-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-processsecurity-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-processsnapshot-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-processthreads-l1-1-8.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-processtopology-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-processtopology-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-processtopology-obsolete-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-processtopology-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-profile-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psapi-ansi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psapi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psapi-obsolete-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psapiansi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psm-app-l1-1-0.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-appnotify-l1-1-1.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-info-l1-1-1.dll"] = "appsruprov.dll",
            ["api-ms-win-core-psm-key-l1-1-3.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-psm-plm-l1-1-3.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-plm-l1-2-0.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-plm-l1-3-0.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-rtimer-l1-1-1.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-psm-tc-l1-1-1.dll"] = "twinapi.appcore.dll",
            ["api-ms-win-core-quirks-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-realtime-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-registry-fromapp-l1-1-0.dll"] = "reguwpapi.dll",
            ["api-ms-win-core-registry-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-registry-l2-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-registry-l2-2-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-registry-l2-3-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-registry-private-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-registryuserspecific-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-rtlsupport-l1-1-1.dll"] = "ntdll.dll",
            ["api-ms-win-core-rtlsupport-l1-2-2.dll"] = "ntdll.dll",
            ["api-ms-win-core-shlwapi-legacy-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-shlwapi-obsolete-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-shlwapi-obsolete-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-shutdown-ansi-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-shutdown-l1-1-1.dll"] = "advapi32.dll",
            ["api-ms-win-core-sidebyside-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-sidebyside-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-slapi-l1-1-0.dll"] = "clipc.dll",
            ["api-ms-win-core-state-helpers-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-string-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-string-l2-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-string-obsolete-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-stringansi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-stringloader-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-synch-ansi-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-synch-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-synch-l1-2-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-sysinfo-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-sysinfo-l1-2-8.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-sysinfo-l2-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-core-systemtopology-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-textinput-client-l1-1-1.dll"] = "textinputframework.dll",
            ["api-ms-win-core-textinput-client-l1-2-0.dll"] = "textinputframework.dll",
            ["api-ms-win-core-threadpool-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-threadpool-l1-2-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-threadpool-legacy-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-threadpool-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-timezone-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-timezone-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-toolhelp-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-ums-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-url-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-util-l1-1-1.dll"] = "KERNEL32.dll",
            ["api-ms-win-core-version-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-version-private-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-versionansi-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-windowsceip-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-windowserrorreporting-l1-1-3.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-winrt-error-l1-1-1.dll"] = "combase.dll",
            ["api-ms-win-core-winrt-errorprivate-l1-1-1.dll"] = "combase.dll",
            ["api-ms-win-core-winrt-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-core-winrt-propertysetprivate-l1-1-1.dll"] = "wintypes.dll",
            ["api-ms-win-core-winrt-registration-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-core-winrt-robuffer-l1-1-0.dll"] = "wintypes.dll",
            ["api-ms-win-core-winrt-roparameterizediid-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-core-winrt-string-l1-1-1.dll"] = "combase.dll",
            ["api-ms-win-core-wow64-l1-1-3.dll"] = "KERNELBASE.dll",
            ["api-ms-win-core-xstate-l1-1-3.dll"] = "ntdll.dll",
            ["api-ms-win-core-xstate-l2-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-crt-conio-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-convert-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-environment-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-filesystem-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-heap-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-locale-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-math-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-multibyte-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-private-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-process-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-runtime-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-stdio-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-string-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-time-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-crt-utility-l1-1-0.dll"] = "ucrtbase.dll",
            ["api-ms-win-deprecated-apis-obsolete-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-devices-config-l1-1-2.dll"] = "cfgmgr32.dll",
            ["api-ms-win-devices-query-l1-1-1.dll"] = "cfgmgr32.dll",
            ["api-ms-win-devices-swdevice-l1-1-1.dll"] = "cfgmgr32.dll",
            ["api-ms-win-downlevel-advapi32-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-downlevel-advapi32-l2-1-0.dll"] = "sechost.dll",
            ["api-ms-win-downlevel-advapi32-l3-1-0.dll"] = "ntmarta.dll",
            ["api-ms-win-downlevel-advapi32-l4-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-downlevel-kernel32-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-downlevel-kernel32-l2-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-downlevel-normaliz-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-downlevel-ole32-l1-1-0.dll"] = "combase.dll",
            ["api-ms-win-downlevel-shell32-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-downlevel-shlwapi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-downlevel-shlwapi-l2-1-0.dll"] = "shcore.dll",
            ["api-ms-win-downlevel-user32-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-downlevel-version-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-dwmapi-l1-1-0.dll"] = "dwmapi.dll",
            ["api-ms-win-dx-d3dkmt-l1-1-8.dll"] = "gdi32.dll",
            ["api-ms-win-eventing-classicprovider-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-eventing-consumer-l1-1-2.dll"] = "sechost.dll",
            ["api-ms-win-eventing-controller-l1-1-1.dll"] = "sechost.dll",
            ["api-ms-win-eventing-legacy-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-eventing-obsolete-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-eventing-provider-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-eventing-tdh-l1-1-2.dll"] = "tdh.dll",
            ["api-ms-win-eventlog-legacy-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-gaming-deviceinformation-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-gaming-expandedresources-l1-1-0.dll"] = "gamemode.dll",
            ["api-ms-win-gaming-experience-l1-1-0.dll"] = "gamemode.dll",
            ["api-ms-win-gaming-tcui-l1-1-4.dll"] = "gamingtcui.dll",
            ["api-ms-win-gdi-dpiinfo-l1-1-0.dll"] = "gdi32.dll",
            ["api-ms-win-gdi-internal-uap-l1-1-0.dll"] = "gdi32full.dll",
            ["api-ms-win-ham-apphistory-l1-1-0.dll"] = "rmclient.dll",
            ["api-ms-win-ham-hamplm-l1-1-0.dll"] = "rmclient.dll",
            ["api-ms-win-http-time-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-legacy-shlwapi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-mm-joystick-l1-1-0.dll"] = "winmm.dll",
            ["api-ms-win-mm-mci-l1-1-0.dll"] = "winmm.dll",
            ["api-ms-win-mm-misc-l1-1-1.dll"] = "winmmbase.dll",
            ["api-ms-win-mm-misc-l2-1-0.dll"] = "winmm.dll",
            ["api-ms-win-mm-mme-l1-1-0.dll"] = "winmmbase.dll",
            ["api-ms-win-mm-playsound-l1-1-0.dll"] = "winmm.dll",
            ["api-ms-win-mm-time-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-net-isolation-l1-1-1.dll"] = "firewallapi.dll",
            ["api-ms-win-networking-interfacecontexts-l1-1-0.dll"] = "ondemandconnroutehelper.dll",
            ["api-ms-win-ngc-serialization-l1-1-1.dll"] = "ngckeyenum.dll",
            ["api-ms-win-ntuser-ie-message-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-ntuser-ie-window-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-ntuser-ie-wmpointer-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-ntuser-rectangle-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-ntuser-sysparams-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-obsolete-localization-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-obsolete-psapi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-obsolete-shlwapi-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-ole32-ie-l1-1-0.dll"] = "ole32.dll",
            ["api-ms-win-oobe-notification-l1-1-0.dll"] = "KERNEL32.dll",
            ["api-ms-win-perf-legacy-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-power-base-l1-1-0.dll"] = "powrprof.dll",
            ["api-ms-win-power-limitsmanagement-l1-1-0.dll"] = "powrprof.dll",
            ["api-ms-win-power-setting-l1-1-1.dll"] = "powrprof.dll",
            ["api-ms-win-privacy-coreprivacysettingsstore-l1-1-0.dll"] = "coreprivacysettingsstore.dll",
            ["api-ms-win-ro-typeresolution-l1-1-1.dll"] = "wintypes.dll",
            ["api-ms-win-rtcore-ntuser-clipboard-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-draw-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-powermanagement-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-private-l1-1-11.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-shell-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-synch-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-window-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-winevent-l1-1-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-wmpointer-l1-1-3.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ntuser-wmpointer-l1-2-0.dll"] = "user32.dll",
            ["api-ms-win-rtcore-ole32-clipboard-l1-1-1.dll"] = "ole32.dll",
            ["api-ms-win-security-accesshlpr-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-activedirectoryclient-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-appcontainer-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-audit-l1-1-1.dll"] = "sechost.dll",
            ["api-ms-win-security-base-ansi-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-base-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-base-l1-2-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-base-private-l1-1-2.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-capability-l1-1-1.dll"] = "sechost.dll",
            ["api-ms-win-security-cpwl-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-credentials-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-credentials-l2-1-1.dll"] = "sechost.dll",
            ["api-ms-win-security-cryptoapi-l1-1-0.dll"] = "cryptsp.dll",
            ["api-ms-win-security-grouppolicy-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-security-isolatedcontainer-l1-1-1.dll"] = "shcore.dll",
            ["api-ms-win-security-isolationapi-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-isolationapi-l1-2-0.dll"] = "sechost.dll",
            ["api-ms-win-security-isolationpolicy-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-isolationpolicy-l1-2-0.dll"] = "sechost.dll",
            ["api-ms-win-security-licenseprotection-l1-1-0.dll"] = "licenseprotection.dll",
            ["api-ms-win-security-logon-l1-1-1.dll"] = "advapi32.dll",
            ["api-ms-win-security-lsalookup-ansi-l2-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-lsalookup-l1-1-2.dll"] = "sechost.dll",
            ["api-ms-win-security-lsalookup-l2-1-1.dll"] = "advapi32.dll",
            ["api-ms-win-security-lsapolicy-l1-1-2.dll"] = "sechost.dll",
            ["api-ms-win-security-provider-ansi-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-provider-l1-1-0.dll"] = "ntmarta.dll",
            ["api-ms-win-security-sddl-ansi-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-sddl-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-sddl-private-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-security-sddlparsecond-l1-1-1.dll"] = "sechost.dll",
            ["api-ms-win-security-systemfunctions-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-security-trustee-l1-1-2.dll"] = "advapi32.dll",
            ["api-ms-win-service-core-ansi-l1-1-1.dll"] = "advapi32.dll",
            ["api-ms-win-service-core-l1-1-5.dll"] = "sechost.dll",
            ["api-ms-win-service-legacy-l1-1-0.dll"] = "advapi32.dll",
            ["api-ms-win-service-management-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-service-management-l2-1-0.dll"] = "sechost.dll",
            ["api-ms-win-service-private-l1-1-5.dll"] = "sechost.dll",
            ["api-ms-win-service-private-l1-2-2.dll"] = "sechost.dll",
            ["api-ms-win-service-winsvc-l1-1-0.dll"] = "sechost.dll",
            ["api-ms-win-service-winsvc-l1-2-0.dll"] = "sechost.dll",
            ["api-ms-win-shcore-comhelpers-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-obsolete-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-path-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-registry-l1-1-1.dll"] = "shcore.dll",
            ["api-ms-win-shcore-scaling-l1-1-2.dll"] = "shcore.dll",
            ["api-ms-win-shcore-stream-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-stream-winrt-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-sysinfo-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-taskpool-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-thread-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shcore-unicodeansi-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shell-associations-l1-1-3.dll"] = "windows.storage.dll",
            ["api-ms-win-shell-changenotify-l1-1-1.dll"] = "windows.storage.dll",
            ["api-ms-win-shell-dataobject-l1-1-1.dll"] = "windows.storage.dll",
            ["api-ms-win-shell-namespace-l1-1-1.dll"] = "windows.storage.dll",
            ["api-ms-win-shell-shdirectory-l1-1-0.dll"] = "shcore.dll",
            ["api-ms-win-shell-shellcom-l1-1-0.dll"] = "KERNELBASE.dll",
            ["api-ms-win-shell-shellfolders-l1-1-1.dll"] = "windows.storage.dll",
            ["api-ms-win-shlwapi-ie-l1-1-0.dll"] = "shlwapi.dll",
            ["api-ms-win-shlwapi-winrt-storage-l1-1-1.dll"] = "shlwapi.dll",
            ["api-ms-win-stateseparation-helpers-l1-1-1.dll"] = "KERNELBASE.dll",
            ["api-ms-win-storage-exports-external-l1-1-2.dll"] = "windows.storage.dll",
            ["api-ms-win-storage-exports-internal-l1-1-0.dll"] = "windows.storage.dll",
            ["api-ms-win-storage-reserve-l1-1-0.dll"] = "storageusage.dll",
            ["api-ms-win-winrt-search-folder-l1-1-1.dll"] = "windows.storage.search.dll",
            ["api-ms-win-wsl-api-l1-1-0.dll"] = "wslapi.dll",
            ["ext-ms-net-eap-sim-l1-1-0.dll"] = "eapsimextdesktop.dll",
            ["ext-ms-net-vpn-soh-l1-1-0.dll"] = "vpnsohdesktop.dll",
            ["ext-ms-onecore-appdefaults-l1-1-0.dll"] = "windows.storage.dll",
            ["ext-ms-onecore-appmodel-deployment-internal-l1-1-2.dll"] = "appxdeploymentclient.dll",
            ["ext-ms-onecore-appmodel-staterepository-appextension-l1-1-0.dll"] = "windows.staterepositoryclient.dll",
            ["ext-ms-onecore-appmodel-staterepository-cache-l1-1-5.dll"] = "windows.staterepositorycore.dll",
            ["ext-ms-onecore-appmodel-staterepository-internal-l1-1-7.dll"] = "windows.staterepositoryclient.dll",
            ["ext-ms-onecore-appmodel-staterepository-pkgextension-l1-1-0.dll"] = "windows.staterepositoryclient.dll",
            ["ext-ms-onecore-appmodel-tdlmigration-l1-1-1.dll"] = "tdlmigration.dll",
            ["ext-ms-onecore-dcomp-l1-1-0.dll"] = "dcomp.dll",
            ["ext-ms-onecore-hlink-l1-1-0.dll"] = "hlink.dll",
            ["ext-ms-onecore-hnetcfg-l1-1-0.dll"] = "hnetcfgclient.dll",
            ["ext-ms-onecore-ipnathlp-l1-1-0.dll"] = "ipnathlpclient.dll",
            ["ext-ms-onecore-service-devicedirectory-claims-l1-1-0.dll"] = "ddcclaimsapi.dll",
            ["ext-ms-onecore-shlwapi-l1-1-0.dll"] = "shlwapi.dll",
            ["ext-ms-win-accel-api-km-l1-1-0.dll"] = "winaccel.sys",
            ["ext-ms-win-adsi-activeds-l1-1-0.dll"] = "activeds.dll",
            ["ext-ms-win-advapi32-auth-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-encryptedfile-l1-1-1.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-eventlog-ansi-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-eventlog-l1-1-2.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-hwprof-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-idletask-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-lsa-l1-1-4.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-msi-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-npusername-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-ntmarta-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-psm-app-l1-1-0.dll"] = "twinapi.appcore.dll",
            ["ext-ms-win-advapi32-registry-l1-1-1.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-safer-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-advapi32-shutdown-l1-1-0.dll"] = "advapi32.dll",
            ["ext-ms-win-appcompat-aeinv-l1-1-1.dll"] = "aeinv.dll",
            ["ext-ms-win-appcompat-aepic-l1-1-0.dll"] = "aepic.dll",
            ["ext-ms-win-appcompat-apphelp-l1-1-2.dll"] = "apphelp.dll",
            ["ext-ms-win-appcompat-pcacli-l1-1-0.dll"] = "pcacli.dll",
            ["ext-ms-win-appmodel-activation-l1-1-2.dll"] = "activationmanager.dll",
            ["ext-ms-win-appmodel-appexecutionalias-l1-1-5.dll"] = "apisethost.appexecutionalias.dll",
            ["ext-ms-win-appmodel-daxcore-l1-1-3.dll"] = "daxexec.dll",
            ["ext-ms-win-appmodel-opc-l1-1-0.dll"] = "opcservices.dll",
            ["ext-ms-win-appmodel-registrycompatibility-l1-1-0.dll"] = "appxdeploymentextensions.desktop.dll",
            ["ext-ms-win-appmodel-restrictedappcontainer-internal-l1-1-0.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-appmodel-shellexecute-l1-1-0.dll"] = "windows.storage.dll",
            ["ext-ms-win-appmodel-state-ext-l1-2-0.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-appxdeploymentclient-appxdeploy-l1-1-1.dll"] = "appxdeploymentclient.dll",
            ["ext-ms-win-appxdeploymentclient-appxdeployonecore-l1-1-1.dll"] = "appxdeploymentclient.dll",
            ["ext-ms-win-audiocore-coreaudiopolicymanager-l1-1-0.dll"] = "coreaudiopolicymanagerext.dll",
            ["ext-ms-win-authz-claimpolicies-l1-1-0.dll"] = "authz.dll",
            ["ext-ms-win-authz-context-l1-1-0.dll"] = "authz.dll",
            ["ext-ms-win-authz-remote-l1-1-0.dll"] = "logoncli.dll",
            ["ext-ms-win-base-psapi-l1-1-0.dll"] = "psapi.dll",
            ["ext-ms-win-base-rstrtmgr-l1-1-0.dll"] = "rstrtmgr.dll",
            ["ext-ms-win-biometrics-winbio-core-l1-1-7.dll"] = "winbio.dll",
            ["ext-ms-win-biometrics-winbio-l1-1-0.dll"] = "winbioext.dll",
            ["ext-ms-win-biometrics-winbio-l1-2-0.dll"] = "winbioext.dll",
            ["ext-ms-win-biometrics-winbio-l1-3-0.dll"] = "winbioext.dll",
            ["ext-ms-win-bluetooth-apis-internal-l1-1-0.dll"] = "bluetoothapis.dll",
            ["ext-ms-win-bluetooth-apis-l1-1-0.dll"] = "bluetoothapis.dll",
            ["ext-ms-win-bluetooth-apis-private-l1-1-0.dll"] = "bluetoothapis.dll",
            ["ext-ms-win-branding-winbrand-l1-1-2.dll"] = "winbrand.dll",
            ["ext-ms-win-branding-winbrand-l1-2-0.dll"] = "winbrand.dll",
            ["ext-ms-win-capabilityaccessmanager-storage-l1-1-0.dll"] = "capabilityaccessmanager.desktop.storage.dll",
            ["ext-ms-win-casting-lockscreen-l1-1-0.dll"] = "miracastreceiverext.dll",
            ["ext-ms-win-casting-shell-l1-1-0.dll"] = "castingshellext.dll",
            ["ext-ms-win-ci-management-l1-1-3.dll"] = "manageci.dll",
            ["ext-ms-win-cluster-clusapi-l1-1-6.dll"] = "clusapi.dll",
            ["ext-ms-win-cluster-resutils-l1-1-3.dll"] = "resutils.dll",
            ["ext-ms-win-cmd-util-l1-1-0.dll"] = "cmdext.dll",
            ["ext-ms-win-cng-rng-l1-1-1.dll"] = "bcryptprimitives.dll",
            ["ext-ms-win-com-clbcatq-l1-1-0.dll"] = "clbcatq.dll",
            ["ext-ms-win-com-coml2-l1-1-1.dll"] = "coml2.dll",
            ["ext-ms-win-com-ole32-l1-1-5.dll"] = "ole32.dll",
            ["ext-ms-win-com-ole32-l1-2-0.dll"] = "ole32.dll",
            ["ext-ms-win-com-ole32-l1-3-0.dll"] = "ole32.dll",
            ["ext-ms-win-com-ole32-l1-4-0.dll"] = "ole32.dll",
            ["ext-ms-win-com-psmregister-l1-1-0.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-com-psmregister-l1-2-2.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-com-psmregister-l1-3-1.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-com-sta-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-composition-ghost-l1-1-0.dll"] = "dwmghost.dll",
            ["ext-ms-win-composition-init-l1-1-0.dll"] = "dwminit.dll",
            ["ext-ms-win-compositor-hosting-l1-1-1.dll"] = "ism.dll",
            ["ext-ms-win-compositor-hosting-l1-2-1.dll"] = "ism.dll",
            ["ext-ms-win-compositor-hosting-l1-3-0.dll"] = "ism.dll",
            ["ext-ms-win-connectionattribution-api-l1-1-0.dll"] = "connectionattributionapi.dll",
            ["ext-ms-win-core-game-streaming-l1-1-0.dll"] = "gamestreamingext.dll",
            ["ext-ms-win-core-iuri-l1-1-0.dll"] = "urlmon.dll",
            ["ext-ms-win-core-marshal-l2-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-core-pkeyhelper-l1-1-0.dll"] = "pkeyhelper.dll",
            ["ext-ms-win-core-psm-bi-l1-1-0.dll"] = "bisrv.dll",
            ["ext-ms-win-core-psm-bi-l1-2-0.dll"] = "bisrv.dll",
            ["ext-ms-win-core-psm-service-l1-1-6.dll"] = "psmserviceexthost.dll",
            ["ext-ms-win-core-resourcemanager-l1-1-0.dll"] = "rmclient.dll",
            ["ext-ms-win-core-resourcemanager-l1-2-1.dll"] = "rmclient.dll",
            ["ext-ms-win-core-resourcepolicy-l1-1-2.dll"] = "resourcepolicyclient.dll",
            ["ext-ms-win-core-resourcepolicyserver-l1-1-1.dll"] = "resourcepolicyserver.dll",
            ["ext-ms-win-core-storelicensing-l1-1-0.dll"] = "licensemanagerapi.dll",
            ["ext-ms-win-core-storelicensing-l1-2-1.dll"] = "licensemanagerapi.dll",
            ["ext-ms-win-core-symbolicnames-l1-1-0.dll"] = "tdhres.dll",
            ["ext-ms-win-core-win32k-base-export-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-baseinit-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-common-export-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-common-input-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-common-inputrim-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-common-user-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-dcomp-l1-1-3.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-ddccigdi-l1-1-1.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-dxgdi-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-dxgk-internal-l1-1-0.dll"] = "dxgkrnl.sys",
            ["ext-ms-win-core-win32k-dxgk-l1-1-0.dll"] = "dxgkrnl.sys",
            ["ext-ms-win-core-win32k-flipmgr-l1-1-1.dll"] = "dxgkrnl.sys",
            ["ext-ms-win-core-win32k-full-export-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-full-float-export-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-fulldcompbase-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-fulldwm-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-fullgdi-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-fulluser-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-fulluser64-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-core-win32k-fulluserbase-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-gdi-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-input-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-inputmit-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-inputrim-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-mininputmitbase-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-opmgdi-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-surfmgr-l1-1-1.dll"] = "dxgkrnl.sys",
            ["ext-ms-win-core-win32k-tokenmgr-l1-1-0.dll"] = "dxgkrnl.sys",
            ["ext-ms-win-core-win32k-user-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-userdisplay-l1-1-0.dll"] = "win32kbase.sys",
            ["ext-ms-win-core-win32k-userinit-l1-1-0.dll"] = "win32k.sys",
            ["ext-ms-win-core-winsrv-l1-1-0.dll"] = "winsrvext.dll",
            ["ext-ms-win-coreui-navshutdown-l1-1-0.dll"] = "navshutdown.dll",
            ["ext-ms-win-deployment-productenumerator-l1-1-0.dll"] = "productenumerator.dll",
            ["ext-ms-win-desktopappx-l1-1-7.dll"] = "daxexec.dll",
            ["ext-ms-win-desktopappx-l1-2-2.dll"] = "daxexec.dll",
            ["ext-ms-win-devmgmt-dm-l1-1-3.dll"] = "dmapisetextimpldesktop.dll",
            ["ext-ms-win-devmgmt-policy-l1-1-3.dll"] = "policymanager.dll",
            ["ext-ms-win-direct2d-desktop-l1-1-0.dll"] = "direct2ddesktop.dll",
            ["ext-ms-win-domainjoin-netjoin-l1-1-0.dll"] = "netjoin.dll",
            ["ext-ms-win-dot3-grouppolicy-l1-1-0.dll"] = "dot3gpclnt.dll",
            ["ext-ms-win-driver-recovery-l1-1-0.dll"] = "drvsetup.dll",
            ["ext-ms-win-driver-setup-l1-1-0.dll"] = "drvsetup.dll",
            ["ext-ms-win-driver-setup-wu-l1-1-1.dll"] = "drvsetup.dll",
            ["ext-ms-win-drvinst-desktop-l1-1-0.dll"] = "newdev.dll",
            ["ext-ms-win-dwmapi-ext-l1-1-2.dll"] = "dwmapi.dll",
            ["ext-ms-win-dwmapidxgi-ext-l1-1-1.dll"] = "dwmapi.dll",
            ["ext-ms-win-dx-d3d9-l1-1-0.dll"] = "d3d9.dll",
            ["ext-ms-win-dx-d3dkmt-dxcore-l1-1-5.dll"] = "dxcore.dll",
            ["ext-ms-win-dx-d3dkmt-gdi-l1-1-0.dll"] = "gdi32.dll",
            ["ext-ms-win-dx-ddraw-l1-1-0.dll"] = "ddraw.dll",
            ["ext-ms-win-dx-dinput8-l1-1-0.dll"] = "dinput8.dll",
            ["ext-ms-win-dx-dxdbhelper-l1-1-4.dll"] = "directxdatabasehelper.dll",
            ["ext-ms-win-dxcore-internal-l1-1-0.dll"] = "dxcore.dll",
            ["ext-ms-win-dxcore-l1-1-0.dll"] = "dxcore.dll",
            ["ext-ms-win-edputil-policy-l1-1-2.dll"] = "edputil.dll",
            ["ext-ms-win-els-elscore-l1-1-0.dll"] = "elscore.dll",
            ["ext-ms-win-eventing-pdh-l1-1-3.dll"] = "pdh.dll",
            ["ext-ms-win-eventing-rundown-l1-1-0.dll"] = "etwrundown.dll",
            ["ext-ms-win-eventing-tdh-ext-l1-1-0.dll"] = "tdh.dll",
            ["ext-ms-win-eventing-tdh-priv-l1-1-0.dll"] = "tdh.dll",
            ["ext-ms-win-eventing-wdi-l1-1-0.dll"] = "wdi.dll",
            ["ext-ms-win-familysafety-childaccount-l1-1-0.dll"] = "familysafetyext.dll",
            ["ext-ms-win-feclient-encryptedfile-l1-1-3.dll"] = "feclient.dll",
            ["ext-ms-win-firewallapi-webproxy-l1-1-1.dll"] = "firewallapi.dll",
            ["ext-ms-win-font-fontgroups-l1-1-0.dll"] = "fontgroupsoverride.dll",
            ["ext-ms-win-font-setup-l1-1-0.dll"] = "muifontsetup.dll",
            ["ext-ms-win-fs-clfs-l1-1-0.dll"] = "clfs.sys",
            ["ext-ms-win-fs-cscapi-l1-1-1.dll"] = "cscapi.dll",
            ["ext-ms-win-fs-vssapi-l1-1-0.dll"] = "vssapi.dll",
            ["ext-ms-win-fsutilext-ifsutil-l1-1-0.dll"] = "fsutilext.dll",
            ["ext-ms-win-fsutilext-ulib-l1-1-0.dll"] = "fsutilext.dll",
            ["ext-ms-win-fveapi-query-l1-1-0.dll"] = "fveapi.dll",
            ["ext-ms-win-gaming-gamechatoverlay-l1-1-0.dll"] = "gamechatoverlayext.dll",
            ["ext-ms-win-gaming-xblgamesave-l1-1-0.dll"] = "xblgamesaveext.dll",
            ["ext-ms-win-gaming-xinput-l1-1-0.dll"] = "xinputuap.dll",
            ["ext-ms-win-gdi-clipping-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-dc-create-l1-1-2.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-dc-l1-2-1.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-devcaps-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-draw-l1-1-3.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-font-l1-1-3.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-gdiplus-l1-1-0.dll"] = "gdiplus.dll",
            ["ext-ms-win-gdi-internal-desktop-l1-1-6.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-internal-uap-init-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-metafile-l1-1-2.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-path-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-print-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-private-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-render-l1-1-0.dll"] = "gdi32.dll",
            ["ext-ms-win-gdi-rgn-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-gdi-wcs-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-globalization-input-l1-1-3.dll"] = "globinputhost.dll",
            ["ext-ms-win-gpapi-grouppolicy-l1-1-0.dll"] = "gpapi.dll",
            ["ext-ms-win-gpsvc-grouppolicy-l1-1-0.dll"] = "gpsvc.dll",
            ["ext-ms-win-gui-dui70-l1-1-0.dll"] = "dui70.dll",
            ["ext-ms-win-gui-ieui-l1-1-0.dll"] = "ieui.dll",
            ["ext-ms-win-gui-uxinit-l1-1-1.dll"] = "uxinit.dll",
            ["ext-ms-win-hostactivitymanager-bi-ham-ext-l1-1-0.dll"] = "psmserviceexthost.dll",
            ["ext-ms-win-hostactivitymanager-ham-private-ext-l1-1-0.dll"] = "psmserviceexthost.dll",
            ["ext-ms-win-hostactivitymanager-hostidstore-l1-1-1.dll"] = "rmclient.dll",
            ["ext-ms-win-hyperv-compute-l1-2-5.dll"] = "computecore.dll",
            ["ext-ms-win-hyperv-compute-legacy-l1-1-0.dll"] = "vmcompute.dll",
            ["ext-ms-win-hyperv-computenetwork-l1-1-1.dll"] = "computenetwork.dll",
            ["ext-ms-win-hyperv-computestorage-l1-1-2.dll"] = "computestorage.dll",
            ["ext-ms-win-hyperv-devicevirtualization-l1-1-1.dll"] = "vmdevicehost.dll",
            ["ext-ms-win-hyperv-devicevirtualization-l1-2-2.dll"] = "vmdevicehost.dll",
            ["ext-ms-win-hyperv-hgs-l1-1-0.dll"] = "vmhgs.dll",
            ["ext-ms-win-hyperv-hvemulation-l1-1-0.dll"] = "winhvemulation.dll",
            ["ext-ms-win-hyperv-hvplatform-l1-1-5.dll"] = "winhvplatform.dll",
            ["ext-ms-win-imm-l1-1-3.dll"] = "imm32.dll",
            ["ext-ms-win-kernel32-appcompat-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-datetime-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-elevation-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-errorhandling-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-file-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-localization-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-package-current-l1-1-0.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-kernel32-package-l1-1-2.dll"] = "kernel.appcore.dll",
            ["ext-ms-win-kernel32-process-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-quirks-l1-1-1.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-registry-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-sidebyside-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-transacted-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-updateresource-l1-1-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernel32-windowserrorreporting-l1-1-1.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernelbase-processthread-l1-1-3.dll"] = "KERNEL32.dll",
            ["ext-ms-win-kernelbase-processthread-l1-2-0.dll"] = "KERNEL32.dll",
            ["ext-ms-win-laps-l1-1-1.dll"] = "laps.dll",
            ["ext-ms-win-lighting-lamparray-l1-1-1.dll"] = "lamparray.dll",
            ["ext-ms-win-mapi-mapi32-l1-1-0.dll"] = "mapistub.dll",
            ["ext-ms-win-media-avi-l1-1-0.dll"] = "avifil32.dll",
            ["ext-ms-win-mf-vfw-l1-1-0.dll"] = "mfvfw.dll",
            ["ext-ms-win-mininput-cursorhost-l1-1-0.dll"] = "inputhost.dll",
            ["ext-ms-win-mininput-inputhost-l1-1-1.dll"] = "inputhost.dll",
            ["ext-ms-win-mininput-inputhost-l1-2-1.dll"] = "inputhost.dll",
            ["ext-ms-win-mininput-inputhost-l1-3-0.dll"] = "inputhost.dll",
            ["ext-ms-win-mininput-inputhost-l1-4-0.dll"] = "inputhost.dll",
            ["ext-ms-win-mininput-systeminputhost-l1-1-0.dll"] = "ism.dll",
            ["ext-ms-win-mininput-systeminputhost-l1-2-0.dll"] = "ism.dll",
            ["ext-ms-win-mm-io-l1-1-0.dll"] = "winmmbase.dll",
            ["ext-ms-win-mm-msacm-l1-1-0.dll"] = "msacm32.dll",
            ["ext-ms-win-mm-pehelper-l1-1-0.dll"] = "mf.dll",
            ["ext-ms-win-mm-wmvcore-l1-1-0.dll"] = "wmvcore.dll",
            ["ext-ms-win-moderncore-win32k-base-ntgdi-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-moderncore-win32k-base-ntuser-l1-1-0.dll"] = "win32kfull.sys",
            ["ext-ms-win-moderncore-win32k-base-sysentry-l1-1-0.dll"] = "win32k.sys",
            ["ext-ms-win-mpr-multipleproviderrouter-l1-1-0.dll"] = "mprext.dll",
            ["ext-ms-win-mrmcorer-resmanager-l1-1-0.dll"] = "mrmcorer.dll",
            ["ext-ms-win-msa-ui-l1-1-0.dll"] = "msauserext.dll",
            ["ext-ms-win-msa-user-l1-1-1.dll"] = "msauserext.dll",
            ["ext-ms-win-msi-misc-l1-1-0.dll"] = "msi.dll",
            ["ext-ms-win-msiltcfg-msi-l1-1-0.dll"] = "msiltcfg.dll",
            ["ext-ms-win-msimg-draw-l1-1-0.dll"] = "msimg32.dll",
            ["ext-ms-win-net-cmvpn-l1-1-0.dll"] = "cmintegrator.dll",
            ["ext-ms-win-net-httpproxyext-l1-1-0.dll"] = "httpprxc.dll",
            ["ext-ms-win-net-isoext-l1-1-0.dll"] = "firewallapi.dll",
            ["ext-ms-win-net-netbios-l1-1-0.dll"] = "netbios.dll",
            ["ext-ms-win-net-netshell-l1-1-0.dll"] = "netshell.dll",
            ["ext-ms-win-net-nfdapi-l1-1-1.dll"] = "ndfapi.dll",
            ["ext-ms-win-netio-l1-1-0.dll"] = "netio.sys",
            ["ext-ms-win-netprovision-netprovfw-l1-1-0.dll"] = "netprovfw.dll",
            ["ext-ms-win-networking-radiomonitor-l1-1-0.dll"] = "windows.devices.radios.dll",
            ["ext-ms-win-networking-teredo-l1-1-0.dll"] = "windows.networking.connectivity.dll",
            ["ext-ms-win-networking-wcmapi-l1-1-1.dll"] = "wcmapi.dll",
            ["ext-ms-win-networking-winipsec-l1-1-0.dll"] = "winipsec.dll",
            ["ext-ms-win-networking-wlanapi-l1-1-0.dll"] = "wlanapi.dll",
            ["ext-ms-win-newdev-config-l1-1-2.dll"] = "newdev.dll",
            ["ext-ms-win-nfc-semgr-l1-1-0.dll"] = "semgrsvc.dll",
            ["ext-ms-win-ntdsapi-activedirectoryclient-l1-1-1.dll"] = "ntdsapi.dll",
            ["ext-ms-win-ntos-clipsp-l1-1-0.dll"] = "clipsp.sys",
            ["ext-ms-win-ntos-globmerger-l1-1-0.dll"] = "globmerger.sys",
            ["ext-ms-win-ntos-kcminitcfg-l1-1-0.dll"] = "cmimcext.sys",
            ["ext-ms-win-ntos-tm-l1-1-0.dll"] = "tm.sys",
            ["ext-ms-win-ntos-ucode-l1-1-0.dll"] = "ntosext.sys",
            ["ext-ms-win-ntos-vmsvc-l1-1-0.dll"] = "vmsvcext.sys",
            ["ext-ms-win-ntos-werkernel-l1-1-1.dll"] = "werkernel.sys",
            ["ext-ms-win-ntos-win32k-l1-1-0.dll"] = "win32k.sys",
            ["ext-ms-win-ntuser-caret-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-chartranslation-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-dc-access-ext-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-dde-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-dialogbox-l1-1-3.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-draw-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-gui-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-gui-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-gui-l1-3-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-keyboard-ansi-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-keyboard-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-keyboard-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-keyboard-l1-3-2.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-menu-l1-1-3.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-message-l1-1-3.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-3-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-5-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-6-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-misc-l1-7-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-mit-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-mouse-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-powermanagement-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-3-3.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-4-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-5-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-private-l1-6-3.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rawinput-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rawinput-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rectangle-ext-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rim-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rim-l1-2-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-rotationmanager-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-server-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-string-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-synch-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-sysparams-ext-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-touch-hittest-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-uicontext-ext-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-window-l1-1-6.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-windowclass-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-windowstation-ansi-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-ntuser-windowstation-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-odbc-odbc32-l1-1-0.dll"] = "odbc32.dll",
            ["ext-ms-win-ole32-bindctx-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-ole32-ie-ext-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-ole32-oleautomation-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-oleacc-l1-1-2.dll"] = "oleacc.dll",
            ["ext-ms-win-onecore-shutdown-l1-1-0.dll"] = "twinapi.appcore.dll",
            ["ext-ms-win-packagevirtualizationcontext-l1-1-0.dll"] = "daxexec.dll",
            ["ext-ms-win-parentalcontrols-setup-l1-1-0.dll"] = "wpcapi.dll",
            ["ext-ms-win-pinenrollment-enrollment-l1-1-2.dll"] = "pinenrollmenthelper.dll",
            ["ext-ms-win-printer-prntvpt-l1-1-2.dll"] = "prntvpt.dll",
            ["ext-ms-win-printer-winspool-core-l1-1-0.dll"] = "winspool.drv",
            ["ext-ms-win-printer-winspool-l1-1-4.dll"] = "winspool.drv",
            ["ext-ms-win-printer-winspool-l1-2-0.dll"] = "winspool.drv",
            ["ext-ms-win-profile-extender-l1-1-0.dll"] = "userenv.dll",
            ["ext-ms-win-profile-profsvc-l1-1-0.dll"] = "profsvcext.dll",
            ["ext-ms-win-profile-userenv-l1-1-1.dll"] = "profext.dll",
            ["ext-ms-win-provisioning-platform-l1-1-2.dll"] = "provplatformdesktop.dll",
            ["ext-ms-win-ras-rasapi32-l1-1-2.dll"] = "rasapi32.dll",
            ["ext-ms-win-ras-rasdlg-l1-1-0.dll"] = "rasdlg.dll",
            ["ext-ms-win-ras-rasman-l1-1-0.dll"] = "rasman.dll",
            ["ext-ms-win-ras-tapi32-l1-1-1.dll"] = "tapi32.dll",
            ["ext-ms-win-raschapext-eap-l1-1-0.dll"] = "raschapext.dll",
            ["ext-ms-win-rastlsext-eap-l1-1-0.dll"] = "rastlsext.dll",
            ["ext-ms-win-rdr-davhlpr-l1-1-0.dll"] = "davhlpr.dll",
            ["ext-ms-win-reinfo-query-l1-1-0.dll"] = "reinfo.dll",
            ["ext-ms-win-resourcemanager-activitycoordinator-l1-1-1.dll"] = "rmclient.dll",
            ["ext-ms-win-resourcemanager-crm-l1-1-0.dll"] = "rmclient.dll",
            ["ext-ms-win-resourcemanager-crm-l1-2-0.dll"] = "rmclient.dll",
            ["ext-ms-win-resourcemanager-crm-private-ext-l1-1-0.dll"] = "psmserviceexthost.dll",
            ["ext-ms-win-resourcemanager-gamemode-l1-1-0.dll"] = "rmclient.dll",
            ["ext-ms-win-resourcemanager-gamemode-l1-2-1.dll"] = "rmclient.dll",
            ["ext-ms-win-resourcemanager-limits-l1-1-0.dll"] = "rmclient.dll",
            ["ext-ms-win-resources-deployment-l1-1-0.dll"] = "mrmdeploy.dll",
            ["ext-ms-win-resources-languageoverlay-l1-1-7.dll"] = "languageoverlayutil.dll",
            ["ext-ms-win-ro-typeresolution-l1-1-1.dll"] = "wintypes.dll",
            ["ext-ms-win-rometadata-dispenser-l1-1-0.dll"] = "rometadata.dll",
            ["ext-ms-win-rpc-firewallportuse-l1-1-0.dll"] = "rpcrtremote.dll",
            ["ext-ms-win-rpc-ssl-l1-1-0.dll"] = "rpcrtremote.dll",
            ["ext-ms-win-rtcore-gdi-devcaps-l1-1-1.dll"] = "gdi32.dll",
            ["ext-ms-win-rtcore-gdi-object-l1-1-0.dll"] = "gdi32.dll",
            ["ext-ms-win-rtcore-gdi-rgn-l1-1-1.dll"] = "gdi32.dll",
            ["ext-ms-win-rtcore-ntuser-controllernavigation-l1-1-2.dll"] = "inputhost.dll",
            ["ext-ms-win-rtcore-ntuser-cursor-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-dc-access-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-dpi-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-dpi-l1-2-2.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-iam-l1-1-2.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-inputintercept-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-integration-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-keyboard-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-message-ansi-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-message-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-rawinput-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-rawinput-l1-2-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-synch-ext-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-syscolors-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-sysparams-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-usersecurity-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-window-ansi-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-window-ext-l1-1-1.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-window-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-winevent-ext-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ntuser-wmpointer-l1-1-0.dll"] = "user32.dll",
            ["ext-ms-win-rtcore-ole32-dragdrop-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-rtcore-ole32-misc-l1-1-0.dll"] = "ole32.dll",
            ["ext-ms-win-samsrv-accountstore-l1-1-1.dll"] = "samsrv.dll",
            ["ext-ms-win-scesrv-server-l1-1-0.dll"] = "scesrv.dll",
            ["ext-ms-win-search-folder-l1-1-1.dll"] = "searchfolder.dll",
            ["ext-ms-win-search-lifetimemanager-l1-1-0.dll"] = "mssrch.dll",
            ["ext-ms-win-secur32-translatename-l1-1-0.dll"] = "secur32.dll",
            ["ext-ms-win-security-appinfoext-l1-1-0.dll"] = "appinfoext.dll",
            ["ext-ms-win-security-authbrokerui-l1-1-0.dll"] = "authbrokerui.dll",
            ["ext-ms-win-security-capauthz-l1-1-1.dll"] = "capauthz.dll",
            ["ext-ms-win-security-catalog-database-l1-1-0.dll"] = "cryptcatsvc.dll",
            ["ext-ms-win-security-certpoleng-l1-1-0.dll"] = "certpoleng.dll",
            ["ext-ms-win-security-cfl-l1-1-2.dll"] = "cflapi.dll",
            ["ext-ms-win-security-credui-internal-l1-1-1.dll"] = "wincredui.dll",
            ["ext-ms-win-security-credui-l1-1-1.dll"] = "credui.dll",
            ["ext-ms-win-security-cryptui-l1-1-1.dll"] = "cryptui.dll",
            ["ext-ms-win-security-efs-l1-1-1.dll"] = "efsext.dll",
            ["ext-ms-win-security-efswrt-l1-1-4.dll"] = "efswrt.dll",
            ["ext-ms-win-security-kerberos-l1-1-0.dll"] = "kerberos.dll",
            ["ext-ms-win-security-lsaadt-l1-1-0.dll"] = "lsaadt.dll",
            ["ext-ms-win-security-lsaadtpriv-l1-1-0.dll"] = "lsaadt.dll",
            ["ext-ms-win-security-lsaauditrpc-l1-1-0.dll"] = "lsaadt.dll",
            ["ext-ms-win-security-ngc-local-l1-1-0.dll"] = "ngclocal.dll",
            ["ext-ms-win-security-shutdownext-l1-1-0.dll"] = "shutdownext.dll",
            ["ext-ms-win-security-slc-l1-1-0.dll"] = "slc.dll",
            ["ext-ms-win-security-srp-l1-1-1.dll"] = "srpapi.dll",
            ["ext-ms-win-security-tokenbrokerui-l1-1-0.dll"] = "tokenbrokerui.dll",
            ["ext-ms-win-security-vaultcds-l1-1-0.dll"] = "vaultcds.dll",
            ["ext-ms-win-security-vaultcds-l1-2-0.dll"] = "vaultcds.dll",
            ["ext-ms-win-security-vaultcli-l1-1-1.dll"] = "vaultcli.dll",
            ["ext-ms-win-security-winscard-l1-1-1.dll"] = "winscard.dll",
            ["ext-ms-win-sensors-core-private-l1-1-8.dll"] = "sensorsnativeapi.dll",
            ["ext-ms-win-sensors-utilities-private-l1-1-5.dll"] = "sensorsutilsv2.dll",
            ["ext-ms-win-servicing-uapi-l1-1-2.dll"] = "servicinguapi.dll",
            ["ext-ms-win-session-candidateaccountmgr-l1-1-0.dll"] = "camext.dll",
            ["ext-ms-win-session-userinit-l1-1-0.dll"] = "userinitext.dll",
            ["ext-ms-win-session-usermgr-l1-1-0.dll"] = "usermgrcli.dll",
            ["ext-ms-win-session-usermgr-l1-2-1.dll"] = "usermgrcli.dll",
            ["ext-ms-win-session-usertoken-l1-1-0.dll"] = "wtsapi32.dll",
            ["ext-ms-win-session-wininit-l1-1-1.dll"] = "wininitext.dll",
            ["ext-ms-win-session-wininit-l1-2-0.dll"] = "wininitext.dll",
            ["ext-ms-win-session-winlogon-l1-1-2.dll"] = "winlogonext.dll",
            ["ext-ms-win-session-winsta-l1-1-6.dll"] = "winsta.dll",
            ["ext-ms-win-session-wtsapi32-l1-1-2.dll"] = "wtsapi32.dll",
            ["ext-ms-win-setupapi-classinstallers-l1-1-2.dll"] = "setupapi.dll",
            ["ext-ms-win-setupapi-inf-l1-1-1.dll"] = "setupapi.dll",
            ["ext-ms-win-setupapi-logging-l1-1-0.dll"] = "setupapi.dll",
            ["ext-ms-win-shell-aclui-l1-1-0.dll"] = "aclui.dll",
            ["ext-ms-win-shell-comctl32-da-l1-1-0.dll"] = "comctl32.dll",
            ["ext-ms-win-shell-comctl32-init-l1-1-1.dll"] = "comctl32.dll",
            ["ext-ms-win-shell-comctl32-l1-1-0.dll"] = "comctl32.dll",
            ["ext-ms-win-shell-comctl32-window-l1-1-0.dll"] = "comctl32.dll",
            ["ext-ms-win-shell-comdlg32-l1-1-1.dll"] = "comdlg32.dll",
            ["ext-ms-win-shell-directory-l1-1-0.dll"] = "windows.storage.dll",
            ["ext-ms-win-shell-efsadu-l1-1-0.dll"] = "efsadu.dll",
            ["ext-ms-win-shell-embeddedmode-l1-1-0.dll"] = "embeddedmodesvcapi.dll",
            ["ext-ms-win-shell-exports-internal-l1-1-1.dll"] = "shell32.dll",
            ["ext-ms-win-shell-fileplaceholder-l1-1-0.dll"] = "windows.fileexplorer.common.dll",
            ["ext-ms-win-shell-ntshrui-l1-1-0.dll"] = "ntshrui.dll",
            ["ext-ms-win-shell-propsys-l1-1-1.dll"] = "propsys.dll",
            ["ext-ms-win-shell-shdocvw-l1-1-0.dll"] = "shdocvw.dll",
            ["ext-ms-win-shell-shell32-l1-2-3.dll"] = "shell32.dll",
            ["ext-ms-win-shell-shell32-l1-3-0.dll"] = "shell32.dll",
            ["ext-ms-win-shell-shell32-l1-4-0.dll"] = "shell32.dll",
            ["ext-ms-win-shell-shell32-l1-5-0.dll"] = "shell32.dll",
            ["ext-ms-win-shell-shlwapi-l1-1-2.dll"] = "shlwapi.dll",
            ["ext-ms-win-shell-shlwapi-l1-2-1.dll"] = "shlwapi.dll",
            ["ext-ms-win-shell32-shellcom-l1-1-0.dll"] = "windows.storage.dll",
            ["ext-ms-win-shell32-shellfolders-l1-1-1.dll"] = "windows.storage.dll",
            ["ext-ms-win-shell32-shellfolders-l1-2-1.dll"] = "windows.storage.dll",
            ["ext-ms-win-smbshare-browser-l1-1-0.dll"] = "browser.dll",
            ["ext-ms-win-smbshare-browserclient-l1-1-0.dll"] = "browcli.dll",
            ["ext-ms-win-smbshare-sscore-l1-1-0.dll"] = "sscoreext.dll",
            ["ext-ms-win-spinf-inf-l1-1-0.dll"] = "spinf.dll",
            ["ext-ms-win-storage-hbaapi-l1-1-1.dll"] = "hbaapi.dll",
            ["ext-ms-win-storage-iscsidsc-l1-1-0.dll"] = "iscsidsc.dll",
            ["ext-ms-win-storage-sense-l1-1-0.dll"] = "storageusage.dll",
            ["ext-ms-win-storage-sense-l1-2-5.dll"] = "storageusage.dll",
            ["ext-ms-win-sxs-oleautomation-l1-1-0.dll"] = "sxs.dll",
            ["ext-ms-win-sysmain-pfapi-l1-1-1.dll"] = "pfclient.dll",
            ["ext-ms-win-sysmain-pfsapi-l1-1-0.dll"] = "pfclient.dll",
            ["ext-ms-win-sysmain-plmapi-l1-1-1.dll"] = "pfclient.dll",
            ["ext-ms-win-teapext-eap-l1-1-0.dll"] = "eapteapext.dll",
            ["ext-ms-win-tsf-inputsetting-l1-1-0.dll"] = "input.dll",
            ["ext-ms-win-tsf-msctf-l1-1-4.dll"] = "msctf.dll",
            ["ext-ms-win-ttlsext-eap-l1-1-0.dll"] = "ttlsext.dll",
            ["ext-ms-win-uiacore-l1-1-3.dll"] = "uiautomationcore.dll",
            ["ext-ms-win-umpoext-umpo-l1-1-0.dll"] = "umpoext.dll",
            ["ext-ms-win-usp10-l1-1-0.dll"] = "gdi32full.dll",
            ["ext-ms-win-uwf-servicing-apis-l1-1-1.dll"] = "uwfservicingapi.dll",
            ["ext-ms-win-uxtheme-themes-l1-1-3.dll"] = "uxtheme.dll",
            ["ext-ms-win-vmbus-hvsocket-l1-1-0.dll"] = "hvsocket.sys",
            ["ext-ms-win-wer-reporting-l1-1-3.dll"] = "wer.dll",
            ["ext-ms-win-wer-ui-l1-1-1.dll"] = "werui.dll",
            ["ext-ms-win-wer-wct-l1-1-0.dll"] = "wer.dll",
            ["ext-ms-win-wevtapi-eventlog-l1-1-3.dll"] = "wevtapi.dll",
            ["ext-ms-win-windowing-external-l1-1-0.dll"] = "windows.ui.dll",
            ["ext-ms-win-winrt-device-access-l1-1-0.dll"] = "deviceaccess.dll",
            ["ext-ms-win-winrt-storage-l1-1-0.dll"] = "windows.storage.dll",
            ["ext-ms-win-winrt-storage-l1-2-3.dll"] = "windows.storage.dll",
            ["ext-ms-win-winrt-storage-win32broker-l1-1-0.dll"] = "windows.storage.onecore.dll",
            ["ext-ms-win-wlan-grouppolicy-l1-1-0.dll"] = "wlgpclnt.dll",
            ["ext-ms-win-wlan-onexui-l1-1-0.dll"] = "onexui.dll",
            ["ext-ms-win-wlan-scard-l1-1-0.dll"] = "winscard.dll",
            ["ext-ms-win-wpc-webfilter-l1-1-0.dll"] = "wpcwebfilter.dll",
            ["ext-ms-win-wrp-sfc-l1-1-0.dll"] = "sfc.dll",
            ["ext-ms-win-wsclient-devlicense-l1-1-1.dll"] = "wsclient.dll",
            ["ext-ms-win-wwaext-misc-l1-1-0.dll"] = "wwaext.dll",
            ["ext-ms-win-wwaext-module-l1-1-0.dll"] = "wwaext.dll",
            ["ext-ms-win-wwan-wwapi-l1-1-3.dll"] = "wwapi.dll",
            ["ext-ms-win-xaml-controls-l1-1-0.dll"] = "windows.ui.xaml.phone.dll",
        };

        public static readonly Dictionary<ApiSetOverrideKey, string> ApiSetOverrideMap = new()
        {
            [new ApiSetOverrideKey("api-ms-win-core-appinit-l1-1-0.dll", "kernel32.dll")] = "KERNELBASE.dll",
            [new ApiSetOverrideKey("api-ms-win-core-io-l1-1-1.dll", "kernel32.dll")] = "KERNELBASE.dll",
            [new ApiSetOverrideKey("api-ms-win-core-processsecurity-l1-1-0.dll", "kernel32.dll")] = "KERNELBASE.dll",
            [new ApiSetOverrideKey("api-ms-win-core-processthreads-l1-1-8.dll", "kernel32.dll")] = "KERNELBASE.dll",
            [new ApiSetOverrideKey("api-ms-win-core-util-l1-1-1.dll", "kernel32.dll")] = "KERNELBASE.dll",
            [new ApiSetOverrideKey("ext-ms-win-kernel32-errorhandling-l1-1-0.dll", "kernel32.dll")] = "faultrep.dll",
        };

        private static SyscallDispatchTable<WinSyscallEntry> CachedSyscallTable = null;
        private static SyscallDispatchTable<WinSyscallEntry> CachedSyscallTablex86 = null;

        private static readonly Dictionary<string, BinaryFile> PreParsedImages =
            new Dictionary<string, BinaryFile>(GeneralHelper.IsWindows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

        /// <summary>
        /// Hold an image the syscall table builder parsed so the loader can take the same parse.
        /// </summary>
        /// <param name="Image">Parsed image, owned by this call.</param>
        private static void KeepParsedImage(BinaryFile Image)
        {
            if (Image != null && !string.IsNullOrEmpty(Image.Location))
            {
                lock (PreParsedImages)
                {
                    if (PreParsedImages.TryAdd(Image.Location, Image))
                        return;
                }
            }

            Image?.Dispose();
        }

        /// <summary>
        /// Take an image the syscall table builder already parsed, transferring ownership to the caller.
        /// </summary>
        /// <param name="HostPath">Host path of the image.</param>
        /// <returns>The parsed image, or null when it was not pre-parsed or was already taken.</returns>
        public static BinaryFile TakeParsedImage(string HostPath)
        {
            if (string.IsNullOrEmpty(HostPath))
                return null;

            lock (PreParsedImages)
            {
                if (PreParsedImages.Count != 0 &&
                    PreParsedImages.Remove(Path.GetFullPath(HostPath), out BinaryFile Image))
                {
                    return Image;
                }
            }

            return null;
        }

        public static uint TryExtractSyscallByte(ReadOnlySpan<byte> bytes)
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] == 0xB8) // mov eax,
                {
                    if ((uint)(i + 5) > (uint)bytes.Length)
                        return uint.MaxValue;

                    return BinaryPrimitives.ReadUInt32LittleEndian(bytes.Slice(i + 1, 4));
                }
            }
            return uint.MaxValue;
        }

        private static SyscallDispatchTable<WinSyscallEntry> ToDispatchTable(Dictionary<uint, WinSyscallEntry> Source)
        {
            if (Source.Count == 0)
                return SyscallDispatchTable<WinSyscallEntry>.Empty;
            if (Source.Count >= ushort.MaxValue)
                throw new InvalidOperationException($"Too many syscall handlers ({Source.Count}) for a ushort index map.");

            List<uint> Numbers = new List<uint>(Source.Keys);
            Numbers.Sort();

            ushort[] IndexMap = new ushort[Numbers[Numbers.Count - 1] + 1];
            WinSyscallEntry[] Entries = new WinSyscallEntry[Numbers.Count + 1];

            for (int i = 0; i < Numbers.Count; i++)
            {
                Entries[i + 1] = Source[Numbers[i]];
                IndexMap[Numbers[i]] = (ushort)(i + 1);
            }

            return new SyscallDispatchTable<WinSyscallEntry>(IndexMap, Entries);
        }

        /// <summary>
        /// Build a dispatch table with the syscalls.
        /// </summary>
        /// <param name="BinaryArch">Binary architecture to get for syscalls.</param>
        /// <returns>returns the dispatch table containing the syscalls, keyed by syscall number.</returns>
        public static SyscallDispatchTable<WinSyscallEntry> BuildWinSyscallTable(BinaryArchitecture BinaryArch)
        {
            if (BinaryArch == BinaryArchitecture.x64 && CachedSyscallTable != null)
                return CachedSyscallTable;
            else if (BinaryArch == BinaryArchitecture.x86 && CachedSyscallTablex86 != null)
                return CachedSyscallTablex86;

            HashSet<string> SupportedFunctions = new HashSet<string>(WinSyscallRegistry.SupportedFunctions, StringComparer.OrdinalIgnoreCase);
            HashSet<string> SupportedFunctionsWin32k = new HashSet<string>(WinSyscallRegistry.SupportedFunctionsWin32k, StringComparer.OrdinalIgnoreCase);

            Dictionary<uint, WinSyscallEntry> SyscallDictionary = new Dictionary<uint, WinSyscallEntry>();

            void RegisterSyscall(uint SyscallNumber, string FunctionName, bool Win32k)
            {
                try
                {
                    IWinSyscall Instance = Win32k ? WinSyscallRegistry.CreateWin32k(FunctionName) : WinSyscallRegistry.Create(FunctionName);
                    if (Instance == null)
                        return;

                    SyscallDictionary[SyscallNumber] = new WinSyscallEntry
                    {
                        Number = SyscallNumber,
                        Name = FunctionName,
                        Handler = Instance,
                        Domain = Instance.Domain
                    };
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"[WinSyscallBuilder] Failed to instantiate {FunctionName}: {Ex.Message}");
                }
            }

            void AddSyscallsFromExports(BinaryFunction[] Exports, ReadOnlySpan<byte> ModuleData, HashSet<string> Supported, bool Win32k)
            {
                if (Exports == null || Exports.Length == 0)
                    return;

                for (int i = 0; i < Exports.Length; i++)
                {
                    BinaryFunction Export = Exports[i];
                    if (string.IsNullOrEmpty(Export.FunctionName) || !Supported.Contains(Export.FunctionName))
                        continue;

                    int Offset = unchecked((int)Export.Offset);
                    if ((uint)Offset >= (uint)ModuleData.Length)
                        continue;

                    int StubLen = Math.Min(40, ModuleData.Length - Offset);
                    if (StubLen < 8)
                        continue;

                    uint SyscallNumber = TryExtractSyscallByte(ModuleData.Slice(Offset, StubLen));
                    if (SyscallNumber == uint.MaxValue)
                        continue;

                    RegisterSyscall(SyscallNumber, Export.FunctionName, Win32k);
                }
            }

            void AddSyscallsFromModule(HashSet<string> Functions, IntPtr Module, bool Win32k)
            {
                if (Module == IntPtr.Zero)
                    return;

                foreach (string SupportedFunction in Functions)
                {
                    if (!NativeLibrary.TryGetExport(Module, SupportedFunction, out IntPtr hFunction))
                        continue;

                    uint SyscallNumber;
                    unsafe
                    {
                        ReadOnlySpan<byte> Function = new ReadOnlySpan<byte>((void*)hFunction, 40);
                        SyscallNumber = TryExtractSyscallByte(Function);
                    }

                    if (SyscallNumber == uint.MaxValue)
                        continue;

                    RegisterSyscall(SyscallNumber, SupportedFunction, Win32k);
                }
            }

            bool AddSyscallsFromFiles(string NtdllPath, string Win32uPath)
            {
                if (string.IsNullOrWhiteSpace(NtdllPath) || !File.Exists(NtdllPath))
                {
                    Utils.LogError($"[WinSyscallBuilder] Missing ntdll.dll: {NtdllPath}");
                    Utils.PrintHighlight("[-] Missing ntdll.dll. Syscalls won't work.", true);
                    return false;
                }

                BinaryFile Ntdll = null;
                BinaryFile Win32u = null;

                try
                {
                    Ntdll = new BinaryFile(NtdllPath, true);
                    Win32u = !string.IsNullOrWhiteSpace(Win32uPath) && File.Exists(Win32uPath) ? new BinaryFile(Win32uPath, true) : null;

                    if (Win32u == null)
                        Utils.PrintHighlight("[-] win32u.dll not found, UI-related syscalls may not work.", true);

                    ReadOnlySpan<byte> NtdllData = Ntdll.GetBinaryData();
                    ReadOnlySpan<byte> Win32uData = Win32u != null ? Win32u.GetBinaryData() : ReadOnlySpan<byte>.Empty;

                    AddSyscallsFromExports(Ntdll.ExportFunctions, NtdllData, SupportedFunctions, false);

                    if (Win32u != null)
                        AddSyscallsFromExports(Win32u.ExportFunctions, Win32uData, SupportedFunctionsWin32k, true);

                    KeepParsedImage(Ntdll);
                    Ntdll = null;

                    KeepParsedImage(Win32u);
                    Win32u = null;

                    return true;
                }
                finally
                {
                    Ntdll?.Dispose();
                    Win32u?.Dispose();
                }
            }

            if (BinaryArch == BinaryArchitecture.x86)
            {
                string NtdllPath = GeneralHelper.GetWindowsLibPath("ntdll.dll", true, BinaryArchitecture.x86);
                string Win32uPath = GeneralHelper.GetWindowsLibPath("win32u.dll", true, BinaryArchitecture.x86);

                if (!AddSyscallsFromFiles(NtdllPath, Win32uPath))
                    return ToDispatchTable(SyscallDictionary);

                RegisterSyscall(0x2000, nameof(Wow64UserConnectToServer), false);
                RegisterSyscall(0x3001, nameof(Wow64CsrBasepDefineDosDevice), false);
                RegisterSyscall(0x300A, nameof(Wow64BasepNlsUpdateCacheCount), false);
                RegisterSyscall(0x300B, nameof(Wow64BasepNlsGetUserInfo), false);
                RegisterSyscall(0x300E, nameof(Wow64CsrBasepCreateProcess2), false);
                RegisterSyscall(0x300F, nameof(Wow64BasepCreateActCtx), false);
            }
            else if (GeneralHelper.IsWindows)
            {
                IntPtr NtdllModule = NativeWinImports.GetModuleHandleA("ntdll.dll");
                if (NtdllModule == IntPtr.Zero)
                {
                    Utils.Exit(0, RunEndKind.Fatal, "[WinSyscallBuilder] ntdll.dll was not found inside the process.");
                }

                IntPtr Win32uModule = NativeWinImports.GetModuleHandleA("win32u.dll");
                if (Win32uModule == IntPtr.Zero)
                {
                    Win32uModule = NativeWinImports.LoadLibraryA("win32u.dll");
                    if (Win32uModule == IntPtr.Zero)
                    {
                        Utils.LogError("[WinSyscallsBuilder] Couldn't get a handle to win32u.dll");
                        Utils.PrintHighlight("[-] Couldn't get a handle to win32u.dll, expect UI-related syscalls to not work.", true);
                    }
                }

                if (NtdllModule != IntPtr.Zero)
                    AddSyscallsFromModule(SupportedFunctions, NtdllModule, false);

                if (Win32uModule != IntPtr.Zero)
                    AddSyscallsFromModule(SupportedFunctionsWin32k, Win32uModule, true);
            }
            else
            {
                string NtdllPath = GeneralHelper.GetWindowsLibPath("ntdll.dll");
                string Win32uPath = GeneralHelper.GetWindowsLibPath("win32u.dll");

                if (!AddSyscallsFromFiles(NtdllPath, Win32uPath))
                    return ToDispatchTable(SyscallDictionary);
            }

            SyscallDispatchTable<WinSyscallEntry> ResultTable = ToDispatchTable(SyscallDictionary);
            if (SyscallDictionary.Count > 0)
            {
                if (BinaryArch == BinaryArchitecture.x64)
                    CachedSyscallTable = ResultTable;
                else
                    CachedSyscallTablex86 = ResultTable;
            }

            return ResultTable;
        }
    }
}
