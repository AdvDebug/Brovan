using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Vulkan host calls run on host threads while the guest thread is parked. A wait runs in chunks, a HostCall
    // once.
    internal sealed unsafe class BrovVulkParks
    {
        internal const int MaxWaitObjects = 64;

        private const long ChunkMilliseconds = 50;
        private const ulong ChunkNanoseconds = (ulong)ChunkMilliseconds * 1_000_000;
        private const ulong AcquireChunkNanoseconds = 20_000_000;
        private const int WaitThreadStackBytes = 256 * 1024;

        internal static readonly bool Disabled =
            string.Equals(Environment.GetEnvironmentVariable("BROVVULK_NO_PARKED_WAIT"), "1", StringComparison.Ordinal);

        internal static readonly bool HostCallsDisabled =
            string.Equals(Environment.GetEnvironmentVariable("BROVVULK_NO_PARKED_HOST_CALLS"), "1", StringComparison.Ordinal);

        internal abstract class Call : IAbandonableWork
        {
            internal IntPtr Device;
            internal uint DeviceId;
            internal int Result;
            internal bool Finished;
            internal WakeSignal Wake;
            internal TaskCompletionSource<Call> Done;
            internal readonly List<(IntPtr Handle, string Type)> Pins = new List<(IntPtr, string)>();

            internal abstract bool HasResult { get; }

            protected Call(GenState st, IntPtr device)
            {
                Device = device;
                DeviceId = st.IdOf(device, "VkDevice");
            }

            public abstract void Abandon();
        }

        internal abstract class WaitCall : Call
        {
            internal ulong Timeout;
            internal long Deadline;
            internal WaitThread Thread;

            internal List<(IntPtr Handle, string Type)>? Owned;

            protected WaitCall(GenState st, IntPtr device) : base(st, device)
            {
            }

            internal override bool HasResult => false;

            internal abstract int ScratchBytes { get; }

            // Runs on a waiter thread without BrovVulkDevice.Lock, so it reads only the call's own copies.
            internal abstract int Run(IntPtr scratch, ulong timeoutNs);

            internal abstract void AddWaitedHandles(List<(IntPtr Handle, string Type)> pins);

            public override void Abandon()
            {
            }
        }

        internal enum HostCallState : byte
        {
            Armed,
            Queued,
            Running,
            Finished,
            Taken,
            Abandoned,
        }

        // Generated for each command in ParkedHostCalls. Owns the command's arena, temporary shader modules and pending
        // pipeline records until the re-run takes them or the call is abandoned.
        internal abstract class HostCall : Call
        {
            internal BrovVulkParks Owner;
            internal uint Command;
            internal GenArena Arena;
            internal List<IntPtr> TemporaryModules;
            internal object PendingPipelines;
            internal HostCallState State;
            internal bool DeviceGone;
            internal bool Detached;

            protected HostCall(GenState st, IntPtr device) : base(st, device)
            {
            }

            internal override bool HasResult => true;

            internal abstract uint ResultCount { get; }

            internal abstract int RunHost();

            internal abstract void DestroyResults();

            internal abstract IntPtr TakeResult(int index);

            // Gives a detached call's results their owners. What it leaves untaken is destroyed.
            internal virtual void Apply(GenState st)
            {
            }

            internal abstract int Finish(GenBuf w, GenState st, IGuestMemory inst);

            internal void DestroyTemporaryModules()
            {
                if (TemporaryModules == null)
                    return;

                foreach (IntPtr module in TemporaryModules)
                    BrovVulkApi.vkDestroyShaderModule(Device, module, IntPtr.Zero);
                TemporaryModules = null;
            }

            public override void Abandon() => Owner?.AbandonHostCall(this);
        }

        private sealed class FenceCall : WaitCall
        {
            private readonly IntPtr[] _fences;
            private readonly uint[] _fenceIds;
            private readonly uint _waitAll;

            internal FenceCall(GenState st, IntPtr device, uint count, IntPtr pFences, uint waitAll) : base(st, device)
            {
                _fences = new IntPtr[count];
                _fenceIds = new uint[count];
                for (int i = 0; i < _fences.Length; i++)
                {
                    _fences[i] = *(IntPtr*)(pFences + i * 8);
                    _fenceIds[i] = st.IdOf(_fences[i], "VkFence");
                }

                _waitAll = waitAll;
            }

            internal bool Matches(GenState st, IntPtr device, uint count, IntPtr pFences, uint waitAll, ulong timeout)
            {
                if (st.IdOf(device, "VkDevice") != DeviceId || count != (uint)_fences.Length || waitAll != _waitAll || timeout != Timeout)
                    return false;

                for (int i = 0; i < _fences.Length; i++)
                {
                    if (st.IdOf(*(IntPtr*)(pFences + i * 8), "VkFence") != _fenceIds[i])
                        return false;
                }

                return true;
            }

            internal override int ScratchBytes => _fences.Length * 8;

            internal override int Run(IntPtr scratch, ulong timeoutNs)
            {
                for (int i = 0; i < _fences.Length; i++)
                    *(IntPtr*)(scratch + i * 8) = _fences[i];

                return BrovVulkApi.vkWaitForFences(Device, (uint)_fences.Length, scratch, _waitAll, timeoutNs);
            }

            internal override void AddWaitedHandles(List<(IntPtr Handle, string Type)> pins)
            {
                foreach (IntPtr fence in _fences)
                    pins.Add((fence, "VkFence"));
            }
        }

        private sealed class SemaphoreCall : WaitCall
        {
            private static readonly int InfoBytes = (BrovVulkLayout.StructSize["VkSemaphoreWaitInfo"] + 7) & ~7;
            private static readonly int NextOffset = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.pNext"];
            private static readonly int FlagsOffset = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.flags"];
            private static readonly int CountOffset = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.semaphoreCount"];
            private static readonly int SemaphoresOffset = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.pSemaphores"];
            private static readonly int ValuesOffset = BrovVulkLayout.MemberOffset["VkSemaphoreWaitInfo.pValues"];

            private readonly uint _sType;
            private readonly uint _flags;
            private readonly IntPtr[] _semaphores;
            private readonly uint[] _semaphoreIds;
            private readonly ulong[] _values;

            internal SemaphoreCall(GenState st, IntPtr device, IntPtr info) : base(st, device)
            {
                _sType = *(uint*)info;
                _flags = *(uint*)(info + FlagsOffset);
                uint count = *(uint*)(info + CountOffset);
                IntPtr semaphores = *(IntPtr*)(info + SemaphoresOffset);
                IntPtr values = *(IntPtr*)(info + ValuesOffset);

                _semaphores = new IntPtr[count];
                _semaphoreIds = new uint[count];
                _values = new ulong[count];
                for (int i = 0; i < _semaphores.Length; i++)
                {
                    _semaphores[i] = *(IntPtr*)(semaphores + i * 8);
                    _semaphoreIds[i] = st.IdOf(_semaphores[i], "VkSemaphore");
                    _values[i] = *(ulong*)(values + i * 8);
                }
            }

            internal static void CheckTimelines(GenState st, IntPtr info)
            {
                uint count = *(uint*)(info + CountOffset);
                IntPtr semaphores = *(IntPtr*)(info + SemaphoresOffset);
                for (uint i = 0; semaphores != IntPtr.Zero && i < count; i++)
                    st.CheckTimeline(*(IntPtr*)(semaphores + (int)(i * 8)));
            }

            internal static bool CanCopy(IntPtr info, out uint count)
            {
                count = 0;
                if (info == IntPtr.Zero || *(IntPtr*)(info + NextOffset) != IntPtr.Zero)
                    return false;

                count = *(uint*)(info + CountOffset);
                return *(IntPtr*)(info + SemaphoresOffset) != IntPtr.Zero && *(IntPtr*)(info + ValuesOffset) != IntPtr.Zero;
            }

            internal bool Matches(GenState st, IntPtr device, IntPtr info, ulong timeout)
            {
                if (info == IntPtr.Zero || st.IdOf(device, "VkDevice") != DeviceId || timeout != Timeout || *(uint*)(info + FlagsOffset) != _flags
                    || *(uint*)(info + CountOffset) != (uint)_semaphores.Length)
                    return false;

                IntPtr semaphores = *(IntPtr*)(info + SemaphoresOffset);
                IntPtr values = *(IntPtr*)(info + ValuesOffset);
                for (int i = 0; i < _semaphores.Length; i++)
                {
                    if (st.IdOf(*(IntPtr*)(semaphores + i * 8), "VkSemaphore") != _semaphoreIds[i] || *(ulong*)(values + i * 8) != _values[i])
                        return false;
                }

                return true;
            }

            internal override int ScratchBytes => InfoBytes + _semaphores.Length * 16;

            internal override int Run(IntPtr scratch, ulong timeoutNs)
            {
                IntPtr semaphores = scratch + InfoBytes;
                IntPtr values = semaphores + _semaphores.Length * 8;
                new Span<byte>((void*)scratch, InfoBytes).Clear();
                *(uint*)scratch = _sType;
                *(uint*)(scratch + FlagsOffset) = _flags;
                *(uint*)(scratch + CountOffset) = (uint)_semaphores.Length;
                *(IntPtr*)(scratch + SemaphoresOffset) = semaphores;
                *(IntPtr*)(scratch + ValuesOffset) = values;
                for (int i = 0; i < _semaphores.Length; i++)
                {
                    *(IntPtr*)(semaphores + i * 8) = _semaphores[i];
                    *(ulong*)(values + i * 8) = _values[i];
                }

                return BrovVulkApi.vkWaitSemaphores(Device, scratch, timeoutNs);
            }

            internal override void AddWaitedHandles(List<(IntPtr Handle, string Type)> pins)
            {
                foreach (IntPtr semaphore in _semaphores)
                    pins.Add((semaphore, "VkSemaphore"));
            }
        }

        private sealed class AcquireCall : WaitCall
        {
            private static readonly int InfoBytes = (BrovVulkLayout.StructSize["VkAcquireNextImageInfoKHR"] + 7) & ~7;
            private static readonly int NextOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.pNext"];
            private static readonly int SwapchainOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.swapchain"];
            private static readonly int TimeoutOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.timeout"];
            private static readonly int SemaphoreOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.semaphore"];
            private static readonly int FenceOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.fence"];
            private static readonly int DeviceMaskOffset = BrovVulkLayout.MemberOffset["VkAcquireNextImageInfoKHR.deviceMask"];

            private readonly uint _sType;
            private readonly uint _deviceMask;
            private readonly IntPtr _swapchain;
            private readonly IntPtr _semaphore;
            private readonly IntPtr _fence;
            private readonly uint _swapchainId;
            private readonly uint _semaphoreId;
            private readonly uint _fenceId;
            private readonly IntPtr _surface;
            private readonly DpiAwareness? _awareness;

            internal uint ImageIndex;

            internal AcquireCall(GenState st, IntPtr device, in AcquireRequest request) : base(st, device)
            {
                _sType = request.SType;
                _deviceMask = request.DeviceMask;
                _swapchain = request.Swapchain;
                _semaphore = request.Semaphore;
                _fence = request.Fence;
                _swapchainId = st.IdOf(_swapchain, "VkSwapchainKHR");
                _semaphoreId = st.IdOf(_semaphore, "VkSemaphore");
                _fenceId = st.IdOf(_fence, "VkFence");
                _surface = st.Wsi.SurfaceOf(_swapchain);
                _awareness = st.WindowAwareness(_swapchain);
                Owned = request.OwnedObjects();
            }

            internal override bool HasResult => true;

            internal static bool TryRead(IntPtr info, out AcquireRequest request)
            {
                request = default;
                if (info == IntPtr.Zero)
                    return false;

                request = new AcquireRequest(*(uint*)info, *(IntPtr*)(info + SwapchainOffset), *(ulong*)(info + TimeoutOffset),
                    *(IntPtr*)(info + SemaphoreOffset), *(IntPtr*)(info + FenceOffset), *(uint*)(info + DeviceMaskOffset));
                return *(IntPtr*)(info + NextOffset) == IntPtr.Zero;
            }

            internal bool Matches(GenState st, IntPtr device, in AcquireRequest request)
            {
                return st.IdOf(device, "VkDevice") == DeviceId && request.Timeout == Timeout && request.SType == _sType
                    && request.DeviceMask == _deviceMask && st.IdOf(request.Swapchain, "VkSwapchainKHR") == _swapchainId
                    && st.IdOf(request.Semaphore, "VkSemaphore") == _semaphoreId && st.IdOf(request.Fence, "VkFence") == _fenceId;
            }

            internal override int ScratchBytes => InfoBytes + sizeof(uint);

            internal override int Run(IntPtr scratch, ulong timeoutNs)
            {
                IntPtr previous = _awareness is DpiAwareness awareness ? HostDisplayMetrics.EnterWindowDpiContext(awareness) : IntPtr.Zero;
                int rr;
                try
                {
                    rr = Acquire(scratch, timeoutNs, scratch + InfoBytes);
                }
                finally
                {
                    HostDisplayMetrics.LeaveWindowDpiContext(previous);
                }

                ImageIndex = *(uint*)(scratch + InfoBytes);
                return rr == BrovVulkConstants.VK_NOT_READY ? BrovVulkConstants.VK_TIMEOUT : rr;
            }

            private int Acquire(IntPtr scratch, ulong timeoutNs, IntPtr pImageIndex)
            {
                if (_sType == 0)
                    return BrovVulkApi.vkAcquireNextImageKHR(Device, _swapchain, timeoutNs, _semaphore, _fence, pImageIndex);

                new Span<byte>((void*)scratch, InfoBytes).Clear();
                *(uint*)scratch = _sType;
                *(IntPtr*)(scratch + SwapchainOffset) = _swapchain;
                *(ulong*)(scratch + TimeoutOffset) = timeoutNs;
                *(IntPtr*)(scratch + SemaphoreOffset) = _semaphore;
                *(IntPtr*)(scratch + FenceOffset) = _fence;
                *(uint*)(scratch + DeviceMaskOffset) = _deviceMask;
                return BrovVulkApi.vkAcquireNextImage2KHR(Device, scratch, pImageIndex);
            }

            internal override void AddWaitedHandles(List<(IntPtr Handle, string Type)> pins)
            {
                pins.AddRange(Owned!);
                if (_surface != IntPtr.Zero)
                    pins.Add((_surface, "VkSurfaceKHR"));
            }

            internal static void SetTimeout(IntPtr info, ulong timeoutNs) => *(ulong*)(info + TimeoutOffset) = timeoutNs;
        }

        private readonly record struct AcquireRequest(uint SType, IntPtr Swapchain, ulong Timeout, IntPtr Semaphore, IntPtr Fence, uint DeviceMask)
        {
            internal List<(IntPtr Handle, string Type)> OwnedObjects()
            {
                List<(IntPtr Handle, string Type)> owned = new List<(IntPtr, string)>(3) { (Swapchain, "VkSwapchainKHR") };
                if (Semaphore != IntPtr.Zero)
                    owned.Add((Semaphore, "VkSemaphore"));
                if (Fence != IntPtr.Zero)
                    owned.Add((Fence, "VkFence"));
                return owned;
            }
        }

        internal sealed class WaitThread
        {
            internal readonly SemaphoreSlim Go = new SemaphoreSlim(0);
            internal WaitCall Call;
            internal bool Running;
        }

        private readonly struct DeferredDestroy
        {
            public readonly uint Command;
            public readonly string Type;
            public readonly IntPtr Parent;
            public readonly IntPtr Handle;

            public DeferredDestroy(uint command, string type, IntPtr parent, IntPtr handle)
            {
                Command = command;
                Type = type;
                Parent = parent;
                Handle = handle;
            }
        }

        private readonly object _lock = new object();
        private readonly Dictionary<(IntPtr Handle, string Type), int> _pins = new Dictionary<(IntPtr, string), int>();
        private readonly List<DeferredDestroy> _deferred = new List<DeferredDestroy>();
        // Due destroys stay here until they ran, so a parent destroy on another thread still waits for them.
        private readonly List<DeferredDestroy> _runningDestroys = new List<DeferredDestroy>();
        private readonly List<WaitThread> _threads = new List<WaitThread>();
        private readonly Stack<WaitThread> _idle = new Stack<WaitThread>();
        private int _pinnedHandles;
        private int _deferredCount;
        private readonly HashSet<(IntPtr Handle, string Type)> _owned = new HashSet<(IntPtr, string)>();
        private int _ownedCount;

        private readonly Queue<HostCall> _hostQueue = new Queue<HostCall>();
        // A guest thread waits on every parked call, so the threads take those before any detached call.
        private readonly Queue<HostCall> _detachedQueue = new Queue<HostCall>();
        private readonly Stack<GenArena> _freeArenas = new Stack<GenArena>();
        private int _hostThreads;
        private int _hostIdle;
        private int _lentArenas;
        private int _detachedArenas;
        private readonly List<HostCall> _detached = new List<HostCall>();
        private int _finishedDetached;
        private bool _closed;

        // Used only under BrovVulkDevice.Lock.
        private readonly List<HostCall> _applying = new List<HostCall>();
        private uint _command;
        private bool _canPark;
        private Task _rerun;
        private Call _parked;

        internal bool Waited { get; private set; }

        internal void BeginCommand(bool canPark, Task rerun)
        {
            _canPark = canPark;
            _rerun = rerun;
            _parked = null;
            Waited = false;
        }

        internal Call TakeParked()
        {
            Call parked = _parked;
            _parked = null;
            return parked;
        }

        internal void EndCommand()
        {
            Call left = _parked;
            Task untaken = _rerun;
            _canPark = false;
            _rerun = null;
            _parked = null;
            Waited = false;
            if (left != null)
                Release(left);
            if (untaken?.AsyncState is IAbandonableWork owner)
                owner.Abandon();
        }

        internal static int WaitForFences(GenState st, IGuestMemory inst, IntPtr device, uint fenceCount, IntPtr pFences, uint waitAll, ulong timeout)
        {
            BrovVulkParks waits = st.Parks;
            if (waits.TakeRerun() is FenceCall resumed && resumed.Matches(st, device, fenceCount, pFences, waitAll, timeout))
                return waits.Resume(st, resumed);

            int rr = BrovVulkApi.vkWaitForFences(device, fenceCount, pFences, waitAll, 0);
            if (rr != BrovVulkConstants.VK_TIMEOUT || timeout == 0 || !waits.CanWait(fenceCount))
                return rr;

            return waits.Park(st, new FenceCall(st, device, fenceCount, pFences, waitAll), timeout, rr);
        }

        internal static int WaitSemaphores(GenState st, IGuestMemory inst, IntPtr device, IntPtr pWaitInfo, ulong timeout)
        {
            if (pWaitInfo == IntPtr.Zero)
                return BrovVulkConstants.VK_ERROR_INITIALIZATION_FAILED;
            SemaphoreCall.CheckTimelines(st, pWaitInfo);

            BrovVulkParks waits = st.Parks;
            if (waits.TakeRerun() is SemaphoreCall resumed && resumed.Matches(st, device, pWaitInfo, timeout))
                return waits.Resume(st, resumed);

            int rr = BrovVulkApi.vkWaitSemaphores(device, pWaitInfo, 0);
            if (rr != BrovVulkConstants.VK_TIMEOUT || timeout == 0)
                return rr;

            if (!SemaphoreCall.CanCopy(pWaitInfo, out uint count))
            {
                Stats.Fallback(FallbackReason.Chain);
                return rr;
            }

            if (!waits.CanWait(count))
                return rr;

            return waits.Park(st, new SemaphoreCall(st, device, pWaitInfo), timeout, rr);
        }

        internal static int AcquireNextImage(GenState st, IGuestMemory inst, IntPtr device, IntPtr swapchain, ulong timeout, IntPtr semaphore, IntPtr fence, IntPtr pImageIndex)
        {
            BrovVulkParks waits = st.Parks;
            AcquireRequest request = new AcquireRequest(0, swapchain, timeout, semaphore, fence, 0);
            if (waits.TryResumeAcquire(st, device, request, pImageIndex, out int result))
                return result;

            if (waits.IsOwned(request))
                return BrovVulkConstants.VK_NOT_READY;

            int rr = BrovVulkApi.vkAcquireNextImageKHR(device, swapchain, 0, semaphore, fence, pImageIndex);
            return waits.ParkAcquire(st, device, request, rr);
        }

        internal static int AcquireNextImage2(GenState st, IGuestMemory inst, IntPtr device, IntPtr pAcquireInfo, IntPtr pImageIndex)
        {
            BrovVulkParks waits = st.Parks;
            bool copied = AcquireCall.TryRead(pAcquireInfo, out AcquireRequest request);
            if (copied && waits.TryResumeAcquire(st, device, request, pImageIndex, out int result))
                return result;

            if (pAcquireInfo != IntPtr.Zero)
            {
                if (waits.IsOwned(request))
                    return BrovVulkConstants.VK_NOT_READY;
                AcquireCall.SetTimeout(pAcquireInfo, 0);
            }

            int rr = BrovVulkApi.vkAcquireNextImage2KHR(device, pAcquireInfo, pImageIndex);
            if (!copied)
            {
                Stats.Fallback(FallbackReason.Chain);
                return rr;
            }

            return waits.ParkAcquire(st, device, request, rr);
        }

        private bool TryResumeAcquire(GenState st, IntPtr device, in AcquireRequest request, IntPtr pImageIndex, out int result)
        {
            result = 0;
            if (TakeRerun() is not AcquireCall resumed || !resumed.Matches(st, device, request))
                return false;

            result = Resume(st, resumed);
            if (resumed.Finished && result >= 0 && result != BrovVulkConstants.VK_TIMEOUT)
                *(uint*)pImageIndex = resumed.ImageIndex;
            return true;
        }

        private int ParkAcquire(GenState st, IntPtr device, in AcquireRequest request, int poll)
        {
            if ((poll != BrovVulkConstants.VK_NOT_READY && poll != BrovVulkConstants.VK_TIMEOUT) || request.Timeout == 0 || !CanWait(1))
                return poll;

            return Park(st, new AcquireCall(st, device, request), request.Timeout, poll);
        }

        private bool IsOwned(in AcquireRequest request)
        {
            if (!HasOwned)
                return false;

            lock (_lock)
                return _owned.Overlaps(request.OwnedObjects());
        }

        internal bool HasOwned => Volatile.Read(ref _ownedCount) != 0;

        internal void EnterCommand(uint command) => _command = command;

        internal void WaitForOwner(IntPtr handle, string type)
        {
            if (type is not ("VkSwapchainKHR" or "VkSemaphore" or "VkFence") || BrovVulkGenDispatch.RunsBesideAcquire.Contains(_command))
                return;

            lock (_lock)
            {
                while (_owned.Contains((handle, type)))
                    Monitor.Wait(_lock);
            }
        }

        private void DisownLocked(WaitCall call)
        {
            if (call.Owned == null)
                return;

            _owned.ExceptWith(call.Owned);
            Volatile.Write(ref _ownedCount, _owned.Count);
        }

        internal WaitCall TakeRerun()
        {
            Task rerun = _rerun;
            if (rerun?.AsyncState is not WaitCall)
                return null;

            _rerun = null;
            return rerun is Task<Call> { IsCompletedSuccessfully: true, Result: WaitCall done } ? done : null;
        }

        internal bool CanWait(uint count)
        {
            if (Disabled || !_canPark)
            {
                Stats.Fallback(Disabled ? FallbackReason.Off : FallbackReason.NoPark);
                return false;
            }

            if (count == 0 || count > MaxWaitObjects)
            {
                Stats.Fallback(FallbackReason.TooMany);
                return false;
            }

            return true;
        }

        internal int Park(GenState st, WaitCall call, ulong timeout, int poll)
        {
            call.Timeout = timeout;
            call.Deadline = DeadlineAfter(timeout);
            return Arm(st, call, poll);
        }

        internal int Resume(GenState st, WaitCall call)
        {
            if (call.Finished)
            {
                Stats.Consume();
                Waited = call.Result == BrovVulkConstants.VK_TIMEOUT;
                return call.Result;
            }

            if (Stopwatch.GetTimestamp() >= call.Deadline)
            {
                Stats.Consume();
                Waited = true;
                return BrovVulkConstants.VK_TIMEOUT;
            }

            if (Disabled || !_canPark)
            {
                Stats.Fallback(Disabled ? FallbackReason.Off : FallbackReason.NoPark);
                return BrovVulkConstants.VK_TIMEOUT;
            }

            Stats.Rearm();
            return Arm(st, call, BrovVulkConstants.VK_TIMEOUT);
        }

        private int Arm(GenState st, WaitCall call, int poll)
        {
            if (call.Pins.Count == 0)
            {
                call.AddWaitedHandles(call.Pins);
                call.Pins.Add((call.Device, "VkDevice"));
                IntPtr instance = st.InstanceOfDevice(call.Device);
                if (instance != IntPtr.Zero)
                    call.Pins.Add((instance, "VkInstance"));
            }

            lock (_lock)
            {
                if (call.Owned != null && (_closed || _owned.Overlaps(call.Owned)))
                {
                    Stats.Fallback(_closed ? FallbackReason.Closed : FallbackReason.InUse);
                    return poll;
                }

                WaitThread thread = ReserveThread();
                if (thread == null)
                {
                    Stats.Fallback(FallbackReason.NoThread);
                    return poll;
                }

                call.Finished = false;
                call.Result = 0;
                call.Done = new TaskCompletionSource<Call>(call);
                call.Thread = thread;
                thread.Call = call;
                Pin(call);
                if (call.Owned != null)
                {
                    _owned.UnionWith(call.Owned);
                    Volatile.Write(ref _ownedCount, _owned.Count);
                }
            }

            _parked = call;
            Stats.Park();
            return poll;
        }

        internal void Start(Call call, WakeSignal wake)
        {
            call.Wake = wake;
            if (call is HostCall host)
            {
                StartHostCall(host);
                return;
            }

            WaitCall wait = (WaitCall)call;
            lock (_lock)
                wait.Thread.Running = true;
            wait.Thread.Go.Release();
        }

        internal void Release(Call call)
        {
            if (call is HostCall host)
            {
                ReleaseArmed(host);
                return;
            }

            WaitCall wait = (WaitCall)call;
            List<DeferredDestroy> due;
            lock (_lock)
            {
                WaitThread thread = wait.Thread;
                if (thread == null || thread.Running)
                    return;

                due = Unpin(wait);
                DisownLocked(wait);
                thread.Call = null;
                wait.Thread = null;
                _idle.Push(thread);
                Monitor.PulseAll(_lock);
            }

            RunDestroys(due);
        }

        private WaitThread ReserveThread()
        {
            while (_idle.Count != 0)
            {
                WaitThread idle = _idle.Pop();
                if (idle.Call == null)
                    return idle;
            }

            if (_threads.Count >= MemoryBudget.VulkanWaitThreads)
                return null;

            WaitThread created = new WaitThread();
            Thread host = new Thread(WaiterLoop, WaitThreadStackBytes) { IsBackground = true, Name = "BrovVulk wait" };
            host.Start(created);
            _threads.Add(created);
            return created;
        }

        private void WaiterLoop(object? state)
        {
            WaitThread self = (WaitThread)state;
            IntPtr scratch = IntPtr.Zero;
            int scratchBytes = 0;
            while (true)
            {
                self.Go.Wait();
                WaitCall call = self.Call;
                int rr;
                try
                {
                    if (call.ScratchBytes > scratchBytes)
                    {
                        scratch = scratch == IntPtr.Zero ? Marshal.AllocHGlobal(call.ScratchBytes) : Marshal.ReAllocHGlobal(scratch, call.ScratchBytes);
                        scratchBytes = call.ScratchBytes;
                    }

                    rr = call.Run(scratch, ChunkFor(call));
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[BrovVulk] parked wait failed: {ex.Message}");
                    rr = BrovVulkConstants.VK_ERROR_INITIALIZATION_FAILED;
                }

                call.Result = rr;
                call.Finished = rr != BrovVulkConstants.VK_TIMEOUT || Stopwatch.GetTimestamp() >= call.Deadline;

                List<DeferredDestroy> due;
                lock (_lock)
                {
                    due = Unpin(call);
                    DisownLocked(call);
                    self.Call = null;
                    self.Running = false;
                    call.Thread = null;
                    _idle.Push(self);
                    Monitor.PulseAll(_lock);
                }

                RunDestroys(due);
                call.Done.SetResult(call);
                call.Wake.Bump();
            }
        }

        private static ulong ChunkFor(WaitCall call)
        {
            ulong chunk = call.Owned != null ? AcquireChunkNanoseconds : ChunkNanoseconds;
            if (call.Deadline == long.MaxValue)
                return chunk;

            long left = call.Deadline - Stopwatch.GetTimestamp();
            if (left <= 0)
                return 0;

            UInt128 ns = (UInt128)(ulong)left * 1_000_000_000 / (ulong)Stopwatch.Frequency;
            return ns < chunk ? (ulong)ns : chunk;
        }

        private static long DeadlineAfter(ulong timeoutNs)
        {
            long now = Stopwatch.GetTimestamp();
            if (timeoutNs == ulong.MaxValue)
                return long.MaxValue;

            UInt128 ticks = (UInt128)timeoutNs * (ulong)Stopwatch.Frequency / 1_000_000_000;
            return ticks >= (ulong)(long.MaxValue - now) ? long.MaxValue : now + (long)(ulong)ticks;
        }

        private void Pin(Call call) => Pin(call.Pins);

        private void Pin(List<(IntPtr Handle, string Type)> pins)
        {
            foreach ((IntPtr, string) pin in pins)
                _pins[pin] = _pins.TryGetValue(pin, out int count) ? count + 1 : 1;
            Volatile.Write(ref _pinnedHandles, _pins.Count);
        }

        // Host work of Brovan's own on objects that a guest destroy can name.
        internal void PinHandles(List<(IntPtr Handle, string Type)> pins)
        {
            lock (_lock)
                Pin(pins);
        }

        internal void UnpinHandles(List<(IntPtr Handle, string Type)> pins)
        {
            List<DeferredDestroy> due;
            lock (_lock)
                due = Unpin(pins);
            RunDestroys(due);
        }

        private List<DeferredDestroy> Unpin(Call call) => Unpin(call.Pins);

        // Vulkan makes the guest destroy children before their parent, so the due destroys run in the guest's order.
        private List<DeferredDestroy> Unpin(List<(IntPtr Handle, string Type)> pins)
        {
            foreach ((IntPtr, string) pin in pins)
            {
                if (!_pins.TryGetValue(pin, out int count))
                    continue;
                if (count > 1)
                    _pins[pin] = count - 1;
                else
                    _pins.Remove(pin);
            }

            Volatile.Write(ref _pinnedHandles, _pins.Count);
            return TakeDueLocked();
        }

        private List<DeferredDestroy> TakeDueLocked()
        {
            List<DeferredDestroy> due = null;
            for (int i = 0; i < _deferred.Count; i++)
            {
                if (_pins.ContainsKey((_deferred[i].Handle, _deferred[i].Type)) || HasWaitingChild(_deferred[i].Handle, _deferred[i].Type))
                    continue;

                (due ??= new List<DeferredDestroy>()).Add(_deferred[i]);
                _runningDestroys.Add(_deferred[i]);
                _deferred.RemoveAt(i--);
            }

            Volatile.Write(ref _deferredCount, _deferred.Count + _runningDestroys.Count);
            return due;
        }

        // Vulkan destroys a parent after its children, whoever pins them. A device destroy names no instance, so an
        // instance waits for every device destroy that waits.
        private bool HasWaitingChild(IntPtr handle, string type)
        {
            return HasChildIn(_deferred, handle, type) || HasChildIn(_runningDestroys, handle, type);
        }

        private static bool HasChildIn(List<DeferredDestroy> destroys, IntPtr handle, string type)
        {
            foreach (DeferredDestroy waiting in destroys)
            {
                if (waiting.Parent == handle || (type == "VkInstance" && waiting.Type == "VkDevice"))
                    return true;
            }

            return false;
        }

        // Off _lock. A parent held only by these destroys is due once they ran, so the scan repeats.
        private void RunDestroys(List<DeferredDestroy> due)
        {
            while (due != null)
            {
                foreach (DeferredDestroy destroy in due)
                {
                    try
                    {
                        BrovVulkGenDispatch.RunDeferredDestroy(destroy.Command, destroy.Parent, destroy.Handle);
                    }
                    catch (Exception ex)
                    {
                        Utils.LogError($"[BrovVulk] the deferred destroy of a {destroy.Type} failed: {ex.Message}");
                    }
                }

                lock (_lock)
                {
                    foreach (DeferredDestroy done in due)
                    {
                        int index = _runningDestroys.FindIndex(running => running.Handle == done.Handle && running.Type == done.Type);
                        if (index >= 0)
                            _runningDestroys.RemoveAt(index);
                    }
                    due = TakeDueLocked();
                }
            }
        }

        // A detached call reads its inputs only while it runs. The device and instance stay pinned until it is applied.
        private List<DeferredDestroy> ReleaseInputPinsLocked(HostCall call)
        {
            List<(IntPtr Handle, string Type)> inputs = null;
            for (int i = call.Pins.Count - 1; i >= 0; i--)
            {
                if (call.Pins[i].Type == "VkDevice" || call.Pins[i].Type == "VkInstance")
                    continue;
                (inputs ??= new List<(IntPtr, string)>()).Add(call.Pins[i]);
                call.Pins.RemoveAt(i);
            }

            return inputs == null ? null : Unpin(inputs);
        }

        // A parked wait still reads the handle, so its destroy runs when the wait lets go of it.
        internal bool TryDeferDestroy(uint command, string type, IntPtr parent, IntPtr handle)
        {
            if ((Volatile.Read(ref _pinnedHandles) == 0 && Volatile.Read(ref _deferredCount) == 0) || handle == IntPtr.Zero)
                return false;

            lock (_lock)
            {
                if (!_pins.ContainsKey((handle, type)) && !HasWaitingChild(handle, type))
                    return false;

                _deferred.Add(new DeferredDestroy(command, type, parent, handle));
                Volatile.Write(ref _deferredCount, _deferred.Count);
                if (type == "VkDevice")
                {
                    foreach (HostCall queued in _hostQueue)
                    {
                        if (queued.Device == handle)
                            queued.DeviceGone = true;
                    }
                    foreach (HostCall queued in _detachedQueue)
                    {
                        if (queued.Device == handle)
                            queued.DeviceGone = true;
                    }
                }
            }

            Stats.Defer();
            return true;
        }

        internal GenArena TryBorrowArena()
        {
            if (HostCallsDisabled || !_canPark)
            {
                Stats.Fallback(HostCallsDisabled ? FallbackReason.HostCallsOff : FallbackReason.HostNoPark);
                return null;
            }

            lock (_lock)
            {
                if (_closed || _lentArenas >= MemoryBudget.VulkanHostCallThreads + MemoryBudget.VulkanHostCallQueue)
                {
                    Stats.Fallback(_closed ? FallbackReason.Closed : FallbackReason.NoArena);
                    return null;
                }

                _lentArenas++;
                return _freeArenas.Count != 0 ? _freeArenas.Pop() : new GenArena();
            }
        }

        internal void ReturnArena(GenArena arena)
        {
            arena.FreeCallAllocs();
            lock (_lock)
                ReturnArenaLocked(arena, false);
        }

        private void ReturnArenaLocked(GenArena arena, bool detached)
        {
            if (detached)
                _detachedArenas--;
            else
                _lentArenas--;
            if (_freeArenas.Count < MemoryBudget.VulkanHostCallThreads)
                _freeArenas.Push(arena);
            else
                arena.FreeAll();
        }

        internal void FreeArenas()
        {
            lock (_lock)
            {
                while (_freeArenas.Count != 0)
                    _freeArenas.Pop().FreeAll();
            }
        }

        // A queued or running call still reads its arena and may still create host objects.
        internal bool HasActiveHostCalls
        {
            get
            {
                lock (_lock)
                    return HasRunningCall() || _detached.Count != 0;
            }
        }

        // A detached call has an arena of its own, so a burst of them never takes the arenas that parks need.
        internal bool HasDetachedRoom
        {
            get
            {
                lock (_lock)
                    return !_closed && _detachedArenas < MemoryBudget.VulkanDetachedHostCalls;
            }
        }

        // The guest does not wait for a detached call. Its results are applied under BrovVulkDevice.Lock between commands.
        internal bool TryStartDetached(GenState st, HostCall call, uint command)
        {
            if (!st.HasBorrowedArena)
                return false;

            lock (_lock)
            {
                if (_closed || _detachedArenas >= MemoryBudget.VulkanDetachedHostCalls)
                {
                    Stats.Fallback(_closed ? FallbackReason.Closed : FallbackReason.DetachedFull);
                    return false;
                }

                call.Owner = this;
                call.Command = command;
                call.Detached = true;
                st.DetachHostCallContext(call);
                _lentArenas--;
                _detachedArenas++;
                call.Pins.Add((call.Device, "VkDevice"));
                IntPtr instance = st.InstanceOfDevice(call.Device);
                if (instance != IntPtr.Zero)
                    call.Pins.Add((instance, "VkInstance"));
                call.Finished = false;
                call.Result = 0;
                call.Done = new TaskCompletionSource<Call>(call);
                call.State = HostCallState.Queued;
                Pin(call);
                _detached.Add(call);
                EnqueueLocked(call, startThread: true);
            }

            Stats.Detach();
            return true;
        }

        // Under BrovVulkDevice.Lock, for a use that cannot go on without the call's results.
        internal void WaitDetached(HostCall call)
        {
            bool run = false;
            bool deviceGone = false;
            lock (_lock)
            {
                if (call.State == HostCallState.Queued)
                {
                    int count = _detachedQueue.Count;
                    for (int i = 0; i < count; i++)
                    {
                        HostCall next = _detachedQueue.Dequeue();
                        if (next != call)
                            _detachedQueue.Enqueue(next);
                    }

                    call.State = HostCallState.Running;
                    deviceGone = call.DeviceGone;
                    run = true;
                }
                else
                {
                    while (call.State == HostCallState.Running)
                        Monitor.Wait(_lock);
                }
            }

            if (run)
                RunHostCall(call, deviceGone);
            Stats.DetachedWait();
        }

        // Under BrovVulkDevice.Lock. The device and instance pins hold until the results have owners.
        internal void ApplyFinished(GenState st)
        {
            if (Volatile.Read(ref _finishedDetached) == 0)
                return;

            lock (_lock)
            {
                for (int i = 0; i < _detached.Count; i++)
                {
                    HostCall call = _detached[i];
                    if (call.State != HostCallState.Finished)
                        continue;

                    call.State = HostCallState.Taken;
                    _applying.Add(call);
                    _detached.RemoveAt(i--);
                }

                _finishedDetached -= _applying.Count;
            }

            foreach (HostCall call in _applying)
            {
                try
                {
                    call.Apply(st);
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[BrovVulk] the results of a detached host call could not be applied: {ex.Message}");
                }
                finally
                {
                    try
                    {
                        call.DestroyResults();
                    }
                    catch (Exception ex)
                    {
                        Utils.LogError($"[BrovVulk] a detached host call could not destroy its unclaimed results: {ex.Message}");
                    }

                    List<DeferredDestroy> due;
                    lock (_lock)
                        due = UnpinHostCall(call);
                    RunDestroys(due);
                    Stats.Apply();
                }
            }

            _applying.Clear();
        }

        // The prepare of a command in ParkedHostCalls has run in a borrowed arena. False runs the command in place.
        internal bool TryParkHostCall(GenState st, HostCall call, uint command)
        {
            if (!st.HasBorrowedArena)
                return false;

            lock (_lock)
            {
                if (_closed)
                {
                    Stats.Fallback(FallbackReason.Closed);
                    return false;
                }

                call.Owner = this;
                call.Command = command;
                st.DetachHostCallContext(call);
                call.Pins.Add((call.Device, "VkDevice"));
                IntPtr instance = st.InstanceOfDevice(call.Device);
                if (instance != IntPtr.Zero)
                    call.Pins.Add((instance, "VkInstance"));
                call.Finished = false;
                call.Result = 0;
                call.Done = new TaskCompletionSource<Call>(call);
                call.State = HostCallState.Armed;
                Pin(call);
            }

            _parked = call;
            Stats.HostPark();
            return true;
        }

        private void StartHostCall(HostCall call)
        {
            lock (_lock)
            {
                if (call.State != HostCallState.Armed)
                    return;

                call.State = HostCallState.Queued;
                EnqueueLocked(call, startThread: true);
            }
        }

        // A woken thread counts as idle until it takes the lock again, so a thread starts while the queue outnumbers them.
        private void EnqueueLocked(HostCall call, bool startThread)
        {
            (call.Detached ? _detachedQueue : _hostQueue).Enqueue(call);
            if (startThread && _hostQueue.Count + _detachedQueue.Count > _hostIdle && _hostThreads < MemoryBudget.VulkanHostCallThreads)
            {
                _hostThreads++;
                Thread host = new Thread(HostCallLoop, BinaryEmulator.SchedulerThreadStackSize) { IsBackground = true, Name = "BrovVulk host call" };
                host.Start();
            }

            Monitor.PulseAll(_lock);
        }

        private void HostCallLoop()
        {
            while (true)
            {
                HostCall call;
                bool drop;
                bool deviceGone;
                lock (_lock)
                {
                    while (_hostQueue.Count == 0 && _detachedQueue.Count == 0)
                    {
                        if (_closed)
                        {
                            _hostThreads--;
                            Monitor.PulseAll(_lock);
                            return;
                        }

                        _hostIdle++;
                        Monitor.Wait(_lock);
                        _hostIdle--;
                    }

                    call = _hostQueue.Count != 0 ? _hostQueue.Dequeue() : _detachedQueue.Dequeue();
                    drop = call.State == HostCallState.Abandoned;
                    if (!drop)
                        call.State = HostCallState.Running;
                    deviceGone = call.DeviceGone;
                }

                if (drop)
                {
                    RunDestroys(DropAbandoned(call));
                    continue;
                }

                RunHostCall(call, deviceGone);
            }
        }

        private void RunHostCall(HostCall call, bool deviceGone)
        {
            int rr = BrovVulkConstants.VK_ERROR_DEVICE_LOST;
            try
            {
                if (!deviceGone)
                    rr = call.RunHost();
            }
            catch (Exception ex)
            {
                Utils.LogError($"[BrovVulk] parked host call failed: {ex.Message}");
                rr = BrovVulkConstants.VK_ERROR_INITIALIZATION_FAILED;
            }

            DestroyTemporaryModules(call);
            GenArena arena = call.Arena;
            call.Arena = null;
            arena?.FreeCallAllocs();

            bool abandoned;
            List<DeferredDestroy> inputsDue = null;
            lock (_lock)
            {
                if (call.Detached)
                    inputsDue = ReleaseInputPinsLocked(call);
                if (arena != null)
                    ReturnArenaLocked(arena, call.Detached);
                call.Result = rr;
                call.Finished = true;
                abandoned = call.State == HostCallState.Abandoned;
                if (!abandoned)
                {
                    call.State = HostCallState.Finished;
                    if (call.Detached)
                        Volatile.Write(ref _finishedDetached, _finishedDetached + 1);
                }
                Monitor.PulseAll(_lock);
            }

            RunDestroys(inputsDue);
            if (abandoned)
                RunDestroys(DropAbandoned(call));

            call.Done.TrySetResult(call);
            call.Wake?.Bump();
        }

        private static void DestroyTemporaryModules(HostCall call)
        {
            try
            {
                call.DestroyTemporaryModules();
            }
            catch (Exception ex)
            {
                Utils.LogError($"[BrovVulk] a parked host call could not destroy its temporary modules: {ex.Message}");
            }
        }

        // Can run under the scheduler lock, so it only marks and queues the call.
        internal void AbandonHostCall(HostCall call)
        {
            lock (_lock)
            {
                switch (call.State)
                {
                    case HostCallState.Queued:
                    case HostCallState.Running:
                        call.State = HostCallState.Abandoned;
                        break;
                    case HostCallState.Armed:
                    case HostCallState.Finished:
                        if (call.State == HostCallState.Finished && call.Detached)
                            Volatile.Write(ref _finishedDetached, _finishedDetached - 1);
                        call.State = HostCallState.Abandoned;
                        EnqueueLocked(call, startThread: false);
                        break;
                    default:
                        return;
                }

                if (call.Detached)
                    _detached.Remove(call);
            }

            Stats.Abandon();
        }

        // The guest thread could not be parked, so the call never runs.
        private void ReleaseArmed(HostCall call)
        {
            lock (_lock)
            {
                if (call.State != HostCallState.Armed)
                    return;

                call.State = HostCallState.Abandoned;
            }

            Utils.LogError("[BrovVulk] a parked host call could not park its thread.");
            RunDestroys(DropAbandoned(call));
        }

        // The results go before the pins, so due destroys still run child before parent.
        private List<DeferredDestroy> DropAbandoned(HostCall call)
        {
            DestroyTemporaryModules(call);
            if (call.Finished)
            {
                try
                {
                    call.DestroyResults();
                }
                catch (Exception ex)
                {
                    Utils.LogError($"[BrovVulk] an abandoned host call could not destroy its results: {ex.Message}");
                }
            }

            GenArena arena = call.Arena;
            call.Arena = null;
            arena?.FreeCallAllocs();
            lock (_lock)
            {
                if (arena != null)
                    ReturnArenaLocked(arena, call.Detached);
                return UnpinHostCall(call);
            }
        }

        private List<DeferredDestroy> UnpinHostCall(HostCall call)
        {
            List<DeferredDestroy> due = Unpin(call);
            call.Pins.Clear();
            Monitor.PulseAll(_lock);
            return due;
        }

        // The re-run of the parked syscall, under BrovVulkDevice.Lock.
        internal int TakeHostCall(HostCall call, GenState st, GenBuf w, IGuestMemory inst)
        {
            lock (_lock)
            {
                if (call.State != HostCallState.Finished)
                    return BrovVulkConstants.VK_ERROR_INITIALIZATION_FAILED;
                call.State = HostCallState.Taken;
            }

            try
            {
                if (st.IdOf(call.Device, "VkDevice") != call.DeviceId)
                {
                    call.DestroyResults();
                    return BrovVulkConstants.VK_ERROR_DEVICE_LOST;
                }

                if (call.Result >= 0 && !st.HasHostIds(call.ResultCount))
                {
                    call.DestroyResults();
                    return BrovVulkConstants.VK_ERROR_OUT_OF_HOST_MEMORY;
                }

                st.RestoreHostCallContext(call);
                return call.Finish(w, st, inst);
            }
            finally
            {
                List<DeferredDestroy> due;
                lock (_lock)
                    due = UnpinHostCall(call);
                RunDestroys(due);
                Stats.HostTake();
            }
        }

        internal static void ReportStats() => Stats.Report();

        internal static void NoteProbe(uint hits, uint misses) => Stats.Probe(hits, misses);

        internal static void NotePendingBind() => Stats.PendingBind();

        internal static void NoteSkippedDraw() => Stats.SkippedDraw();

        internal static void NoteDetachedFull() => Stats.Fallback(FallbackReason.DetachedFull);

        internal bool IsPinned(IntPtr handle, string type)
        {
            if (Volatile.Read(ref _pinnedHandles) == 0)
                return false;
            lock (_lock)
                return _pins.ContainsKey((handle, type));
        }

        internal void EndCalls()
        {
            long limit = Environment.TickCount64 + 2 * ChunkMilliseconds;
            List<HostCall> orphans = null;
            lock (_lock)
            {
                _closed = true;
                foreach (HostCall queued in _hostQueue)
                {
                    if (queued.State == HostCallState.Queued)
                        queued.State = HostCallState.Abandoned;
                }
                foreach (HostCall queued in _detachedQueue)
                {
                    if (queued.State == HostCallState.Queued)
                        queued.State = HostCallState.Abandoned;
                }

                if (_hostThreads == 0 && _hostQueue.Count + _detachedQueue.Count != 0)
                {
                    orphans = new List<HostCall>(_hostQueue);
                    orphans.AddRange(_detachedQueue);
                    _hostQueue.Clear();
                    _detachedQueue.Clear();
                }

                // Nothing applies a detached call after this, so a finished one goes now and a running one when it ends.
                foreach (HostCall detached in _detached)
                {
                    if (detached.State == HostCallState.Finished)
                        (orphans ??= new List<HostCall>()).Add(detached);
                    if (detached.State == HostCallState.Finished || detached.State == HostCallState.Running)
                        detached.State = HostCallState.Abandoned;
                }

                _detached.Clear();
                Volatile.Write(ref _finishedDetached, 0);
            }

            if (orphans != null)
            {
                foreach (HostCall orphan in orphans)
                    RunDestroys(DropAbandoned(orphan));
            }

            lock (_lock)
            {
                Monitor.PulseAll(_lock);
                while (HasRunningCall())
                {
                    long left = limit - Environment.TickCount64;
                    if (left <= 0)
                    {
                        Utils.LogError("[BrovVulk] a parked call did not end before dispose; its host objects stay alive.");
                        return;
                    }

                    Monitor.Wait(_lock, (int)left);
                }
            }
        }

        private bool HasRunningCall()
        {
            foreach (WaitThread thread in _threads)
            {
                if (thread.Running)
                    return true;
            }

            return _hostQueue.Count != 0 || _detachedQueue.Count != 0 || _hostIdle != _hostThreads;
        }

        private enum FallbackReason
        {
            Off,
            NoPark,
            TooMany,
            Chain,
            NoThread,
            InUse,
            HostCallsOff,
            HostNoPark,
            NoArena,
            Closed,
            DetachedFull,
        }

        private static class Stats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVVULK_WAIT_STATS", "BrovVulk wait stats:", Describe);

            private static readonly long[] Fallbacks = new long[Enum.GetValues<FallbackReason>().Length];
            private static long _parks;
            private static long _rearms;
            private static long _consumes;
            private static long _defers;
            private static long _hostParks;
            private static long _hostTakes;
            private static long _abandons;
            private static long _detaches;
            private static long _applies;
            private static long _detachedWaits;
            private static long _probeHits;
            private static long _probeMisses;
            private static long _pendingBinds;
            private static long _skippedDraws;

            internal static void Park() => Count(ref _parks);

            internal static void HostPark() => Count(ref _hostParks);

            internal static void HostTake() => Count(ref _hostTakes);

            // An abandon runs outside BrovVulkDevice.Lock, which guards the other counters.
            internal static void Abandon()
            {
                if (Log.Enabled)
                    Interlocked.Increment(ref _abandons);
            }

            internal static void Rearm() => Count(ref _rearms);

            internal static void Detach() => Count(ref _detaches);

            internal static void Apply() => Count(ref _applies);

            internal static void DetachedWait() => Count(ref _detachedWaits);

            internal static void PendingBind() => Count(ref _pendingBinds);

            internal static void SkippedDraw() => Count(ref _skippedDraws);

            internal static void Probe(uint hits, uint misses)
            {
                if (!Log.Enabled)
                    return;

                _probeHits += hits;
                _probeMisses += misses;
                Log.Tick();
            }

            internal static void Consume() => Count(ref _consumes);

            internal static void Defer() => Count(ref _defers);

            internal static void Fallback(FallbackReason reason) => Count(ref Fallbacks[(int)reason]);

            internal static void Report()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            private static void Count(ref long counter)
            {
                if (!Log.Enabled)
                    return;

                counter++;
                Log.Tick();
            }

            private static void Describe(StringBuilder sb)
            {
                sb.Append(" waits: parks=").Append(_parks).Append(" rearms=").Append(_rearms).Append(" consumes=").Append(_consumes)
                  .Append(" | host calls: parks=").Append(_hostParks).Append(" takes=").Append(_hostTakes)
                  .Append(" abandons=").Append(Volatile.Read(ref _abandons))
                  .Append(" | detached: starts=").Append(_detaches).Append(" applies=").Append(_applies).Append(" waits=").Append(_detachedWaits)
                  .Append(" probeHits=").Append(_probeHits).Append(" probeMisses=").Append(_probeMisses)
                  .Append(" pendingBinds=").Append(_pendingBinds).Append(" skippedDraws=").Append(_skippedDraws).Append(" | deferredDestroys=").Append(_defers).Append(" | not parked:");
                for (int i = 0; i < Fallbacks.Length; i++)
                    sb.Append(' ').Append((FallbackReason)i).Append('=').Append(Fallbacks[i]);
            }
        }
    }
}
