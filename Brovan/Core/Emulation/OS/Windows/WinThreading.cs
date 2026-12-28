using System.Buffers.Binary;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Emulation.OS.Windows.WinSysHelper;

namespace Brovan.Core.Emulation.OS.Windows
{
    public sealed class WinPendingUserApc
    {
        public const uint SpecialUserApc = 0x1;
        public const uint CallbackDataContext = 0x10000;

        public uint Flags;
        public ulong ApcRoutine;
        public ulong ApcArgument1;
        public ulong ApcArgument2;
        public ulong ApcArgument3;

        public bool IsSpecial => (Flags & SpecialUserApc) != 0;
        public bool WantsContext => (Flags & CallbackDataContext) != 0;
    }

    // Abandon can run under the scheduler lock, so it only marks what it holds.
    internal interface IAbandonableWork
    {
        void Abandon();
    }

    internal enum WindowsWaitKind : byte
    {
        None,
        Timeout,
        Objects,
        MessageObjects,
        Alert,
        IoCompletion,
        WorkerFactory,
        IoRequest,
        Retry,
        HostWorkRetry,
        WaitMessage,
        GetMessage,
        SendReply,
    }

    internal static class WindowsWaitKinds
    {
        internal static bool HoldsObjects(this WindowsWaitKind Kind) => Kind is WindowsWaitKind.Objects or WindowsWaitKind.MessageObjects;

        // Only a signal of its objects, NtAlertThreadByThreadId, an APC or the deadline ends one of these.
        internal static bool CanBeFiled(this WindowsWaitKind Kind) => Kind is WindowsWaitKind.Objects or WindowsWaitKind.Alert or WindowsWaitKind.Timeout;

        internal static bool IsRetry(this WindowsWaitKind Kind) => Kind is WindowsWaitKind.Retry or WindowsWaitKind.HostWorkRetry;

        internal static bool TakesCompletions(this WindowsWaitKind Kind) => Kind is WindowsWaitKind.WorkerFactory or WindowsWaitKind.IoCompletion;

        // NT: an object or alert wait that reaches its deadline returns STATUS_TIMEOUT, and a park on a deadline alone
        // returns success.
        internal static bool EndsWithTimeoutStatus(this WindowsWaitKind Kind) => Kind.HoldsObjects() || Kind == WindowsWaitKind.Alert;

        // Message and send-reply waits read win32k state, and an I/O request's timeout finishes the request.
        internal static bool NeedsKernelLock(this WindowsWaitKind Kind)
            => Kind is WindowsWaitKind.WaitMessage or WindowsWaitKind.GetMessage or WindowsWaitKind.MessageObjects
                or WindowsWaitKind.SendReply or WindowsWaitKind.IoRequest;
    }

    public sealed class WindowsThreadState
    {
        private static long _lastCreationSequence;

        // Names this thread among all threads that the process creates, also after its thread ID is used again. Never zero.
        internal ulong CreationSequence { get; } = (ulong)System.Threading.Interlocked.Increment(ref _lastCreationSequence);

        public ulong Teb { get; set; }

        // The 64-bit TEB a WOW64 thread also owns. SysWOW64 modules reach it through WowTebOffset and use x64 offsets in it.
        public ulong NativeTeb { get; set; }

        // NT enters LdrInitializeThunk when the thread first runs (PspInitializeThunkContext).
        public bool LoaderThunkPending { get; set; }

        // Set before the request that can make the thread a shared mutex owner, so its end reaches the home.
        public bool UsesSharedObjects { get; set; }

        internal ThreadTicket StarterTicket { get; set; }

        public WinToken ImpersonationToken { get; set; }
        public ulong ExceptionFunc { get; set; }

        internal GuestFault Fault { get; set; }
        public bool ApcAlertable { get; set; }
        public List<WinPendingUserApc> PendingUserApcs { get; set; } = new();
        public ulong ApcFunc { get; set; }
        public bool DispatchException { get; set; }

        // NT holds a written context in the trap frame until the thread runs.
        public bool EFlagsFromContext { get; set; }
        public bool DebugRegistersFromContext { get; set; }

        // WOW64 reads a CPU area context back as written until the thread runs.
        public ulong? Wow64EFlags { get; set; }
        public bool Wow64DebugRegistersHeld { get; set; }

        // Kept after the thread runs so the next write can reuse it.
        public ulong[]? Wow64DebugRegisters { get; set; }

        public void ReleaseHeldContext()
        {
            EFlagsFromContext = false;
            DebugRegistersFromContext = false;
            Wow64EFlags = null;
            Wow64DebugRegistersHeld = false;
        }

        public ulong Win32ThreadInfo { get; set; }

        internal uint IoPriority = NtSetInformationThread.IoPriorityNormal;
        internal uint PagePriority = NtSetInformationThread.PagePriorityNormal;
        internal uint ThrottledControls;
        internal uint ThrottledState;

        // Null until a hook of this thread is set.
        internal Win32k.WindowHookChains Hooks;
        internal Win32k.WindowHookCall RunningHook;
        internal bool FetchesClientProcedures;
        internal Win32k.Win32kMessage? ApprovedInput;
        public ExceptionInformation ExceptionInformation { get; set; }
        public WinWorkerFactory WorkerFactory { get; set; }
        public ulong WorkerFactoryMiniPackets { get; set; }
        public ulong WorkerFactoryPacketsReturned { get; set; }
        public uint WorkerFactoryMaxPackets { get; set; }
        public List<WinIoCompletionEntry> WorkerFactoryReservedEntries { get; set; } = new();
        public WinIoCompletion IoCompletion { get; set; }
        public ulong IoCompletionKeyContextPtr { get; set; }
        public ulong IoCompletionApcContextPtr { get; set; }
        public ulong IoCompletionIoStatusBlockPtr { get; set; }

        // NtRemoveIoCompletionEx writes FILE_IO_COMPLETION_INFORMATION records here instead of the three pointers above.
        public ulong IoCompletionInformationPtr { get; set; }
        public ulong IoCompletionEntriesRemovedPtr { get; set; }
        public uint IoCompletionMaxEntries { get; set; }
        public List<WinIoCompletionEntry> IoCompletionReservedEntries { get; set; } = new();

        // KTHREAD.Queue. A thread bound to a port takes its packets before it checks for a user APC.
        public WinIoCompletion BoundIoCompletion { get; set; }

        internal ParkedIoRequest IoRequest { get; set; }

        // HostWork outlives the wait. The re-run consumes it.
        internal Task HostWork { get; set; }

        // Work the re-run never took. Its owner, the task's AsyncState, lets go of what it holds.
        internal void DropHostWork()
        {
            Task Work = HostWork;
            HostWork = null;
            if (Work?.AsyncState is IAbandonableWork Owner)
                Owner.Abandon();
        }

        internal bool KeepsIoEvent { get; private set; }
        private WinEvent KeptIoEvent;
        private ulong KeptIoEventHandle;
        private ulong KeptIoEventRip;
        private uint KeptIoEventSyscall;
        private ulong KeptIoEventStack;

        internal void KeepIoEvent(bool Taken, WinEvent Event, ulong Handle, ulong Rip, uint Syscall, ulong StackPointer)
        {
            DropIoEvent();
            KeepsIoEvent = Taken;
            KeptIoEvent = Taken ? Event : null;
            KeptIoEvent?.MarkKept();
            KeptIoEventHandle = Taken ? Handle : 0;
            KeptIoEventRip = Rip;
            KeptIoEventSyscall = Syscall;
            KeptIoEventStack = StackPointer;
        }

        // Every call through one ntdll stub has the same RIP and number, so the stack pointer tells the calls apart.
        internal bool KeepsIoEventOf(ulong Rip, uint Syscall, ulong StackPointer) =>
            KeepsIoEvent && KeptIoEventRip == Rip && KeptIoEventSyscall == Syscall && KeptIoEventStack == StackPointer;

        // The first syscall entry after the park is the run of the parked call, or the thread left that call.
        internal bool TryTakeIoEvent(ulong Rip, uint Syscall, ulong StackPointer, out WinEvent Event, out ulong Handle)
        {
            bool Taken = KeepsIoEventOf(Rip, Syscall, StackPointer);
            Event = Taken ? KeptIoEvent : null;
            Handle = Taken ? KeptIoEventHandle : 0;
            if (Taken)
                KeptIoEvent = null;
            DropIoEvent();
            return Taken;
        }

        internal bool TryMoveIoEvent(ulong StackPointer)
        {
            if (!WaitKind.IsRetry() || !KeepsIoEventOf(WaitResumeRIP, RetrySyscallNumber, RetrySyscallStack))
                return false;

            KeptIoEventStack = StackPointer;
            RetrySyscallStack = StackPointer;
            return true;
        }

        internal void DropIoEvent()
        {
            KeptIoEvent?.ReleaseKept();
            KeepsIoEvent = false;
            KeptIoEvent = null;
            KeptIoEventHandle = 0;
        }

        // Kept across the retries of one syscall, which NT sees as one wait.
        internal WinPendingIo? SyncIo { get; set; }
        internal bool SyncIoCancelled { get; set; }
        internal bool SyncIoBetweenRetries { get; set; }
        internal bool SyncIoRerun { get; set; }
        internal ulong SyncIoRip { get; set; }
        internal uint SyncIoSyscall { get; set; }

        internal void ResetSyncIo()
        {
            SyncIo = null;
            SyncIoCancelled = false;
            SyncIoBetweenRetries = false;
        }

        // A thread between two runs of a retried call is still in that call, and a retry park is never alertable.
        internal bool InNonAlertableWait(EmulatedThread Thread) => (Thread.WaitActive && !WaitAlertable) || SyncIoBetweenRetries;

        public ulong WaitResumeRIP { get; set; }
        public ulong WaitReturnRIP { get; set; }
        public bool WaitAlertable { get; set; }
        public bool WaitCompleted { get; set; }
        public NTSTATUS WaitStatus { get; set; }
        internal WindowsWaitKind WaitKind { get; private set; }

        // NT: a wait holds the objects its handles named at entry.
        internal WaitEntry[] WaitObjects = Array.Empty<WaitEntry>();
        internal int WaitObjectCount;
        private bool HoldsWaitObjects;

        internal uint WaitCallNumber { get; set; }
        internal ReadOnlySpan<WaitEntry> ParkedObjects => IoRequest is SharedWait { Watched: not null } Wait
            ? Wait.Objects : WaitObjects.AsSpan(0, WaitObjectCount);
        public long WaitCheckedEpoch = -1;
        public long WaitCheckedGeneration = -1;
        internal bool WaitCheckedFileable;

        // FiledSlots[i] is this thread's index in FiledObjects[i].FiledWaiters.
        internal WaitableHandleObject[] FiledObjects = Array.Empty<WaitableHandleObject>();
        internal int FiledCount;
        internal long FiledGeneration;
        internal int[] FiledSlots;
        internal int FiledDeadlineIndex = -1;
        internal bool WaitFiled;

        internal ThreadEndObject EndObject;

        internal void AddWaitObject(IHandleObject Object, WaitableHandleObject Waitable)
        {
            if (WaitObjectCount == WaitObjects.Length)
                Array.Resize(ref WaitObjects, Math.Max(4, WaitObjectCount * 2));

            WaitObjects[WaitObjectCount++] = new WaitEntry { Object = Object, Waitable = Waitable };
        }

        // The arrays can grow while another thread reads them.
        internal bool NamesWaitObject(WaitableHandleObject Object)
        {
            if (IoRequest is SharedWait { Watched: not null } Wait)
            {
                foreach (WaitEntry Entry in Wait.Objects)
                {
                    if (ReferenceEquals(Entry.Waitable, Object))
                        return true;
                }
            }

            WaitEntry[] Entries = WaitObjects;
            int Count = Math.Min(WaitObjectCount, Entries.Length);
            for (int Index = 0; Index < Count; Index++)
            {
                if (ReferenceEquals(Entries[Index].Waitable, Object))
                    return true;
            }

            return false;
        }

        // The objects of one process share the state lock, so one take covers the check and the marks. A mutex and a semaphore get
        // no mark, because SharedPublication looks for their waits (BinaryEmulator.IsNamedByWait).
        internal bool TryMarkWaitObjectsUsedLocally(int Shared = 0, bool KeepsLocal = false)
        {
            WaitableHandleObject First = null;
            for (int Index = 0; Index < WaitObjectCount && First == null; Index++)
                First = WaitObjects[Index].Waitable;

            using RankedLock.Scope StateScope = First != null ? First.EnterStateScope() : default;
            if (SharedObjectClient.CountShared(this) != Shared)
                return false;

            for (int Index = 0; Index < WaitObjectCount; Index++)
            {
                if (WaitObjects[Index].Waitable is WinMutex { IsMoved: true })
                    return false;
            }

            for (int Index = 0; Index < WaitObjectCount; Index++)
            {
                switch (WaitObjects[Index].Waitable)
                {
                    case WinEvent Event when !Event.IsShared && !Event.TryMarkUsedLocally():
                    case WinMutex Mutex when KeepsLocal && Mutex is not WinSharedMutex && !Mutex.TryKeepLocal():
                    case WinSemaphore Semaphore when KeepsLocal && !Semaphore.IsShared && !Semaphore.TryKeepLocal():
                        return false;
                }
            }

            return true;
        }

        internal void StartWait(WindowsWaitKind Kind)
        {
            if (!Kind.HoldsObjects())
                ClearWaitObjects();
            else if (!HoldsWaitObjects)
                HoldWaitObjects();
            ObjectsNeedKernelLock = Kind == WindowsWaitKind.Objects && HasObjectCheckedUnderKernelLock();
            WaitKind = Kind;
        }

        internal bool TakesQueuePort => WaitKind is WindowsWaitKind.WaitMessage or WindowsWaitKind.GetMessage or WindowsWaitKind.MessageObjects
            || (WaitKind == WindowsWaitKind.IoRequest && IoRequest is SharedWait { WakeMask: not null });

        internal bool ObjectsNeedKernelLock { get; private set; }

        internal bool WaitNeedsKernelLock => WaitKind.NeedsKernelLock() || ObjectsNeedKernelLock;

        // An object with no wait object, a port or worker factory whose packets can target one, or an object the home decides.
        internal bool HasObjectCheckedUnderKernelLock()
        {
            for (int i = 0; i < WaitObjectCount; i++)
            {
                if (WaitObjects[i].Waitable is null or WinIoCompletion or WinWorkerFactory or WinSharedMutex or WinEvent { IsShared: true }
                    or WinSemaphore { IsShared: true })
                    return true;
            }

            return false;
        }

        // Data that outlives a wait stays with its owner: HostWork, the sync I/O and pipe retry state,
        // AlertByThreadIdPending and PendingSends.
        internal void EndWait()
        {
            switch (WaitKind)
            {
                case WindowsWaitKind.WorkerFactory:
                    WorkerFactory = null;
                    WorkerFactoryMiniPackets = 0;
                    WorkerFactoryPacketsReturned = 0;
                    WorkerFactoryMaxPackets = 0;
                    WorkerFactoryReservedEntries?.Clear();
                    break;

                case WindowsWaitKind.IoCompletion:
                    ResetIoCompletionWait();
                    break;

                case WindowsWaitKind.IoRequest:
                    if (IoRequest is SharedWait Shared)
                    {
                        Shared.UndoLocal();
                        Shared.EndHolds();
                    }
                    IoRequest = null;
                    break;

                case WindowsWaitKind.Retry:
                case WindowsWaitKind.HostWorkRetry:
                case WindowsWaitKind.GetMessage:
                    RetrySyscallNumber = 0;
                    break;

                case WindowsWaitKind.MessageObjects:
                    MsgWaitMask = 0;
                    break;

                case WindowsWaitKind.Alert:
                    AlertByThreadIdAddress = 0;
                    break;
            }

            ClearWaitObjects();
            WaitKind = WindowsWaitKind.None;
            ObjectsNeedKernelLock = false;
            WaitResumeRIP = 0;
            WaitReturnRIP = 0;
            WaitAlertable = false;
            ApcAlertable = false;
            WaitCallNumber = 0;
        }

        // Called by the scan. Each change goes to a kind that needs no more than the scheduler lock.
        internal void ChangeKindInScan(WindowsWaitKind To)
        {
            bool Allowed = To == WindowsWaitKind.Retry
                ? WaitKind is WindowsWaitKind.SendReply or WindowsWaitKind.GetMessage or WindowsWaitKind.MessageObjects
                : To == WindowsWaitKind.None && WaitKind is WindowsWaitKind.WaitMessage or WindowsWaitKind.GetMessage;
            if (!Allowed && RankedLock.OrderChecked)
                Environment.FailFast($"[WaitKind] A scan changed a {WaitKind} wait into {To}.");

            WaitKind = To;
        }

        private void HoldWaitObjects()
        {
            HoldsWaitObjects = true;
            for (int Index = 0; Index < WaitObjectCount; Index++)
                WaitObjects[Index].Waitable?.HoldAtHost();
        }

        internal void ClearWaitObjects()
        {
            if (HoldsWaitObjects)
            {
                HoldsWaitObjects = false;
                for (int Index = 0; Index < WaitObjectCount; Index++)
                    WaitObjects[Index].Waitable?.EndHoldAtHost();
            }

            Array.Clear(WaitObjects, 0, WaitObjectCount);
            WaitObjectCount = 0;
        }
        // The thread's word has the bit while guest ring 0 can set it.
        public unsafe bool AlertByThreadIdPending
        {
            get => GuestWord != null ? (System.Threading.Volatile.Read(ref *GuestWord) & GuestThreadWord.Alert) != 0 : _alertPending;
            set
            {
                if (GuestWord == null)
                    _alertPending = value;
                else if (value)
                    System.Threading.Interlocked.Or(ref *GuestWord, GuestThreadWord.Alert);
                else
                    System.Threading.Interlocked.And(ref *GuestWord, ~GuestThreadWord.Alert);
            }
        }
        private bool _alertPending;

        private unsafe long* GuestWord;

        internal unsafe void KeepAlertIn(long* Word)
        {
            bool Pending = AlertByThreadIdPending;
            GuestWord = Word;
            AlertByThreadIdPending = Pending;
        }

        public ulong AlertByThreadIdAddress { get; set; }
        public uint MsgWaitMask { get; set; }
        public long MsgWaitTimeout { get; set; } = -1;
        internal WinIoCompletion QueuePort;
        internal ulong QueuePortHandle;
        internal ulong[] CoreMessagingWindows;
        public ulong ClientThreadInfo { get; set; }
        public ulong ClientFocusInfo { get; set; }

        // Innermost last. The rerun of a send finds its record by callback depth.
        internal List<WinSentMessageReply> PendingSends { get; set; }
        internal WinSentMessageReply InnermostSend => PendingSends is { Count: > 0 } Sends && !Sends[^1].Abandoned ? Sends[^1] : null;

        // Innermost last.
        internal List<Win32k.Win32kRoutine> Routines;
        internal Win32k.MenuLoop MenuLoop;
        internal Win32k.ScrollBarTrack ScrollTrack;

        // NT: QF_FMENUSTATUS and QF_FF10STATUS. The key that goes up now is the only one that went down.
        internal bool AltAlone;
        internal bool F10Down;

        // While an ANSI procedure answers WM_GETTEXT for a Unicode reader, and while a text is read only to count it.
        internal bool TextRoomDoubled;
        internal bool CountsText;
        internal long LastQueueRead;
        internal Win32k.QueueLook QueueLook;
        internal bool QuitPosted;
        internal ulong QuitArrival;
        internal uint QuitExitCode;
        public uint RetrySyscallNumber { get; set; }
        internal ulong RetrySyscallStack { get; set; }
        public ulong PipeWaitHandle { get; set; }
        public long PipeWaitDeadline { get; set; } = -1;
        internal int PipeWaitSlice;

        // The launch whose admission found the session lock held, by its process parameters, and the host tick of its first miss.
        internal ulong BusyLaunchParameters;
        internal long BusyLaunchSince;
        public ulong GetMessageMessagePtr { get; set; }
        public ulong GetMessageHwndFilter { get; set; }
        public uint GetMessageMinMessage { get; set; }
        public uint GetMessageMaxMessage { get; set; }

        // GetMessagePos and GetMessageTime report these.
        public int LastMessageX { get; set; }
        public int LastMessageY { get; set; }
        public uint LastMessageTime { get; set; }
        internal ulong MessageExtraInfo { get; set; }
        internal char PacketCharacter { get; set; }

        public Stack<WinUserCallbackFrame> UserCallbackFrames { get; set; } = new();

        // Increment over the process class. 16 or -16 pins it to the class edge.
        public int PriorityIncrement { get; set; }
        public int PrioritySaturation { get; set; }

        // An absolute base priority that overrides the class rules (KeSetActualBasePriorityThread). 0 means none.
        public int ActualBasePriority { get; set; }

        internal MmThreadClient MmcssRegistration { get; set; }

        public bool HiddenFromDebugger { get; set; }
        public string Description { get; set; }
        public long CreateTime { get; set; }
        public long ExitTime { get; set; }
        public byte IdealProcessor { get; set; }

        public void ResetIoCompletionWait()
        {
            IoCompletion = null;
            IoCompletionKeyContextPtr = 0;
            IoCompletionApcContextPtr = 0;
            IoCompletionIoStatusBlockPtr = 0;
            IoCompletionInformationPtr = 0;
            IoCompletionEntriesRemovedPtr = 0;
            IoCompletionMaxEntries = 0;
            IoCompletionReservedEntries.Clear();
        }
    }

    public sealed class WinUserCallbackFrame
    {
        public ulong SavedRsp;
        public ulong SavedReturnAddress;
        public ulong SyscallRetryRip;

        public ulong SavedSyscallNumber;
        public ulong SavedArg0;
        public ulong SavedArg1;
        public ulong SavedArg2;
        public ulong SavedArg3;

        public ulong[] SavedRegisters64;

        // WOW64 restores the whole x86 context and the exception list after a callback.
        public ulong[] SavedRegisters32;
        public uint SavedExceptionList;

        public WinCallbackContinuation Continuation;
        public ulong? DeferredSyscallResult;

        internal WinSentMessageReply ReceivedSend;

        internal Win32k.Win32kRoutine Routine;

        // The DPI awareness context of the thread, when the window procedure runs in another one.
        internal uint? DpiContext;

        // Guest memory with the converted text of the message.
        internal ulong TextBuffer;
    }

    internal class WinSentMessageReply
    {
        // Null for a send of another guest process.
        internal readonly EmulatedThread Sender;
        internal readonly int Depth;
        internal readonly ulong Hwnd;
        internal readonly uint Message;
        internal readonly bool Ansi;
        internal ulong Result;
        internal bool Replied;
        internal bool ReceiverDied;

        // The message did not go to the other process, or its output did not come back.
        internal bool Refused { get; private set; }
        internal ulong TimeoutParameters;
        internal uint Flags;
        internal uint Timeout;
        internal long Deadline = -1;

        // The sender went on after its time limit while the procedure still runs. First in PendingSends.
        internal bool Abandoned;

        // What the sending syscall needs again when it runs with the result.
        internal object Context;

        // The structure behind lParam. It lies in the callback frame of the receiver while the procedure runs.
        internal byte[] Data;
        internal ulong DataAddress;

        internal WinSentMessageReply(EmulatedThread Sender, int Depth, ulong Hwnd, uint Message, bool Ansi)
        {
            this.Sender = Sender;
            this.Depth = Depth;
            this.Hwnd = Hwnd;
            this.Message = Message;
            this.Ansi = Ansi;
        }

        // False when nothing is left to send. The procedure then does not run.
        internal virtual bool TryPrepare(BinaryEmulator Emulator) => true;

        // The text of a box item needs memory in this process when the sender is another one. False when there is none.
        internal virtual bool TryMakeRoom(BinaryEmulator Emulator, uint Characters, ref ulong LParam) => true;

        // A terminated sender keeps its stack until this runs.
        internal void EndDelivery(BinaryEmulator Emulator, ulong Value, bool ReceiverDied = false)
        {
            if (Replied)
                return;

            if (DataAddress != 0)
                Emulator.ReadMemory(DataAddress, Data);

            this.ReceiverDied = ReceiverDied;
            Result = Value;
            Replied = true;
            Answer(Emulator);
        }

        internal void Refuse(BinaryEmulator Emulator)
        {
            Refused = !Replied;
            EndDelivery(Emulator, 0);
        }

        protected virtual void Answer(BinaryEmulator Emulator)
        {
            if (Abandoned)
                WinEmulatedThread.GetState(Sender).PendingSends.Remove(this);
            else
                Emulator.WakeSignal.Bump();
            if (Sender.State == EmulatedThreadState.Terminated)
                Emulator.WinHelper.ReleaseThreadStack(Sender);
        }
    }

    // Runs when the callback returns, on the caller's stack. True when it entered another callback.
    public abstract class WinCallbackContinuation
    {
        // The sender of a received message gets its answer from the continuation, not from the end of this callback.
        internal virtual bool AnswersSender => false;

        internal abstract bool Resume(BinaryEmulator Emulator, ref ulong Value);
    }

    public sealed class WinScrollChildMoves : WinCallbackContinuation
    {
        public readonly List<ulong> Children = new();
        public int Next;
        public int Result;
        public ulong UpdateAddress;
        public GdiClipRect UpdateRect;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (Win32k.Win32kHelper.SendScrollChildMoves(Emulator, this))
                return true;

            Value = Win32k.Win32kHelper.FinishScrollWindow(Emulator, UpdateAddress, UpdateRect, Result);
            return false;
        }
    }

    public sealed class WinSendMessageCallback : WinCallbackContinuation
    {
        public ulong Hwnd;
        public uint Message;
        public ulong Callback;
        public ulong Data;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            return Win32k.Win32kHelper.InvokeWindowProc(Emulator, Hwnd, Callback, Message, Data, Value, DeferredSyscallResult: 1, Sender: Win32k.TextKind.None,
                Caller: Win32k.Win32kHelper.WindowProcCaller.Dispatch);
        }
    }

    // NT: SMF_CB_REQUEST. The sender goes on, and the answer comes back to it as a send that runs its callback (SMF_CB_REPLY).
    internal sealed class WinCallbackSend : WinSentMessageReply
    {
        internal readonly ulong Callback;
        internal readonly ulong CallbackData;

        internal WinCallbackSend(EmulatedThread Sender, ulong Hwnd, uint Message, bool Ansi, ulong Callback, ulong CallbackData)
            : base(Sender, 0, Hwnd, Message, Ansi)
        {
            this.Callback = Callback;
            this.CallbackData = CallbackData;
        }

        protected override void Answer(BinaryEmulator Emulator)
        {
            if (Sender.State != EmulatedThreadState.Terminated)
                Win32k.Win32kHelper.QueueSendCallback(Emulator, this);
        }
    }

    internal sealed class WinSendMessageTimeout : WinCallbackContinuation
    {
        private readonly ulong Parameters;

        internal WinSendMessageTimeout(ulong Parameters)
        {
            this.Parameters = Parameters;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Win32k.Win32kHelper.WriteTimedSendResult(Emulator, Parameters, true, Value);
            return false;
        }
    }

    internal sealed class WinPostedMessageRead : WinCallbackContinuation
    {
        private readonly ulong MessagePtr;
        private readonly Win32k.Win32kMessage Message;
        private readonly WindowsThreadState Reader;
        private readonly uint? PeekFlags;

        internal WinPostedMessageRead(ulong MessagePtr, in Win32k.Win32kMessage Message, WindowsThreadState Reader, uint? PeekFlags)
        {
            this.MessagePtr = MessagePtr;
            this.Message = Message;
            this.Reader = Reader;
            this.PeekFlags = PeekFlags;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (!Win32k.Win32kHelper.GiveMessage(Emulator, MessagePtr, Message, Reader, PeekFlags, out bool HookEntered))
                Brovan.Core.Helpers.Utils.LogError($"[-] win32k: the message buffer at 0x{MessagePtr:X} could not take its message after the window procedure ran.");
            return HookEntered;
        }
    }

    // NT: xxxScanSysQueue.
    internal sealed class WinHookedInput : WinCallbackContinuation
    {
        private readonly Win32k.Win32kMessage Input;
        private readonly bool Removed;
        private readonly Win32k.WindowHookFrame Frame;
        private bool Answered;
        private bool Refused;

        internal WinHookedInput(in Win32k.Win32kMessage Input, bool Removed, ulong RetryRip)
        {
            this.Input = Input;
            this.Removed = Removed;
            Frame = new Win32k.WindowHookFrame(SyscallRetryRip: RetryRip);
        }

        internal bool Begin(BinaryEmulator Emulator)
        {
            Win32k.Win32kHelper.HoldInput(Emulator, Input);
            if (Emulator.WinHelper.Hooks.Call(Win32k.Win32kHelper.MakeInputEvent(Emulator, Input, Removed, Skipped: false), this, Frame))
                return true;

            if (Removed)
                Win32k.Win32kHelper.TakeInput(Emulator, Input, Remove: true);

            return false;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (!Answered)
            {
                Answered = true;
                Refused = Value != 0;
                bool Leaves = Refused || Removed;
                bool Queued = Win32k.Win32kHelper.TakeInput(Emulator, Input, Leaves);

                // NT: input that a mouse hook has read itself is gone for this read.
                if (!Refused && !Queued && Win32k.Win32kHelper.StaysQueuedForHook(Input))
                    return false;

                if (Leaves && Emulator.WinHelper.Hooks.Call(Win32k.Win32kHelper.MakeInputEvent(Emulator, Input, Removed, Skipped: true), this, Frame))
                    return true;
            }

            if (Refused)
                return false;

            if (Removed && Win32k.MouseActivation.Applies(Emulator, Input) && new Win32k.MouseActivation(Input, Frame.SyscallRetryRip).Begin(Emulator))
                return true;

            WinEmulatedThread.GetState(Emulator.CurrentThread).ApprovedInput = Input;
            return false;
        }
    }

    internal sealed class WinHookedRead : WinCallbackContinuation
    {
        private readonly ulong MessagePtr;
        private readonly Win32k.WindowHookEvent Event;
        private readonly bool Waits;

        internal WinHookedRead(ulong MessagePtr, Win32k.WindowHookEvent Event, bool Waits)
        {
            this.MessagePtr = MessagePtr;
            this.Event = Event;
            this.Waits = Waits;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (!Emulator.WriteMemory(MessagePtr, Event.Data))
            {
                Emulator.SetLastWinError(Win32k.Win32kHelper.ERROR_NOACCESS);
                Value = 0;
                return false;
            }

            uint Message = BinaryPrimitives.ReadUInt32LittleEndian(Event.Data.AsSpan(Emulator.WinHelper.PointerSize));
            Value = Waits && Message == Win32k.Win32kHelper.WM_QUIT ? 0UL : 1UL;
            return false;
        }
    }

    // What a WH_CBT hook has to do with a step of the kernel. Told of it, the hook cannot refuse it.
    internal enum WinHookConsent
    {
        Ask,
        Tell,
        Given,
    }

    internal enum WinHookedStepKind : byte
    {
        None,
        Activate,
        Focus,
        GiveFocus,
        TellActivation,
        TellFocus,

        // The parent belonged to another process and is gone.
        EndWithParent,
    }

    internal sealed class WinHookedStep : WinCallbackContinuation
    {
        private readonly WinHookedStepKind Kind;
        private readonly ulong Hwnd;
        private readonly ulong Target;

        internal WinHookedStep(WinHookedStepKind Kind, ulong Hwnd, ulong Target)
        {
            this.Kind = Kind;
            this.Hwnd = Hwnd;
            this.Target = Target;
        }

        // A window procedure that ran since the step was queued can have moved the activation or the focus.
        private bool IsOvertaken(WinSysHelper Helper)
        {
            switch (Kind)
            {
                case WinHookedStepKind.Activate:
                    return Helper.ActiveWindow == Target;

                case WinHookedStepKind.Focus when Target == 0:
                    return Helper.FocusWindow != Hwnd;

                case WinHookedStepKind.Focus:
                    return Helper.ActiveWindow != Target || RootOf(Helper, Helper.FocusWindow) == Target;

                case WinHookedStepKind.GiveFocus:
                    return RootOf(Helper, Target) != Helper.ActiveWindow;

                default:
                    return false;
            }
        }

        private static ulong RootOf(WinSysHelper Helper, ulong Hwnd) => Helper.GetRootWindow(Helper.GetWindow(Hwnd))?.Hwnd ?? 0;

        internal bool Begin(BinaryEmulator Emulator, in Win32k.WindowHookFrame Frame)
        {
            WinSysHelper Helper = Emulator.WinHelper;
            if (IsOvertaken(Helper))
                return false;

            bool Entered = false;
            switch (Kind)
            {
                case WinHookedStepKind.Activate:
                case WinHookedStepKind.TellActivation:
                    Entered = Helper.Hooks.AskActivation(Target, this, Frame);
                    break;

                case WinHookedStepKind.Focus:
                case WinHookedStepKind.TellFocus:
                    Entered = Helper.Hooks.Ask(Win32k.WindowHooks.HcbtSetFocus, Target, Kind == WinHookedStepKind.Focus ? Helper.FocusWindow : 0, this, Frame);
                    break;
            }

            if (!Entered)
                Run(Emulator);

            return Entered;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (Value == 0)
                Run(Emulator);

            return false;
        }

        private void Run(BinaryEmulator Emulator)
        {
            WinWindow Window = Emulator.WinHelper.GetWindow(Target);
            if ((Window == null && Target != 0) || IsOvertaken(Emulator.WinHelper))
                return;

            if (Kind == WinHookedStepKind.Activate)
                Win32k.Win32kHelper.ActivateWindow(Emulator, Window, FromHost: false, WinHookConsent.Given);
            else if (Kind is WinHookedStepKind.Focus or WinHookedStepKind.GiveFocus)
                Win32k.Win32kHelper.MoveFocus(Emulator, Target, FromHost: false);
            else if (Kind == WinHookedStepKind.EndWithParent)
                Emulator.WinHelper.EndWithParent(Window);
        }
    }

    // NT: xxxSetFocus asks for the focus first, then for the activation.
    internal sealed class WinFocusRequest : WinCallbackContinuation
    {
        private readonly ulong Hwnd;
        private bool AsksActivation;

        internal WinFocusRequest(ulong Hwnd)
        {
            this.Hwnd = Hwnd;
        }

        internal bool Begin(BinaryEmulator Emulator)
        {
            return Hwnd != Emulator.WinHelper.FocusWindow
                && Emulator.WinHelper.Hooks.Ask(Win32k.WindowHooks.HcbtSetFocus, Hwnd, Emulator.WinHelper.FocusWindow, this);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            WinWindow Window = Emulator.WinHelper.GetWindow(Hwnd);
            bool Refused = Value != 0;
            Value = 0;
            if (Hwnd != 0 && (Refused || Window == null))
            {
                Emulator.SetLastWinError(Window == null ? Win32k.Win32kHelper.ERROR_INVALID_WINDOW_HANDLE
                    : AsksActivation ? Win32k.Win32kHelper.ERROR_INVALID_PARAMETER : Win32k.Win32kHelper.ERROR_ACCESS_DENIED);
                return false;
            }

            if (Refused)
                return false;

            if (!AsksActivation && Win32k.Win32kHelper.NeedsActivation(Emulator, Window, out WinWindow Root))
            {
                AsksActivation = true;
                if (Emulator.WinHelper.Hooks.AskActivation(Root.Hwnd, this))
                    return true;
            }

            Value = Win32k.Win32kHelper.TakeFocus(Emulator, Window, Asked: true);
            return false;
        }
    }

    internal sealed class WinHookedSystemCommand : WinCallbackContinuation
    {
        private readonly ulong Hwnd;
        private readonly uint Command;
        private readonly ulong LParam;

        internal WinHookedSystemCommand(ulong Hwnd, uint Command, ulong LParam)
        {
            this.Hwnd = Hwnd;
            this.Command = Command;
            this.LParam = LParam;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            WinWindow Window = Value == 0 ? Emulator.WinHelper.GetWindow(Hwnd) : null;
            bool Deferred = false;
            Value = 0;
            if (Window != null)
                Win32k.Win32kHelper.RunSystemCommand(Emulator, Window, Command, LParam, Asked: true, out Deferred);

            return Deferred;
        }
    }

    internal sealed class WinHookedShow : WinCallbackContinuation
    {
        private readonly ulong Hwnd;
        private readonly uint Command;
        private readonly ulong Result;

        internal WinHookedShow(ulong Hwnd, uint Command, ulong Result)
        {
            this.Hwnd = Hwnd;
            this.Command = Command;
            this.Result = Result;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            WinWindow Window = Value == 0 ? Emulator.WinHelper.GetWindow(Hwnd) : null;
            Value = Result;
            return Window != null && Win32k.NtUserShowWindow.Show(Emulator, Window, Command, Result, Asked: true);
        }
    }

    // NT: xxxCallMsgFilter. The WH_MSGFILTER hooks see what no WH_SYSMSGFILTER hook took.
    internal sealed class WinMessageFilter : WinCallbackContinuation
    {
        private readonly Win32k.WindowHookEvent Event;

        internal WinMessageFilter(Win32k.WindowHookEvent Event)
        {
            this.Event = Event;
        }

        internal bool Begin(BinaryEmulator Emulator)
        {
            Event.Kind = Win32k.WindowHookKind.SystemMessageFilter;
            return Emulator.WinHelper.Hooks.Call(Event, this) || CallOwn(Emulator);
        }

        private bool CallOwn(BinaryEmulator Emulator)
        {
            Event.Kind = Win32k.WindowHookKind.MessageFilter;
            return Emulator.WinHelper.Hooks.Call(Event, this);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (Event.Kind == Win32k.WindowHookKind.MessageFilter)
                return false;

            if (Value == 0)
                return CallOwn(Emulator);

            Value = 1;
            return false;
        }
    }

    // NT: xxxScanSysQueue asks the window under the pointer what it was hit in, before the message is read. The input
    // stays in the queue meanwhile, and the read runs again with the answer.
    internal sealed class WinHitTestRead : WinCallbackContinuation
    {
        private readonly Win32k.Win32kMessage Input;
        private readonly ulong RetryRip;
        private ulong Hwnd;
        private bool AsksCursor;

        internal WinHitTestRead(in Win32k.Win32kMessage Input, ulong RetryRip)
        {
            this.Input = Input;
            this.RetryRip = RetryRip;
            Hwnd = Input.Hwnd;
        }

        internal bool Ask(BinaryEmulator Emulator)
        {
            WinWindow Window = Emulator.WinHelper.GetWindow(Hwnd);
            (int X, int Y) = Win32k.Win32kHelper.PointIn(Window, Input.X, Input.Y);
            return Window != null && Win32k.Win32kHelper.InvokeWindowProc(Emulator, Hwnd, Window.WndProc, Win32k.Win32kHelper.WM_NCHITTEST, 0,
                HostEventQueue.MakeLParam(X, Y), this, RetryRip);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            if (AsksCursor)
                return false;

            uint Hit = (uint)Value;
            if (Hit == Win32k.Win32kHelper.HtTransparent)
            {
                if (Win32k.Win32kHelper.TryGetWindowBelow(Emulator, Hwnd, Input.X, Input.Y, out ulong Below))
                {
                    if (!Win32k.Win32kHelper.IsOwnedByCurrentThread(Emulator, Emulator.WinHelper.GetWindow(Below)))
                    {
                        Win32k.Win32kHelper.HandInputOver(Emulator, Input, Below);
                        return false;
                    }

                    Hwnd = Below;
                    if (Ask(Emulator))
                        return true;
                }

                Hit = Win32k.Win32kHelper.HtClient;
            }

            Win32k.Win32kHelper.AnswerHit(Emulator, Input, Hwnd, Hit);
            AsksCursor = Hit is Win32k.Win32kHelper.HtNowhere or Win32k.Win32kHelper.HtError;
            return AsksCursor && Win32k.Win32kHelper.AskCursor(Emulator, Input, Hwnd, Hit, this, RetryRip);
        }
    }

    public enum WinPaintStep
    {
        Start,
        NonClient,
        Erase,
        Children,
    }

    // One BeginPaint in progress. A PaintStruct of zero is the kernel's own paint, which ends with EndPaint.
    public sealed class WinPaintBegin : WinCallbackContinuation
    {
        public ulong Hwnd;
        public ulong Hdc;
        public ulong PaintStruct;
        public WinPaintStep Step;
        public uint Error;
        public List<ulong> Children;
        public int NextChild;

        // The kernel draws after the messages and then ends the paint itself.
        internal bool KeepsDc;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            return Win32k.Win32kHelper.ContinuePaint(Emulator, this, Value, out Value);
        }
    }

    public sealed class WinFillWindow : WinCallbackContinuation
    {
        public ulong Hdc;
        public GdiClipRect Box;
        public uint Message;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Value = Win32k.Win32kHelper.FinishFillWindow(Emulator, this, Value);
            return false;
        }
    }

    public sealed class WinWindowCreation : WinCallbackContinuation
    {
        public ulong Hwnd;
        public WinWindowCreationStep Step;
        public ulong CalculatedClient;
        internal ulong SizeLimits;
        internal WindowPlace Place;

        // What the caller gave. The window takes them after the hooks, which see them and can change the place.
        internal WinWindowClass Class;
        internal ushort ClassAtom;
        internal ulong Parent;
        internal ulong Owner;
        internal ulong Menu;
        internal bool Named;
        internal ulong LinkParent;
        internal bool HasLocalParent;
        internal uint Style;
        internal int X;
        internal int Y;
        internal int Width;
        internal int Height;
        internal Win32k.WindowHookEvent Question;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            return Emulator.WinHelper.ContinueWindowCreation(this, Value, out Value);
        }
    }

    public sealed class WinUpdateWindow : WinCallbackContinuation
    {
        public readonly List<ulong> Windows = new();
        public int Next;
        public ulong Result;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            return Win32k.Win32kHelper.ContinueUpdateWindow(Emulator, this, out Value);
        }
    }

    // One SetWindowPos or EndDeferWindowPos entry in progress. WM_WINDOWPOSCHANGING can change the request.
    public sealed class WinWindowPosChange : WinCallbackContinuation
    {
        internal Win32k.Win32kHelper.Win32kDeferredWindowPos Position;
        public ulong WindowPos;

        // The rectangle that WM_NCCALCSIZE answers in, while its procedure runs.
        public ulong CalculatedClient;
        public bool ClientCalculated;
        internal WindowInsets? OwnFrame;
        internal bool SetsShape;
        internal GdiClipRect[] Shape;
        internal bool Applied;
        public bool Changed;
        internal bool Activates = true;
        internal List<Win32k.Win32kHelper.Win32kDeferredWindowPos> Batch;
        public int Next;
        public ulong Result = 1;

        // Goes on after the last message of the change.
        internal WinCallbackContinuation Then;
        // NT keeps rcClient until the frame is recalculated, so a style change compares against the client it had before.
        public bool HasOldClient;
        public int OldClientX;
        public int OldClientY;
        public int OldClientWidth;
        public int OldClientHeight;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            return Win32k.Win32kHelper.ContinueWindowPos(Emulator, this, out Value);
        }
    }

    internal sealed class WinSizeLimit : WinCallbackContinuation
    {
        internal ulong Hwnd;
        internal ulong WindowPos;
        internal ulong Limits;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Win32k.Win32kHelper.FinishChangingSize(Emulator, this);
            Value = 0;
            return false;
        }
    }

    internal enum WinWindowShowStep
    {
        // Runs a ShowWindow command, which goes on by itself.
        Command,
        Message,
        Position,
        Size,
        Move,
        Done,
    }

    public sealed class WinWindowShow : WinCallbackContinuation
    {
        public ulong Hwnd;
        public uint Command;
        public bool RestoresToMaximized;
        public bool Shows;
        public uint PositionFlags;
        public ulong Result;
        internal WinWindowShowStep Step;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Value = Result;
            return Win32k.Win32kHelper.ContinueShowWindow(Emulator, this);
        }
    }

    public sealed class WinWindowDestruction : WinCallbackContinuation
    {
        public ulong Result;
        public uint ExitingThreadId;
        public readonly List<WinWindowDestructionStep> Steps = new();
        public readonly HashSet<ulong> Planned = new();
        public int Next;
        public ulong PendingRelease;

        internal bool Asks;

        // The clipboard owner that was sent WM_RENDERALLFORMATS, before its WM_DESTROY.
        public ulong RenderedAll;

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Emulator.WinHelper.TakeDestructionAnswer(this, Value);
            if (Emulator.WinHelper.RunWindowDestruction(this))
                return true;

            Value = Result;
            return false;
        }
    }

    public readonly struct WinWindowDestructionStep
    {
        public readonly ulong Hwnd;
        public readonly uint Message;
        public readonly bool Root;

        // Of a question to the hooks, which has no message.
        internal readonly int Depth;

        public WinWindowDestructionStep(ulong Hwnd, uint Message, bool Root, int Depth = 0)
        {
            this.Hwnd = Hwnd;
            this.Message = Message;
            this.Root = Root;
            this.Depth = Depth;
        }
    }

    public enum WinWindowCreationStep
    {
        SizeLimits,
        NonClientCreate,
        ClientSize,
        Create,
        Size,
        Move,
        State,
        ParentNotify,
        Show,
        LoadMenu,
        Hook,
    }

    public static class WinEmulatedThread
    {
        public static WindowsThreadState GetState(EmulatedThread Thread)
        {
            if (Thread == null)
                return null;

            WindowsThreadState State = Thread.GuestState as WindowsThreadState;
            if (State == null)
            {
                State = new WindowsThreadState();
                Thread.GuestState = State;
            }

            State.PendingUserApcs ??= new List<WinPendingUserApc>();
            State.EndObject ??= new ThreadEndObject(Thread);
            return State;
        }

        public static WindowsThreadState TryGetState(EmulatedThread Thread)
        {
            return Thread?.GuestState as WindowsThreadState;
        }
    }
}

namespace Brovan.Core.Emulation
{
    using Brovan.Core.Emulation.OS.Windows;

    public partial class EmulatedThread : IHandleObject
    {
        public string ObjectId => ThreadId.ToString();
        public HandleType ObjectType => HandleType.ThreadHandle;
    }
}