using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal enum WindowHookKind
    {
        MessageFilter = -1,
        JournalRecord,
        JournalPlayback,
        Keyboard,
        GetMessage,
        CallWindowProc,
        Cbt,
        SystemMessageFilter,
        Mouse,
        Hardware,
        Debug,
        Shell,
        ForegroundIdle,
        CallWindowProcResult,
        LowLevelKeyboard,
        LowLevelMouse,
    }

    internal sealed class WindowHook
    {
        internal ulong Handle;
        internal WindowHookKind Kind;
        internal ulong Procedure;
        internal bool Ansi;

        // Null for a hook of every thread.
        internal EmulatedThread Thread;
        internal EmulatedThread Setter;

        // Of a thread in another process, which this one cannot reach.
        internal bool Foreign;

        internal WindowHook Next;
        internal bool Removed;
        internal int Runs;
    }

    // Newest first, as NT links them.
    internal sealed class WindowHookChains
    {
        private readonly WindowHook[] First = new WindowHook[WindowHooks.KindCount];

        internal uint Flags { get; private set; }

        internal WindowHook FirstOf(WindowHookKind Kind) => SkipRemoved(First[(int)Kind + 1]);

        internal static WindowHook SkipRemoved(WindowHook Hook)
        {
            while (Hook is { Removed: true })
                Hook = Hook.Next;

            return Hook;
        }

        internal void Add(WindowHook Hook)
        {
            ref WindowHook Head = ref First[(int)Hook.Kind + 1];
            Hook.Next = Head;
            Head = Hook;
            Flags |= WindowHooks.FlagOf(Hook.Kind);
        }

        internal void NoteRemoved(WindowHookKind Kind)
        {
            if (FirstOf(Kind) == null)
                Flags &= ~WindowHooks.FlagOf(Kind);
        }

        internal void Unlink(WindowHook Hook)
        {
            ref WindowHook Link = ref First[(int)Hook.Kind + 1];
            while (Link != null && Link != Hook)
                Link = ref Link.Next;

            if (Link != null)
                Link = Hook.Next;
        }
    }

    // Data is the structure behind lParam in the width of the guest. It takes what each hook makes of it.
    internal sealed class WindowHookEvent
    {
        internal WindowHookKind Kind;
        internal int Code;
        internal ulong WParam;
        internal ulong LParam;
        internal byte[] Data;

        // Of HCBT_CREATEWND. A null text leaves the pointer in Data as it is.
        internal ulong InsertAfter;
        internal string Name;
        internal string ClassName;

        // Of a send.
        internal TextKind Sender;
        internal WinWindow Window;
        internal uint Message;
        internal ulong Result;
        internal bool FromOtherThread;
    }

    internal readonly record struct WindowHookFrame(ulong Below = 0, ulong SyscallRetryRip = 0, ulong? DeferredSyscallResult = null,
        WinSentMessageReply ReceivedSend = null);

    // NT: xxxCallHook2.
    internal sealed class WindowHookCall : WinCallbackContinuation
    {
        internal readonly WindowHook Hook;
        internal readonly WindowHookCall Outer;
        internal readonly ulong NextHandle;
        private readonly WindowHookEvent Event;
        private readonly ulong Data;
        private readonly WinCallbackContinuation Then;

        internal WindowHookCall(WindowHook Hook, WindowHookCall Outer, ulong NextHandle, WindowHookEvent Event, ulong Data, WinCallbackContinuation Then)
        {
            this.Hook = Hook;
            this.Outer = Outer;
            this.NextHandle = NextHandle;
            this.Event = Event;
            this.Data = Data;
            this.Then = Then;
        }

        internal override bool AnswersSender => Then is { AnswersSender: true };

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            Emulator.WinHelper.Hooks.Leave(this);
            WindowHooks.ReadChanges(Emulator, Event, Data);
            return Then != null && Then.Resume(Emulator, ref Value);
        }
    }

    internal sealed class WindowHookNext : WinCallbackContinuation
    {
        private readonly WindowHookEvent Event;

        internal WindowHookNext(WindowHookEvent Event)
        {
            this.Event = Event;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            WindowHooks.CopyChangesBack(Emulator, Event);
            return false;
        }
    }

    // NT runs the WH_CALLWNDPROC hooks, the window procedure and the WH_CALLWNDPROCRET hooks, and answers the sender last.
    internal sealed class WindowHookedSend : WinCallbackContinuation
    {
        private enum Step
        {
            Before,
            Procedure,
            After,
        }

        private readonly WindowProcEntry Entry;
        private readonly WindowHookFrame Frame;
        private readonly WindowHookEvent Event;
        private readonly WinCallbackContinuation Then;
        private Step Done;

        internal WindowHookedSend(in WindowProcEntry Entry, in WindowHookFrame Frame, WindowHookEvent Event, WinCallbackContinuation Then)
        {
            this.Entry = Entry;
            this.Frame = Frame;
            this.Event = Event;
            this.Then = Then;
        }

        internal override bool AnswersSender => true;

        internal bool Begin(BinaryEmulator Emulator)
        {
            return Emulator.WinHelper.Hooks.Call(Event, this, Frame) || EnterProcedure(Emulator);
        }

        private bool EnterProcedure(BinaryEmulator Emulator)
        {
            Done = Step.Procedure;
            return MessageText.Enter(Emulator, Entry, Frame, this);
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            switch (Done)
            {
                case Step.Before:
                    if (EnterProcedure(Emulator))
                        return true;

                    Event.Result = 0;
                    break;

                case Step.Procedure:
                    Done = Step.After;
                    Event.Result = Value;
                    Event.Kind = WindowHookKind.CallWindowProcResult;
                    if (Emulator.WinHelper.Hooks.Call(Event, this, Frame))
                        return true;

                    break;
            }

            Value = Event.Result;
            Frame.ReceivedSend?.EndDelivery(Emulator, Value);
            return Then != null && Then.Resume(Emulator, ref Value);
        }
    }

    internal sealed class WindowHooks
    {
        internal const int KindCount = 16;

        internal const int HcbtMinMax = 1;
        internal const int HcbtCreateWindow = 3;
        internal const int HcbtDestroyWindow = 4;
        internal const int HcbtActivate = 5;
        internal const int HcbtClickSkipped = 6;
        internal const int HcbtKeySkipped = 7;
        internal const int HcbtSysCommand = 8;
        internal const int HcbtSetFocus = 9;

        private const uint ERROR_GLOBAL_ONLY_HOOK = 1429;
        private const uint ERROR_HOOK_NEEDS_HMOD = 1428;
        private const uint ERROR_INVALID_HOOK_FILTER = 1426;
        private const uint ERROR_INVALID_FILTER_PROC = 1427;
        private const uint ERROR_INVALID_HOOK_HANDLE = 1404;
        private const uint ERROR_MOD_NOT_FOUND = 126;

        private const uint SetAnsi = 0x2;

        // NT: abHookFlags. A hook of one thread, and a hook of every thread that needs no module.
        private const byte OneThread = 0x02;
        private const byte NoModule = 0x20;
        private static ReadOnlySpan<byte> KindFlags => new byte[] { 0x0A, 0x04, 0x04, 0x1A, 0x02, 0x02, 0x02, 0x00, 0x12, 0x02, 0x02, 0x02, 0x02, 0x02, 0x30, 0x30 };

        internal const uint SendFlags = 1u << ((int)WindowHookKind.CallWindowProc + 1) | 1u << ((int)WindowHookKind.CallWindowProcResult + 1);

        internal const uint ReadFlags = 1u << ((int)WindowHookKind.GetMessage + 1) | 1u << ((int)WindowHookKind.Keyboard + 1) | 1u << ((int)WindowHookKind.Mouse + 1);

        private const uint Called = SendFlags | ReadFlags | 1u << ((int)WindowHookKind.MessageFilter + 1) | 1u << ((int)WindowHookKind.SystemMessageFilter + 1)
            | 1u << ((int)WindowHookKind.Cbt + 1);

        private const uint CallbackSend = Win32kHelper.WindowProcCallbackIndex;
        private const uint CallbackValue = 40;
        private const uint CallbackActivate = 41;
        private const uint CallbackCreate = 42;
        private const uint CallbackMouse = 44;
        private const uint CallbackMessage = 47;

        private const int ProcedureSend = 17;
        private const int ProcedureSendResult = 18;
        private const int ProcedureDispatch = 19;

        private const int MaxArgumentSize = 0xA8;

        private readonly BinaryEmulator Emulator;
        private readonly WindowHookChains Everywhere = new();
        private readonly Dictionary<ushort, WindowHook> ByIndex = new();
        private uint ReportedKinds;
        private bool ReportedForeign;
        private bool ReportedCallbacks;

        internal WindowHooks(BinaryEmulator Emulator)
        {
            this.Emulator = Emulator;
        }

        internal static uint FlagOf(WindowHookKind Kind) => 1u << ((int)Kind + 1);

        private WindowsThreadState CurrentState => WinEmulatedThread.TryGetState(Emulator.CurrentThread);

        internal bool Watches(WindowsThreadState Thread, uint Flags)
        {
            return ByIndex.Count != 0 && (((Thread?.Hooks?.Flags ?? 0) | Everywhere.Flags) & Flags) != 0;
        }

        internal bool WatchesSends => ByIndex.Count != 0 && Watches(CurrentState, SendFlags);

        internal bool Watches(WindowHookKind Kind) => ByIndex.Count != 0 && Watches(CurrentState, FlagOf(Kind));

        internal bool Watches(uint ThreadId, WindowHookKind Kind)
        {
            return ByIndex.Count != 0 && Emulator.TryGetThread(ThreadId, out EmulatedThread Thread) && Watches(WinEmulatedThread.TryGetState(Thread), FlagOf(Kind));
        }

        // NT: zzzSetWindowsHookEx, with its checks in its order.
        internal ulong Set(bool HasModule, bool ModuleNamed, uint ThreadId, int Kind, ulong Procedure, uint Flags)
        {
            if ((uint)(Kind + 1) >= KindCount)
                return Refuse(ERROR_INVALID_HOOK_FILTER);

            WindowHookKind HookKind = (WindowHookKind)Kind;
            if (HookKind is WindowHookKind.JournalRecord or WindowHookKind.JournalPlayback)
                return Refuse(Win32kHelper.ERROR_ACCESS_DENIED);

            EmulatedThread Target = null;
            bool Foreign = ThreadId != 0 && (!Emulator.TryGetThread(ThreadId, out Target) || Target.State == EmulatedThreadState.Terminated);
            if (Foreign && !(HasModule && Emulator.WinHelper.IsForeignThread(ThreadId)))
                return Refuse(Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Procedure == 0)
                return Refuse(ERROR_INVALID_FILTER_PROC);

            byte Allowed = KindFlags[Kind + 1];
            if (ThreadId != 0 && (Allowed & OneThread) == 0)
                return Refuse(ERROR_GLOBAL_ONLY_HOOK);

            if (ThreadId == 0 && !HasModule && (Allowed & NoModule) == 0)
                return Refuse(ERROR_HOOK_NEEDS_HMOD);

            if (HasModule && !ModuleNamed)
                return Refuse(ERROR_MOD_NOT_FOUND);

            ulong Handle = Emulator.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeHook);
            if (Handle == 0)
                return Refuse(Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            WindowHook Hook = new WindowHook
            {
                Handle = Handle,
                Kind = HookKind,
                Procedure = Procedure,
                Ansi = (Flags & SetAnsi) != 0,
                Thread = Target,
                Setter = Emulator.CurrentThread,
                Foreign = Foreign,
            };
            ByIndex[(ushort)Handle] = Hook;
            ChainsOf(Hook, Create: true)?.Add(Hook);
            Publish(Hook);
            ReportGaps(Hook);
            return Handle;
        }

        private ulong Refuse(uint Error)
        {
            Emulator.SetLastWinError(Error);
            return 0;
        }

        private void ReportGaps(WindowHook Hook)
        {
            if ((FlagOf(Hook.Kind) & Called) == 0 && (ReportedKinds & FlagOf(Hook.Kind)) == 0)
            {
                ReportedKinds |= FlagOf(Hook.Kind);
                Utils.LogError($"[-] win32k: a window hook of the kind {Hook.Kind} is set, and nothing calls it yet.");
            }

            if (Hook.Thread == null && !ReportedForeign)
            {
                ReportedForeign = true;
                Utils.LogError("[-] win32k: a window hook runs only for the threads of its own process.");
            }
        }

        internal bool Remove(ulong Handle)
        {
            if (!Emulator.WinHelper.TryGetUserHandleIndex(Handle, WinSysHelper.UserHandleTypeHook, out ushort Index)
                || !ByIndex.TryGetValue(Index, out WindowHook Hook) || Hook.Removed)
            {
                Emulator.SetLastWinError(ERROR_INVALID_HOOK_HANDLE);
                return false;
            }

            Remove(Hook);
            return true;
        }

        // NT frees a hook that runs when it returns.
        private void Remove(WindowHook Hook)
        {
            Hook.Removed = true;
            ChainsOf(Hook)?.NoteRemoved(Hook.Kind);
            Publish(Hook);
            if (Hook.Runs == 0)
                Free(Hook);
        }

        private void Free(WindowHook Hook)
        {
            ChainsOf(Hook)?.Unlink(Hook);
            ByIndex.Remove((ushort)Hook.Handle);
            Emulator.WinHelper.ReleaseUserHandle(Hook.Handle);
        }

        // NT: a hook ends with the thread that it is for, and with the thread that set it.
        internal void ThreadEnded(EmulatedThread Thread)
        {
            if (ByIndex.Count == 0)
                return;

            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            for (WindowHookCall Call = State?.RunningHook; Call != null; Call = Call.Outer)
                Call.Hook.Runs--;

            if (State != null)
                State.RunningHook = null;

            foreach (WindowHook Hook in new List<WindowHook>(ByIndex.Values))
            {
                if (!Hook.Removed && (Hook.Thread == Thread || Hook.Setter == Thread))
                    Remove(Hook);
                else if (Hook.Removed && Hook.Runs == 0)
                    Free(Hook);
            }
        }

        private WindowHookChains ChainsOf(WindowHook Hook, bool Create = false)
        {
            if (Hook.Foreign)
                return null;

            if (Hook.Thread == null)
                return Everywhere;

            WindowsThreadState State = Create ? WinEmulatedThread.GetState(Hook.Thread) : WinEmulatedThread.TryGetState(Hook.Thread);
            if (Create)
                State.Hooks ??= new WindowHookChains();

            return State?.Hooks;
        }

        private void Publish(WindowHook Hook)
        {
            if (Hook.Foreign)
                return;

            if (Hook.Thread == null)
                Emulator.WinHelper.PublishDesktopHooks(Everywhere.Flags);
            else if (WinEmulatedThread.TryGetState(Hook.Thread) is { Hooks: not null } State)
                Emulator.WinHelper.PublishThreadHooks(State, State.Hooks.Flags);
        }

        private WindowHook FindNext(WindowHook Hook)
        {
            return WindowHookChains.SkipRemoved(Hook.Next) ?? (Hook.Thread == null ? null : Everywhere.FirstOf(Hook.Kind));
        }

        private WindowHook FindNextOf(WindowHookCall Running, bool OfSend)
        {
            return Running == null || (FlagOf(Running.Hook.Kind) & SendFlags) != 0 != OfSend ? null : FindNext(Running.Hook);
        }

        // True while the first hook of the event runs. Then goes on with its answer.
        internal bool Call(WindowHookEvent Event, WinCallbackContinuation Then, in WindowHookFrame Frame = default)
        {
            WindowsThreadState State = CurrentState;
            if (!Watches(State, FlagOf(Event.Kind)))
                return false;

            WindowHook Hook = State?.Hooks?.FirstOf(Event.Kind) ?? Everywhere.FirstOf(Event.Kind);
            return Enter(State, Hook, Event, Then, Frame);
        }

        internal bool Ask(int Code, ulong WParam, ulong LParam, WinCallbackContinuation Then, in WindowHookFrame Frame = default)
        {
            return Call(new WindowHookEvent { Kind = WindowHookKind.Cbt, Code = Code, WParam = WParam, LParam = LParam }, Then, Frame);
        }

        internal bool AskActivation(ulong Hwnd, WinCallbackContinuation Then, in WindowHookFrame Frame = default)
        {
            // NT: hWndActive names the window that becomes active.
            uint PointerSize = (uint)Emulator.WinHelper.PointerSize;
            byte[] Data = new byte[2 * PointerSize];
            WinSysHelper.WritePointerField(Data, 1, PointerSize, Hwnd);
            return Call(new WindowHookEvent { Kind = WindowHookKind.Cbt, Code = HcbtActivate, WParam = Hwnd, Data = Data }, Then, Frame);
        }

        internal NTSTATUS CallNext(int Code, ulong WParam, ulong LParam)
        {
            WindowHookCall Running = CurrentState?.RunningHook;
            WindowHook Next = FindNextOf(Running, OfSend: false);
            Emulator.SetRawSyscallReturn(0);
            if (Next == null)
                return NTSTATUS.STATUS_SUCCESS;

            WindowHookEvent Event = new WindowHookEvent { Kind = Next.Kind, Code = (ushort)Code, WParam = WParam, LParam = LParam };
            if (CallbackOf(Event) == CallbackCreate && Emulator.WinHelper.GetWindow(WParam) == null)
                return NTSTATUS.STATUS_SUCCESS;

            if (!TryReadData(Event, Running.Hook.Ansi, Next.Ansi))
                return Win32kHelper.FailWithError(Emulator, Win32kHelper.ERROR_NOACCESS);

            Enter(CurrentState, Next, Event, new WindowHookNext(Event));
            return NTSTATUS.STATUS_SUCCESS;
        }

        // CallNextHookEx of a send leaves the sender and the result in CLIENTINFO before it comes here.
        internal NTSTATUS CallNextSend(ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            WindowHook Next = FindNextOf(CurrentState?.RunningHook, OfSend: true);
            WinWindow Window = Emulator.WinHelper.GetWindow(Hwnd);
            Emulator.SetRawSyscallReturn(0);
            if (Next == null || Window is not { ClientWindowAddress: not 0 })
                return NTSTATUS.STATUS_SUCCESS;

            Emulator.WinHelper.ReadSendHook(CurrentState, out bool FromOtherThread, out ulong Result);
            WindowHookEvent Event = new WindowHookEvent
            {
                Kind = Next.Kind,
                WParam = WParam,
                LParam = LParam,
                Sender = CurrentState.RunningHook.Hook.Ansi ? TextKind.Ansi : TextKind.Unicode,
                Window = Window,
                Message = Message,
                Result = Result,
                FromOtherThread = FromOtherThread,
            };
            Enter(CurrentState, Next, Event, null);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private bool Enter(WindowsThreadState State, WindowHook Hook, WindowHookEvent Event, WinCallbackContinuation Then, in WindowHookFrame Frame = default)
        {
            WinSysHelper Helper = Emulator.WinHelper;
            uint Callback = CallbackOf(Event);
            int Procedure = Event.Kind switch
            {
                WindowHookKind.CallWindowProc => ProcedureSend,
                WindowHookKind.CallWindowProcResult => ProcedureSendResult,
                _ => ProcedureDispatch,
            };
            ulong Dispatch = Helper.GetClientProcedure(Procedure, Hook.Ansi);
            if (Dispatch == 0 || !Helper.AreUserCallbacksKnown())
            {
                if (!ReportedCallbacks)
                    Utils.LogError("[-] win32k: the client side of the window hooks is not found in this user32, so no hook runs.");

                ReportedCallbacks = true;
                return false;
            }

            bool Wide = Helper.PointerSize == 8;
            int NameField = Win32kHelper.CreateStructNameField(Wide);
            Span<byte> Arguments = stackalloc byte[MaxArgumentSize];
            Arguments.Clear();
            ulong WParam = Event.WParam;
            byte[] Text = null;
            if (Callback == CallbackSend && !MessageText.TryConvertForHook(Emulator, Event, Hook.Ansi, out WParam, out Text))
                return false;

            int Size = WriteArguments(Arguments, Callback, Hook, Event, WParam, Dispatch, Wide, out int Data);

            byte[] Name = Helper.EncodeText(Event.Name, Hook.Ansi);
            byte[] ClassName = Helper.EncodeText(Event.ClassName, Hook.Ansi);
            ulong Texts = (ulong)(Size + 15 & ~15);
            bool Long = Text?.Length > Win32kHelper.WindowProcTextRoom;
            ulong Reserve = Texts + (ulong)((Name?.Length ?? 0) + (ClassName?.Length ?? 0) + (Long ? 0 : Text?.Length ?? 0));
            if (Frame.Below != 0)
                Reserve += Helper.ReadStackPointer() - Frame.Below;

            if (!Win32kHelper.TryBeginUserCallback(Emulator, Callback, Reserve, out ulong Entry, out ulong Buffer))
                return false;

            if (Name != null && !WriteText(Arguments.Slice(Data), NameField, Name, Buffer + Texts))
                return false;

            if (ClassName != null && !WriteText(Arguments.Slice(Data), NameField + 1, ClassName, Buffer + Texts + (ulong)(Name?.Length ?? 0)))
                return false;

            ulong TextBuffer = 0;
            if (Long)
            {
                TextBuffer = Helper.MapCallbackText(Text, Text.Length);
                if (TextBuffer == 0)
                    return false;

                WinSysHelper.WritePointerField(Arguments.Slice(Wide ? 0x18 : 0x10), 0, (uint)Helper.PointerSize, TextBuffer);
            }
            else if (Text != null && !WriteText(Arguments.Slice(Wide ? 0x18 : 0x10), 0, Text, Buffer + Texts))
            {
                return false;
            }

            if (!Emulator.WriteMemory(Buffer, Arguments.Slice(0, Size)))
            {
                if (TextBuffer != 0)
                    Emulator.UnmapMemoryRegion(TextBuffer);
                return false;
            }

            WindowHookCall Call = new WindowHookCall(Hook, State.RunningHook, FindNext(Hook)?.Handle ?? 0, Event, Data == 0 ? 0 : Buffer + (ulong)Data, Then);
            if (!Helper.EnterUserCallback(Entry, Callback, Buffer, Call, Frame.SyscallRetryRip, Frame.DeferredSyscallResult, Frame.ReceivedSend,
                DpiContext: Win32kDpi.GetProcessContext(Emulator), TextBuffer: TextBuffer))
                return false;

            Hook.Runs++;
            State.RunningHook = Call;
            Helper.PublishRunningHook(State, Call.NextHandle);
            if (Callback == CallbackSend)
                Helper.PublishSendHook(State, Event.FromOtherThread, Event.Result);

            return true;
        }

        internal void Leave(WindowHookCall Call)
        {
            WindowsThreadState State = CurrentState;
            State.RunningHook = Call.Outer;
            Emulator.WinHelper.PublishRunningHook(State, Call.Outer?.NextHandle ?? 0);
            Call.Hook.Runs--;
            if (Call.Hook is { Removed: true, Runs: 0 })
                Free(Call.Hook);
        }

        private bool WriteText(Span<byte> CreateStruct, int Field, byte[] Text, ulong Address)
        {
            WinSysHelper.WritePointerField(CreateStruct, Field, (uint)Emulator.WinHelper.PointerSize, Address);
            return Emulator.WriteMemory(Address, Text);
        }

        private static uint CallbackOf(WindowHookEvent Event) => Event.Kind switch
        {
            WindowHookKind.CallWindowProc or WindowHookKind.CallWindowProcResult => CallbackSend,
            WindowHookKind.MessageFilter or WindowHookKind.SystemMessageFilter or WindowHookKind.GetMessage => CallbackMessage,
            WindowHookKind.Mouse => CallbackMouse,
            WindowHookKind.Cbt => Event.Code switch
            {
                HcbtClickSkipped => CallbackMouse,
                HcbtCreateWindow => CallbackCreate,
                HcbtActivate => CallbackActivate,
                _ => CallbackValue,
            },
            _ => CallbackValue,
        };

        internal static int MouseStructSize(bool Wide) => Wide ? 0x28 : 0x18;

        // The size of the arguments, and where the event's structure lies in them, or 0. The hook procedure and the dispatcher that
        // calls it follow a structure of 16 bytes or less, and go before a larger one.
        private static int WriteArguments(Span<byte> Arguments, uint Callback, WindowHook Hook, WindowHookEvent Event, ulong WParam, ulong Dispatch, bool Wide, out int Data)
        {
            uint PointerSize = Wide ? 8u : 4u;
            uint Code = (uint)(ushort)Event.Code | (uint)Hook.Kind << 16;
            Data = 0;
            switch (Callback)
            {
                case CallbackSend:
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(Arguments, Event.Window.ClientWindowAddress);
                    BinaryPrimitives.WriteUInt32LittleEndian(Arguments.Slice(8), Event.Message);
                    Span<byte> Rest = Arguments.Slice(Wide ? 0x10 : 0xC);
                    WinSysHelper.WritePointerField(Rest, 0, PointerSize, WParam);
                    WinSysHelper.WritePointerField(Rest, 1, PointerSize, Event.LParam);
                    WinSysHelper.WritePointerField(Rest, 2, PointerSize, Hook.Procedure);
                    WinSysHelper.WritePointerField(Rest, 3, PointerSize, Dispatch);
                    return Wide ? 0x30 : 0x1C;
                }

                case CallbackCreate:
                {
                    int Header = Wide ? 0x30 : 0x20;
                    int Size = Wide ? 0xA8 : 0x64;
                    Data = Header + 2 * (int)PointerSize;
                    BinaryPrimitives.WriteUInt32LittleEndian(Arguments, (uint)Size);
                    BinaryPrimitives.WriteUInt32LittleEndian(Arguments.Slice(Header), Code);
                    WinSysHelper.WritePointerField(Arguments.Slice(Header), 1, PointerSize, Event.WParam);
                    Event.Data.CopyTo(Arguments.Slice(Data));
                    Span<byte> Rest = Arguments.Slice(Data + Event.Data.Length);
                    WinSysHelper.WritePointerField(Rest, 0, PointerSize, Event.InsertAfter);
                    WinSysHelper.WritePointerField(Rest, 1, PointerSize, Hook.Procedure);
                    BinaryPrimitives.WriteUInt32LittleEndian(Rest.Slice(2 * (int)PointerSize), Hook.Ansi ? 1u : 0u);
                    return Size;
                }

                case CallbackActivate:
                {
                    Data = 2 * (int)PointerSize;
                    BinaryPrimitives.WriteUInt32LittleEndian(Arguments, Code);
                    WinSysHelper.WritePointerField(Arguments, 1, PointerSize, Event.WParam);
                    Event.Data.CopyTo(Arguments.Slice(Data));
                    Span<byte> Rest = Arguments.Slice(Data + Event.Data.Length);
                    WinSysHelper.WritePointerField(Rest, 0, PointerSize, Hook.Procedure);
                    WinSysHelper.WritePointerField(Rest, 1, PointerSize, Dispatch);
                    return Data + Event.Data.Length + 2 * (int)PointerSize;
                }

                default:
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Arguments, Code);
                    WinSysHelper.WritePointerField(Arguments, 1, PointerSize, Event.WParam);
                    WinSysHelper.WritePointerField(Arguments, 2, PointerSize, Hook.Procedure);
                    WinSysHelper.WritePointerField(Arguments, 3, PointerSize, Dispatch);
                    int Header = 4 * (int)PointerSize;
                    if (Callback is CallbackMessage or CallbackMouse)
                    {
                        Data = Callback == CallbackMouse ? Header + (int)PointerSize : Header;
                        Event.Data.CopyTo(Arguments.Slice(Data));
                        return Data + Event.Data.Length + (int)PointerSize;
                    }

                    WinSysHelper.WritePointerField(Arguments, 5, PointerSize, Event.LParam);
                    return Header + 2 * (int)PointerSize;
                }
            }
        }

        // NT takes back the whole message, and the place, the size and the order of a new window.
        internal static void ReadChanges(BinaryEmulator Emulator, WindowHookEvent Event, ulong Data)
        {
            if (Event.Kind == WindowHookKind.GetMessage)
            {
                Emulator.ReadMemory(Data, Event.Data, (uint)Event.Data.Length);
                return;
            }

            if (CallbackOf(Event) != CallbackCreate)
                return;

            int Place = Win32kHelper.CreateStructPlaceField * Emulator.WinHelper.PointerSize;
            Emulator.ReadMemory(Data + (ulong)Place, Event.Data.AsSpan(Place, Win32kHelper.CreateStructPlaceSize), Win32kHelper.CreateStructPlaceSize);
            if (Emulator.WinHelper.TryReadPointer(Data + (ulong)Event.Data.Length, out ulong InsertAfter))
                Event.InsertAfter = InsertAfter;
        }

        internal static void CopyChangesBack(BinaryEmulator Emulator, WindowHookEvent Event)
        {
            if (Event.Kind == WindowHookKind.GetMessage)
            {
                Emulator.WriteMemory(Event.LParam, Event.Data);
                return;
            }

            if (CallbackOf(Event) != CallbackCreate || !Emulator.WinHelper.TryReadPointer(Event.LParam, out ulong CreateStruct))
                return;

            int Place = Win32kHelper.CreateStructPlaceField * Emulator.WinHelper.PointerSize;
            Emulator.WriteMemory(CreateStruct + (ulong)Place, Event.Data.AsSpan(Place, Win32kHelper.CreateStructPlaceSize));
            Emulator.WinHelper.WritePointer(Event.LParam + (ulong)Emulator.WinHelper.PointerSize, Event.InsertAfter);
        }

        private bool TryReadData(WindowHookEvent Event, bool FromAnsi, bool ToAnsi)
        {
            WinSysHelper Helper = Emulator.WinHelper;
            bool Wide = Helper.PointerSize == 8;
            ulong Address = Event.LParam;
            switch (CallbackOf(Event))
            {
                case CallbackMessage:
                    Event.Data = new byte[Win32kHelper.MessageSize(Wide)];
                    break;

                case CallbackActivate:
                    Event.Data = new byte[2 * Helper.PointerSize];
                    break;

                case CallbackMouse:
                    Event.Data = new byte[MouseStructSize(Wide)];
                    break;

                case CallbackCreate:
                    if (!Helper.TryReadPointer(Address, out ulong CreateStruct) || !Helper.TryReadPointer(Address + (ulong)Helper.PointerSize, out Event.InsertAfter))
                        return false;

                    Address = CreateStruct;
                    Event.Data = new byte[Win32kHelper.CreateStructSizeOf(Wide)];
                    break;

                default:
                    return true;
            }

            if (!Emulator.ReadMemory(Address, Event.Data, (uint)Event.Data.Length))
                return false;

            if (CallbackOf(Event) == CallbackCreate && FromAnsi != ToAnsi)
            {
                WinWindow Window = Helper.GetWindow(Event.WParam);
                int NameField = Win32kHelper.CreateStructNameField(Wide);
                if (WinSysHelper.ReadPointerField(Event.Data, NameField, (uint)Helper.PointerSize) != 0)
                    Event.Name = Window.Title;
                if (WinSysHelper.ReadPointerField(Event.Data, NameField + 1, (uint)Helper.PointerSize) > ushort.MaxValue)
                    Event.ClassName = Window.ClassName;
            }

            return true;
        }
    }
}
