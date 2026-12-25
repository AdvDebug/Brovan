using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal enum RoutineStepKind
    {
        None,
        Send,
        Operation,
        Receive,
        Wait,
        Call,
    }

    internal readonly struct RoutineStep
    {
        internal readonly RoutineStepKind Kind;
        internal readonly uint Message;
        internal readonly ulong Hwnd;
        internal readonly WindowMessageParameters Parameters;
        internal readonly byte[] Data;
        internal readonly Func<BinaryEmulator, bool> Operation;
        internal readonly IEnumerator<RoutineStep> Body;

        private RoutineStep(RoutineStepKind Kind, ulong Hwnd = 0, uint Message = 0, WindowMessageParameters Parameters = default, byte[] Data = null,
            Func<BinaryEmulator, bool> Operation = null, IEnumerator<RoutineStep> Body = null)
        {
            this.Kind = Kind;
            this.Hwnd = Hwnd;
            this.Message = Message;
            this.Parameters = Parameters;
            this.Data = Data;
            this.Operation = Operation;
            this.Body = Body;
        }

        // Runs what other threads sent to this one, as each read of the queue does.
        internal static readonly RoutineStep Receive = new(RoutineStepKind.Receive);

        // The mask names what the body reads next. Anything else would end the wait at once and for ever. The wait runs what is sent.
        internal static RoutineStep WaitForMessage(uint WakeMask) => new(RoutineStepKind.Wait, Message: WakeMask | Win32kHelper.QS_SENDMESSAGE);

        internal static RoutineStep Send(ulong Hwnd, uint Message, ulong WParam, ulong LParam)
            => new(RoutineStepKind.Send, Hwnd, Message, new WindowMessageParameters(WParam, LParam));

        // The structure behind lParam. It takes what the window procedure makes of it.
        internal static RoutineStep SendData(ulong Hwnd, uint Message, ulong WParam, byte[] Data)
            => new(RoutineStepKind.Send, Hwnd, Message, new WindowMessageParameters(WParam, 0), Data);

        // The operation answers true when it entered a user callback.
        internal static RoutineStep Do(Func<BinaryEmulator, bool> Operation) => new(RoutineStepKind.Operation, Operation: Operation);

        internal static RoutineStep Call(IEnumerator<RoutineStep> Body) => new(RoutineStepKind.Call, Body: Body);
    }

    // devdocs/architecture.md, Win32k routines.
    internal sealed class Win32kRoutine
    {
        private readonly Stack<IEnumerator<RoutineStep>> Bodies = new();
        private readonly int Depth;
        private readonly ulong SyscallRip;
        private readonly uint SyscallNumber;
        private readonly ulong StackPointer;
        private readonly ulong[] Arguments = new ulong[4];
        private RoutineStepKind Step;
        private uint WaitMask;

        internal ulong StepResult { get; private set; }

        // What a called body gives its caller.
        internal ulong Answer;
        internal ulong ReturnValue;

        private Win32kRoutine(BinaryEmulator Instance, WindowsThreadState State, Func<Win32kRoutine, IEnumerator<RoutineStep>> Body)
        {
            Bodies.Push(Body(this));
            Depth = State.UserCallbackFrames.Count;
            SyscallRip = Instance.WinHelper.GetSyscallRip();
            SyscallNumber = Instance.WinHelper.ReadSyscallNumber();
            StackPointer = Instance.WinHelper.ReadStackPointer();
            if (Instance.WinHelper.PointerSize == 8)
            {
                for (int i = 0; i < Arguments.Length; i++)
                    Arguments[i] = Instance.WinHelper.GetArg(i);
            }
        }

        internal static NTSTATUS Start(BinaryEmulator Instance, Func<Win32kRoutine, IEnumerator<RoutineStep>> Body)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            if (State.Routines is { Count: > 0 } Running && Running[^1].IsCalledAgain(Instance, State))
                throw new InvalidOperationException($"Syscall 0x{Instance.WinHelper.ReadSyscallNumber():X} starts a routine again, because its handler does not call TryContinue.");

            Win32kRoutine Routine = new Win32kRoutine(Instance, State, Body);
            (State.Routines ??= new List<Win32kRoutine>()).Add(Routine);
            return Routine.Run(Instance, State);
        }

        // An APC can make the same syscall at the same callback depth, on a stack pointer of its own.
        internal static bool TryContinue(BinaryEmulator Instance, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            WindowsThreadState State = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            if (State?.Routines is not { Count: > 0 } Routines || !Routines[^1].IsCalledAgain(Instance, State))
                return false;

            Status = Routines[^1].Run(Instance, State);
            return true;
        }

        private bool IsCalledAgain(BinaryEmulator Instance, WindowsThreadState State)
        {
            return Depth == State.UserCallbackFrames.Count
                && StackPointer == Instance.WinHelper.ReadStackPointer()
                && SyscallRip == Instance.WinHelper.GetSyscallRip()
                && SyscallNumber == Instance.WinHelper.ReadSyscallNumber();
        }

        // Asked by the scan, which ends such a wait by running the syscall again.
        internal static bool IsWaiting(WindowsThreadState State)
            => State.Routines is { Count: > 0 } Routines && Routines[^1] is { Step: RoutineStepKind.Wait } Routine && Routine.Depth == State.UserCallbackFrames.Count;

        private NTSTATUS Run(BinaryEmulator Instance, WindowsThreadState State)
        {
            bool Ended = true;
            try
            {
                while (true)
                {
                    if (!TryFinishStep(Instance, State, out NTSTATUS Status) || Win32kHelper.ReceiveNotification(Instance, SyscallRip, Reading: false))
                    {
                        Ended = false;
                        return Status;
                    }

                    if (!TryAdvance(out RoutineStep Next))
                        break;

                    if (Begin(Instance, Next))
                    {
                        Ended = false;
                        return NTSTATUS.STATUS_SUCCESS;
                    }
                }
            }
            finally
            {
                if (Ended)
                    End(State);
            }

            Instance.SetRawSyscallReturn(ReturnValue);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private bool TryAdvance(out RoutineStep Next)
        {
            while (Bodies.TryPeek(out IEnumerator<RoutineStep> Body))
            {
                if (!Body.MoveNext())
                {
                    Bodies.Pop().Dispose();
                    continue;
                }

                Next = Body.Current;
                if (Next.Kind != RoutineStepKind.Call)
                    return true;

                Bodies.Push(Next.Body);
            }

            Next = default;
            return false;
        }

        // True while a callback of an operation runs.
        private bool Begin(BinaryEmulator Instance, in RoutineStep Next)
        {
            StepResult = 0;
            Step = Next.Kind;
            switch (Next.Kind)
            {
                case RoutineStepKind.Wait:
                    WaitMask = Next.Message | QueueLook.CountsSeen;
                    return false;

                case RoutineStepKind.Send:
                    WinWindow Window = Instance.WinHelper.GetWindow(Next.Hwnd);
                    if (Window == null)
                        Step = RoutineStepKind.None;
                    else if (Next.Data != null)
                        Win32kHelper.StartDataSend(Instance, Window, Next.Message, Next.Parameters.WParam, Next.Data);
                    else
                        Win32kHelper.StartSend(Instance, SessionWindow.Of(Instance, Window), Next.Message, Next.Parameters, 0);
                    return false;

                case RoutineStepKind.Operation:
                    if (Next.Operation(Instance))
                        return true;

                    Step = RoutineStepKind.None;
                    return false;

                default:
                    return false;
            }
        }

        // False while the step goes on. The syscall then returns the status at once and runs again.
        private bool TryFinishStep(BinaryEmulator Instance, WindowsThreadState State, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            switch (Step)
            {
                case RoutineStepKind.Send:
                    if (Win32kHelper.TakeSend(Instance, out WinSentMessageReply Send, out Status) == Win32kHelper.SendProgress.Running)
                        return false;

                    StepResult = Send.Result;
                    break;

                case RoutineStepKind.Receive:
                case RoutineStepKind.Wait:
                    if (!TryReceive(Instance, State, out Status))
                        return false;
                    break;
            }

            Step = RoutineStepKind.None;
            return true;
        }

        private bool TryReceive(BinaryEmulator Instance, WindowsThreadState State, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            EmulatedThread Thread = Instance.CurrentThread;
            if (Win32kQueuePort.TryCollectFirst(Instance, Thread))
            {
                Status = NTSTATUS.STATUS_PENDING;
                return false;
            }

            State.LastQueueRead = Instance.EmulatedTickCount64;
            Win32kQueuePort.TakePackets(Instance, State);
            Win32kHelper.DrainHostEvents(Instance);
            if (Win32kHelper.ReceiveNotification(Instance, SyscallRip) || Win32kHelper.TryDeliverWindowPosChanged(Instance, 0, SyscallRip))
                return false;

            if (Step == RoutineStepKind.Receive || Win32kHelper.HasQueuedInputEvent(Instance, WaitMask, Thread.ThreadId, DrainHost: false))
                return true;

            State.ClearWaitObjects();
            State.MsgWaitMask = WaitMask;
            State.MsgWaitTimeout = -1;
            State.RetrySyscallNumber = SyscallNumber;
            Status = Instance.WinHelper.ParkUntil(Thread, Win32kHelper.GetMsgWaitDeadline(Instance, Thread.ThreadId, WaitMask, -1), false,
                WindowsWaitKind.MessageObjects);
            return false;
        }

        // The callbacks of an operation can follow each other with no syscall between them, so each frame carries the entry.
        internal static void Stamp(WindowsThreadState State, WinUserCallbackFrame Frame)
        {
            if (State.Routines is not { Count: > 0 } Routines || Routines[^1] is not { Step: RoutineStepKind.Operation } Routine
                || Routine.Depth != State.UserCallbackFrames.Count)
            {
                return;
            }

            Frame.Routine = Routine;
            Frame.SyscallRetryRip = Routine.SyscallRip;
            Frame.SavedSyscallNumber = Routine.SyscallNumber;
            Frame.SavedArg0 = Routine.Arguments[0];
            Frame.SavedArg1 = Routine.Arguments[1];
            Frame.SavedArg2 = Routine.Arguments[2];
            Frame.SavedArg3 = Routine.Arguments[3];
        }

        internal void EndOperation(ulong Value)
        {
            StepResult = Value;
            Step = RoutineStepKind.None;
        }

        // The inner bodies let go of what they hold before the outer ones.
        private void End(WindowsThreadState State)
        {
            State.Routines.Remove(this);
            while (Bodies.TryPop(out IEnumerator<RoutineStep> Body))
                Body.Dispose();
        }

        internal static void EndAll(WindowsThreadState State)
        {
            while (State?.Routines is { Count: > 0 } Routines)
                Routines[^1].End(State);
        }
    }
}
