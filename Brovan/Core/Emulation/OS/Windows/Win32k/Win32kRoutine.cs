using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal readonly struct RoutineStep
    {
        internal readonly ulong Hwnd;
        internal readonly uint Message;
        internal readonly WindowMessageParameters Parameters;
        internal readonly Func<BinaryEmulator, bool> Operation;

        private RoutineStep(ulong Hwnd, uint Message, in WindowMessageParameters Parameters, Func<BinaryEmulator, bool> Operation)
        {
            this.Hwnd = Hwnd;
            this.Message = Message;
            this.Parameters = Parameters;
            this.Operation = Operation;
        }

        internal static RoutineStep Send(ulong Hwnd, uint Message, ulong WParam, ulong LParam)
            => new(Hwnd, Message, new WindowMessageParameters(WParam, LParam), null);

        // The operation answers true when it entered a user callback.
        internal static RoutineStep Do(Func<BinaryEmulator, bool> Operation) => new(0, 0, default, Operation);
    }

    // devdocs/architecture.md, Win32k routines.
    internal sealed class Win32kRoutine
    {
        private enum Running
        {
            None,
            Send,
            Operation,
        }

        private readonly IEnumerator<RoutineStep> Body;
        private readonly int Depth;
        private readonly ulong SyscallRip;
        private readonly uint SyscallNumber;
        private readonly ulong StackPointer;
        private readonly ulong[] Arguments = new ulong[4];
        private Running Step;

        internal ulong StepResult { get; private set; }
        internal ulong ReturnValue;

        private Win32kRoutine(BinaryEmulator Instance, WindowsThreadState State, Func<Win32kRoutine, IEnumerator<RoutineStep>> Body)
        {
            this.Body = Body(this);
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

        private NTSTATUS Run(BinaryEmulator Instance, WindowsThreadState State)
        {
            bool Ended = true;
            try
            {
                while (true)
                {
                    if (Step == Running.Send)
                    {
                        if (Win32kHelper.TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status) == Win32kHelper.SendProgress.Running)
                        {
                            Ended = false;
                            return Status;
                        }

                        StepResult = Send.Result;
                        Step = Running.None;
                    }

                    if (!Body.MoveNext())
                        break;

                    if (Begin(Instance, Body.Current))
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

        // True while a callback of an operation runs.
        private bool Begin(BinaryEmulator Instance, in RoutineStep Next)
        {
            StepResult = 0;
            if (Next.Operation == null)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Next.Hwnd);
                if (Window != null)
                {
                    Step = Running.Send;
                    Win32kHelper.StartSend(Instance, SessionWindow.Of(Instance, Window), Next.Message, Next.Parameters, 0);
                }

                return false;
            }

            Step = Running.Operation;
            if (Next.Operation(Instance))
                return true;

            Step = Running.None;
            return false;
        }

        // The callbacks of an operation can follow each other with no syscall between them, so each frame carries the entry.
        internal static void Stamp(WindowsThreadState State, WinUserCallbackFrame Frame)
        {
            if (State.Routines is not { Count: > 0 } Routines || Routines[^1] is not { Step: Running.Operation } Routine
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
            Step = Running.None;
        }

        private void End(WindowsThreadState State)
        {
            State.Routines.Remove(this);
            Body.Dispose();
        }

        internal static void EndAll(WindowsThreadState State)
        {
            while (State?.Routines is { Count: > 0 } Routines)
                Routines[^1].End(State);
        }
    }
}
