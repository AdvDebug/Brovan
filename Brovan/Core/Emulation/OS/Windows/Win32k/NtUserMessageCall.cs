using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMessageCall : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Message = (uint)Instance.WinHelper.GetArg(1);
            ulong WParam = Instance.WinHelper.GetArg(2);
            ulong LParam = Instance.WinHelper.GetArg(3);
            ulong XParam = Instance.WinHelper.GetArg(4);
            ushort FunctionId = Win32kHelper.MaskFunctionId((uint)Instance.WinHelper.GetArg(5));
            ulong Flags = (uint)Instance.WinHelper.GetArg(6);
            bool Ansi = (Flags & 1) != 0 || (!Win32kHelper.IsSendMessageFunction(FunctionId) && (XParam & 1) != 0);
            TextKind Sender = Ansi ? TextKind.Ansi : TextKind.Unicode;

            if ((Message & 0xFFFE0000u) != 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (FunctionId is Win32kHelper.FnidHookSend or Win32kHelper.FnidHookSendResult)
                return Instance.WinHelper.Hooks.CallNextSend(Hwnd, Message, WParam, LParam);

            ulong TimeoutParameters = FunctionId == Win32kHelper.FnidSendMessageTimeout ? XParam : 0;
            bool AwaitsReply = FunctionId == Win32kHelper.FnidSendMessage || TimeoutParameters != 0;

            // A waiting send runs again to collect its result, even after its window is gone.
            if (AwaitsReply && Win32kHelper.IsSendRerun(Instance))
                return Win32kHelper.SendToOtherThread(Instance, null, Message, WParam, LParam, Ansi, TimeoutParameters);

            ulong Callback = 0, Data = 0;
            if (FunctionId == Win32kHelper.FnidSendMessageCallback && (!Instance.WinHelper.TryReadPointer(XParam, out Callback)
                || !Instance.WinHelper.TryReadPointer(XParam + (ulong)Instance.WinHelper.PointerSize, out Data)))
            {
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);
            }

            if (FunctionId is Win32kHelper.FnidSendMessageCallback or Win32kHelper.FnidSendNotifyMessage && Win32kHelper.IsSyncOnly(Message, WParam))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_MESSAGE_SYNC_ONLY);

            if (Win32kHelper.IsSendMessageFunction(FunctionId))
            {
                WinWindow Target = Hwnd == 0 ? null : FunctionId == Win32kHelper.FnidSendMessageCallProc ? Instance.WinHelper.GetWindow(Hwnd)
                    : Instance.WinHelper.GetSessionWindow(Hwnd);
                if (Target?.Foreign != null)
                {
                    Win32kHelper.ConvertMessagePoint(Instance, Target, Message, ref LParam);
                    return Win32kHelper.SendToOtherProcess(Instance, Target, Message, WParam, LParam, Ansi, AwaitsReply, TimeoutParameters, Callback, Data);
                }

                // A window procedure only ever runs on the thread that owns the window.
                bool OwnedHere = Target != null && Target.OwnerThreadId == (Instance.CurrentThread?.ThreadId ?? 0);
                if (Target != null && !OwnedHere)
                    Win32kHelper.ConvertMessagePoint(Instance, Target, Message, ref LParam);
                ulong WndProc = Target?.WndProc ?? 0;
                bool ToAnsi = Target is { Ansi: true };
                if (FunctionId == Win32kHelper.FnidSendMessageCallProc)
                {
                    if (Instance.WinHelper.BeginClientPfnFetch())
                        return NTSTATUS.STATUS_SUCCESS;

                    // NT: the edit control names its procedure of the other kind without a handle.
                    ToAnsi = XParam != 0 && XParam == Instance.WinHelper.GetSystemProcedure(Win32kHelper.FnidEdit, Ansi: true);
                    WndProc = Instance.WinHelper.ResolveProcedure(XParam, ref ToAnsi);
                }

                // NT reads the text of the sender before it sends.
                if (Target != null && !MessageText.TryConvertInput(Instance, Target, Message, LParam, Ansi, ToAnsi, out _))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                if (OwnedHere)
                {

                    if (FunctionId == Win32kHelper.FnidSendMessageCallback)
                    {
                        // NT: with no callback and data 1 the send waits for the next message read of its own thread.
                        if (Callback == 0 && Data == 1)
                            return Win32kHelper.PostSend(Instance, Hwnd, Message, WParam, LParam, WithoutSender: true);

                        // NT: the call returns TRUE and hands the procedure's result to the callback, if there is one.
                        WinSendMessageCallback Continuation = Callback == 0 ? null
                            : new WinSendMessageCallback { Hwnd = Hwnd, Message = Message, Callback = Callback, Data = Data };
                        if (Win32kHelper.InvokeWindowProc(Instance, Hwnd, WndProc, Message, WParam, LParam, Continuation, DeferredSyscallResult: 1, Sender: Sender))
                            return NTSTATUS.STATUS_SUCCESS;
                    }
                    // NT: SendNotifyMessage is SendMessageCallback with no callback, so it returns TRUE too.
                    else if (Win32kHelper.InvokeWindowProc(Instance, Hwnd, WndProc, Message, WParam, LParam,
                        TimeoutParameters == 0 ? null : new WinSendMessageTimeout(TimeoutParameters),
                        DeferredSyscallResult: FunctionId == Win32kHelper.FnidSendNotifyMessage ? 1UL : null,
                        Caller: FunctionId == Win32kHelper.FnidSendMessageCallProc ? Win32kHelper.WindowProcCaller.Dispatch : Win32kHelper.WindowProcCaller.Send,
                        Sender: Sender, ToAnsi: ToAnsi))
                    {
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                    // The default procedure does not answer for a procedure that could not run.
                    if (Sender != TextKind.None && MessageText.ThunkOf(Message) != TextThunk.None && WndProc != 0)
                    {
                        Instance.SetRawSyscallReturn(0);
                        return NTSTATUS.STATUS_SUCCESS;
                    }
                }
                else if (AwaitsReply && Target != null && Target.OwnerThreadId != 0)
                {
                    return Win32kHelper.SendToOtherThread(Instance, Target, Message, WParam, LParam, Ansi, TimeoutParameters);
                }
                else if (Target != null && Target.OwnerThreadId != 0 && FunctionId == Win32kHelper.FnidSendMessageCallback && Callback != 0)
                {
                    return Win32kHelper.SendWithCallback(Instance, Hwnd, Message, WParam, LParam, Ansi, Callback, Data);
                }
                else if (Target != null && Target.OwnerThreadId != 0
                    && (FunctionId == Win32kHelper.FnidSendNotifyMessage || (FunctionId == Win32kHelper.FnidSendMessageCallback && Callback == 0)))
                {
                    return Win32kHelper.PostSend(Instance, Hwnd, Message, WParam, LParam, WithoutSender: false);
                }
            }

            if (!Win32kHelper.IsSendMessageFunction(FunctionId) && Instance.WinHelper.GetWindow(Hwnd) is { } Own && Win32kHelper.IsOwnedByCurrentThread(Instance, Own)
                && Win32kHelper.TryRunMessage(Instance, Own, FunctionId, Message, WParam, LParam, out Status))
            {
                return Status;
            }

            // NT: the default procedure runs in the caller, also for a window of another process.
            if (!Win32kHelper.IsSendMessageFunction(FunctionId) && Instance.WinHelper.GetSessionWindow(Hwnd) is { Foreign: not null } Foreign)
            {
                Instance.SetRawSyscallReturn(Win32kHelper.ReadWindowText(Instance, Foreign, Message, WParam, LParam, Ansi));
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Result = Win32kHelper.HandleMessageCall(Instance, Hwnd, Message, WParam, LParam, Ansi, out bool Deferred);
            if ((FunctionId == Win32kHelper.FnidSendMessageCallback || FunctionId == Win32kHelper.FnidSendNotifyMessage) && Instance.WinHelper.GetWindowOrSystemWindow(Hwnd) != null)
                Result = 1;

            if (!Deferred)
            {
                if (TimeoutParameters != 0 && Instance.WinHelper.GetWindowOrSystemWindow(Hwnd) != null)
                    Win32kHelper.WriteTimedSendResult(Instance, TimeoutParameters, true, Result);

                Instance.SetRawSyscallReturn(Result);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
