using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenThreadToken : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return Open(Instance, ThreadHandle: Helper.GetArg(0), DesiredAccess: (uint)Helper.GetArg(1), OpenAsSelf: (byte)Helper.GetArg(2) != 0, HandleAttributes: 0, TokenHandlePtr: Helper.GetArg(3));
        }

        internal static NTSTATUS Open(BinaryEmulator Instance, ulong ThreadHandle, uint DesiredAccess, bool OpenAsSelf, uint HandleAttributes, ulong TokenHandlePtr)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (TokenHandlePtr == 0 || !Instance.IsRegionMapped(TokenHandlePtr, (ulong)Helper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            EmulatedThread Thread = WindowsThreadContext64.ResolveThread(Instance, ThreadHandle);
            WinRemoteThread Remote = Thread == null ? Helper.HandleManager.GetObjectByHandle<WinRemoteThread>(ThreadHandle) : null;
            if (Thread == null && Remote == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadQueryLimitedInformation))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            // Without OpenAsSelf, NT checks under the caller's impersonation token (SeAccessCheckWithHint).
            WinToken CallerToken = OpenAsSelf ? null : NtQueryInformationToken.CallerImpersonationToken(Instance);
            Request Request = new Request(
                CallerToken == null || CallerToken.ImpersonationLevel >= SecurityImpersonationLevel.SecurityImpersonation,
                MapDesiredTokenAccess((AccessMask)DesiredAccess) | AccessMask.TokenDuplicate,
                WinSysHelper.NewHandleFlagsOf(HandleAttributes),
                TokenHandlePtr);

            if (Remote == null)
                return Insert(Instance, WinEmulatedThread.TryGetState(Thread)?.ImpersonationToken, Request);

            if (Remote.Process == null || Remote.Process.HasExited)
                return TokenQuery.Exited;

            return RemoteCalls.Start(Instance, new TokenQuery(Remote, Request));
        }

        private readonly record struct Request(bool CallerMayOpen, AccessMask Access, ObjectHandleFlags Flags, ulong TokenHandlePtr);

        private static NTSTATUS Insert(BinaryEmulator Instance, WinToken Token, in Request Request)
        {
            if (Token == null)
                return NTSTATUS.STATUS_NO_TOKEN;

            if (Token.ImpersonationLevel == SecurityImpersonationLevel.SecurityAnonymous)
                return NTSTATUS.STATUS_CANT_OPEN_ANONYMOUS;

            if (!Request.CallerMayOpen)
                return NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL;

            WinSysHelper Helper = Instance.WinHelper;
            WinHandle Handle = Helper.HandleManager.AddHandle(Token, Request.Access, Request.Flags);

            if (!Helper.WritePointer(Request.TokenHandlePtr, Handle.Handle))
            {
                Helper.CloseHandle(Handle.Handle);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The answer to another process that opens the token of a thread here: the form of the token the thread holds.
        internal static NTSTATUS AnswerThreadToken(BinaryEmulator Instance, ulong ThreadId, Span<byte> Output, out int OutputLength)
        {
            OutputLength = 0;
            WinToken Token = ThreadId <= uint.MaxValue && Instance.Threads.TryGetValue((uint)ThreadId, out EmulatedThread Thread)
                ? WinEmulatedThread.TryGetState(Thread)?.ImpersonationToken
                : null;

            if (Token == null)
                return NTSTATUS.STATUS_NO_TOKEN;

            byte[] Form = TokenTransfer.Write(Token);
            if (Form == null || Form.Length > Output.Length)
            {
                Utils.LogError("[-] NtOpenThreadToken: another process does not get the token of a thread, because it does not fit the token form.");
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            Form.CopyTo(Output);
            OutputLength = Form.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class TokenQuery : RemoteCall
        {
            // NT still answers the token of a thread whose process has ended.
            internal const NTSTATUS Exited = NTSTATUS.STATUS_NO_TOKEN;

            private readonly Request Request;

            internal TokenQuery(WinRemoteThread Remote, in Request Request)
                : base(Remote.Process, SessionOperation.OpenThreadToken, Remote.ThreadId, 0, Array.Empty<byte>(), GuestSessionMailbox.MaxPayloadBytes)
            {
                this.Request = Request;
            }

            internal override NTSTATUS ExitedStatus => Exited;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                // A call that was not parked has no thread and runs on the current one.
                if (Final != NTSTATUS.STATUS_SUCCESS || (Thread != null && !IsLive))
                    return Final;

                if (!TokenTransfer.TryRead(Answer, Target.ProcessId, out WinToken Token) || Token.Type != TokenType.Impersonation)
                {
                    Utils.LogError("[-] NtOpenThreadToken: another process answered a form that is not a token a thread can hold.");
                    return NTSTATUS.STATUS_UNSUCCESSFUL;
                }

                Token.CopiedToThread = true;
                return Insert(Instance, Token, Request);
            }
        }

        private static AccessMask MapDesiredTokenAccess(AccessMask DesiredAccess)
        {
            if (DesiredAccess == AccessMask.None || (DesiredAccess & AccessMask.MaximumAllowed) != 0 || (DesiredAccess & AccessMask.GenericAll) != 0)
                return AccessMask.TokenAllAccess;

            AccessMask Mapped = DesiredAccess;
            if ((Mapped & AccessMask.GenericRead) != 0)
                Mapped = (Mapped & ~AccessMask.GenericRead) | AccessMask.TokenQuery | AccessMask.ReadControl;
            if ((Mapped & AccessMask.GenericWrite) != 0)
                Mapped = (Mapped & ~AccessMask.GenericWrite) | AccessMask.TokenAdjustPrivileges | AccessMask.TokenAdjustGroups | AccessMask.TokenAdjustDefault | AccessMask.TokenAdjustSessionId | AccessMask.ReadControl;
            if ((Mapped & AccessMask.GenericExecute) != 0)
                Mapped = (Mapped & ~AccessMask.GenericExecute) | AccessMask.TokenImpersonate | AccessMask.ReadControl;

            return Mapped;
        }

    }
}
