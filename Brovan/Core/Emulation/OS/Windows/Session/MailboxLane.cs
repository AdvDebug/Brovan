namespace Brovan.Core.Emulation.OS.Windows
{
    // The default is the answer that promises nothing.
    internal enum MailboxCertainty : byte
    {
        MayHaveRun,
        Ran,
        NotRun,
    }

    /// <summary>
    /// One mailbox lane: a claim word, the two incarnations, the request and the answer.
    /// A post runs under the session lock. Every other move is a CAS on the exact claim word.
    /// </summary>
    internal static class MailboxLane
    {
        internal const int HeaderSize = 0x80;

        private const int ClaimOffset = 0x00;
        private const int SenderOffset = 0x08;
        private const int TargetOffset = 0x20;
        private const int OperationOffset = 0x38;
        private const int LengthOffset = 0x3C;
        private const int AddressOffset = 0x40;
        private const int ArgumentOffset = 0x48;
        private const int StatusOffset = 0x50;
        private const int AnswerLengthOffset = 0x54;
        private const int ResultOffset = 0x58;
        private const int EndTickOffset = 0x60;

        private const int SlotField = 0x00;
        private const int HolderField = 0x08;
        private const int EpochField = 0x10;

        internal enum State : byte
        {
            Free,
            Posted,
            Running,
            Answered,
            Abandoned,
            NotRun,
            MayHaveRun,
        }

        internal enum Take : byte
        {
            Pending,
            Ran,
            NotRun,
            MayHaveRun,

            // Another no-slot sender took the shared lane after a whole timeout.
            Reclaimed,
        }

        // Only host tests set it, to stop a thread at one step.
        internal static Action<string> Pause;

        internal static ulong Claim(SessionMapping Mapping, int Lane) => Mapping.ReadUInt64(Lane + ClaimOffset);

        internal static State StateOf(ulong Word) => (State)(byte)Word;

        internal static ulong TokenOf(ulong Word) => Word >> 8;

        private static ulong Pack(ulong Token, State Value) => (Token << 8) | (byte)Value;

        private static bool Move(SessionMapping Mapping, int Lane, ulong From, ulong Token, State To)
            => Interlocked.CompareExchange(ref Mapping.UInt64At(Lane + ClaimOffset), Pack(Token, To), From) == From;

        // The caller holds the session lock and checked that the target is a live member.
        internal static bool TryPost(SessionMapping Mapping, int Lane, in MemberIncarnation Sender, in MemberIncarnation Target, SessionOperation Operation,
            ulong Address, ulong Argument, ReadOnlySpan<byte> Input, int Length, Span<byte> Payload, out ulong Token)
        {
            ulong Word = Claim(Mapping, Lane);
            Token = TokenOf(Word) + 1;
            if (StateOf(Word) != State.Free)
                return false;

            WriteMember(Mapping, Lane + SenderOffset, Sender);
            WriteMember(Mapping, Lane + TargetOffset, Target);
            Mapping.WriteUInt32(Lane + OperationOffset, (uint)Operation);
            Mapping.WriteUInt32(Lane + LengthOffset, (uint)Length);
            Mapping.WriteUInt64(Lane + AddressOffset, Address);
            Mapping.WriteUInt64(Lane + ArgumentOffset, Argument);
            Mapping.WriteUInt64(Lane + EndTickOffset, 0UL);
            if (Input.Length > 0)
                Input.CopyTo(Payload);

            Pause?.Invoke("post");
            return Move(Mapping, Lane, Word, Token, State.Posted);
        }

        internal static bool TryBegin(SessionMapping Mapping, int Lane, in MemberIncarnation Own, out ulong Token, out MemberIncarnation Sender,
            out SessionOperation Operation, out ulong Address, out ulong Argument, out int Length)
        {
            ulong Word = Claim(Mapping, Lane);
            Token = TokenOf(Word);
            Sender = default;
            Operation = SessionOperation.None;
            Address = 0;
            Argument = 0;
            Length = 0;
            if (StateOf(Word) != State.Posted || !IsMember(Mapping, Lane + TargetOffset, Own))
                return false;

            Sender = new MemberIncarnation((int)Mapping.ReadUInt32(Lane + SenderOffset + SlotField), Mapping.ReadUInt64(Lane + SenderOffset + HolderField),
                Mapping.ReadUInt64(Lane + SenderOffset + EpochField));
            Operation = (SessionOperation)Mapping.ReadUInt32(Lane + OperationOffset);
            Length = (int)Mapping.ReadUInt32(Lane + LengthOffset);
            Address = Mapping.ReadUInt64(Lane + AddressOffset);
            Argument = Mapping.ReadUInt64(Lane + ArgumentOffset);
            if (!Move(Mapping, Lane, Word, Token, State.Running))
                return false;

            Pause?.Invoke("running");
            return true;
        }

        // False when the sender gave the request up.
        internal static bool Complete(SessionMapping Mapping, int Lane, ulong Token, NTSTATUS Status, ulong Result, int Length)
        {
            Mapping.WriteUInt32(Lane + StatusOffset, (uint)Status);
            Mapping.WriteUInt32(Lane + AnswerLengthOffset, (uint)Length);
            Mapping.WriteUInt64(Lane + ResultOffset, Result);
            Mapping.WriteUInt64(Lane + EndTickOffset, (ulong)Environment.TickCount64);
            Pause?.Invoke("answer");

            if (!Move(Mapping, Lane, Pack(Token, State.Running), Token, State.Answered))
                return false;

            Pause?.Invoke("answered");
            return true;
        }

        // The undo of a given-up request is done, so the lane can carry the next one.
        internal static void EndAbandoned(SessionMapping Mapping, int Lane, ulong Token)
            => Move(Mapping, Lane, Pack(Token, State.Abandoned), Token, State.Free);

        // The answer is used only when the final CAS frees the lane.
        internal static Take TryTake(SessionMapping Mapping, int Lane, ulong Token, ReadOnlySpan<byte> Payload, Span<byte> Output, out NTSTATUS Status,
            out int OutputLength, out ulong Result)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            OutputLength = 0;
            Result = 0;

            while (true)
            {
                ulong Word = Claim(Mapping, Lane);
                if (TokenOf(Word) != Token)
                    return Take.Reclaimed;

                switch (StateOf(Word))
                {
                    case State.Answered:
                    {
                        NTSTATUS Answer = (NTSTATUS)Mapping.ReadUInt32(Lane + StatusOffset);
                        int Length = (int)Math.Min(Mapping.ReadUInt32(Lane + AnswerLengthOffset), (uint)Math.Min(Output.Length, Payload.Length));
                        ulong Value = Mapping.ReadUInt64(Lane + ResultOffset);
                        if (Length > 0)
                            Payload.Slice(0, Length).CopyTo(Output);

                        Pause?.Invoke("copy");
                        Interlocked.MemoryBarrier();
                        if (!Move(Mapping, Lane, Word, Token, State.Free))
                            continue;

                        Status = Answer;
                        OutputLength = Length;
                        Result = Value;
                        return Take.Ran;
                    }

                    case State.NotRun:
                        if (Move(Mapping, Lane, Word, Token, State.Free))
                            return Take.NotRun;
                        continue;

                    case State.MayHaveRun:
                        if (Move(Mapping, Lane, Word, Token, State.Free))
                            return Take.MayHaveRun;
                        continue;

                    case State.Posted:
                    case State.Running:
                        return Take.Pending;

                    default:
                        return Take.MayHaveRun;
                }
            }
        }

        internal static Take Abandon(SessionMapping Mapping, int Lane, ulong Token, ReadOnlySpan<byte> Payload, Span<byte> Output, out NTSTATUS Status,
            out int OutputLength, out ulong Result)
        {
            while (true)
            {
                ulong Word = Claim(Mapping, Lane);
                if (TokenOf(Word) == Token && StateOf(Word) == State.Posted)
                {
                    if (!Move(Mapping, Lane, Word, Token, State.Free))
                        continue;

                    Status = NTSTATUS.STATUS_SUCCESS;
                    OutputLength = 0;
                    Result = 0;
                    return Take.NotRun;
                }

                if (TokenOf(Word) == Token && StateOf(Word) == State.Running)
                {
                    if (!Move(Mapping, Lane, Word, Token, State.Abandoned))
                        continue;

                    Status = NTSTATUS.STATUS_SUCCESS;
                    OutputLength = 0;
                    Result = 0;
                    return Take.MayHaveRun;
                }

                Take Ended = TryTake(Mapping, Lane, Token, Payload, Output, out Status, out OutputLength, out Result);
                if (Ended != Take.Pending)
                    return Ended;
            }
        }

        // The target incarnation ended. Dead means it can no longer write.
        internal static bool FenceTarget(SessionMapping Mapping, int Lane, in MemberIncarnation Target, bool Dead)
        {
            while (true)
            {
                ulong Word = Claim(Mapping, Lane);
                ulong Token = TokenOf(Word);
                State To;
                switch (StateOf(Word))
                {
                    case State.Posted:
                        To = State.NotRun;
                        break;
                    case State.Running when Dead:
                        To = State.MayHaveRun;
                        break;
                    case State.Abandoned when Dead:
                        To = State.Free;
                        break;
                    default:
                        return false;
                }

                if (!IsMember(Mapping, Lane + TargetOffset, Target))
                    return false;

                Pause?.Invoke("fence-target");
                Mapping.WriteUInt64(Lane + EndTickOffset, (ulong)Environment.TickCount64);
                if (Move(Mapping, Lane, Word, Token, To))
                    return true;
            }
        }

        // The sender incarnation ended, so nobody takes its ends.
        internal static bool FenceSender(SessionMapping Mapping, int Lane, in MemberIncarnation Sender)
        {
            while (true)
            {
                ulong Word = Claim(Mapping, Lane);
                ulong Token = TokenOf(Word);
                State To;
                switch (StateOf(Word))
                {
                    case State.Posted:
                    case State.Answered:
                    case State.NotRun:
                    case State.MayHaveRun:
                        To = State.Free;
                        break;
                    case State.Running:
                        To = State.Abandoned;
                        break;
                    default:
                        return false;
                }

                if (!IsMember(Mapping, Lane + SenderOffset, Sender))
                    return false;

                Pause?.Invoke("fence-sender");
                if (Move(Mapping, Lane, Word, Token, To))
                    return true;
            }
        }

        // The shared lane has no sender to fence, so an end nobody took for a whole timeout frees it. Under the session lock.
        internal static void ReclaimStale(SessionMapping Mapping, int Lane, long TimeoutMilliseconds)
        {
            ulong Word = Claim(Mapping, Lane);
            State Current = StateOf(Word);
            if (Current != State.Answered && Current != State.NotRun && Current != State.MayHaveRun)
                return;

            long Ended = (long)Mapping.ReadUInt64(Lane + EndTickOffset);
            if (Environment.TickCount64 - Ended >= TimeoutMilliseconds)
                Move(Mapping, Lane, Word, TokenOf(Word), State.Free);
        }

        private static void WriteMember(SessionMapping Mapping, int Offset, in MemberIncarnation Member)
        {
            Mapping.WriteUInt32(Offset + SlotField, (uint)Member.Slot);
            Mapping.WriteUInt64(Offset + HolderField, Member.Holder);
            Mapping.WriteUInt64(Offset + EpochField, Member.Epoch);
        }

        private static bool IsMember(SessionMapping Mapping, int Offset, in MemberIncarnation Member)
            => (int)Mapping.ReadUInt32(Offset + SlotField) == Member.Slot && Mapping.ReadUInt64(Offset + HolderField) == Member.Holder
               && Mapping.ReadUInt64(Offset + EpochField) == Member.Epoch;
    }
}
