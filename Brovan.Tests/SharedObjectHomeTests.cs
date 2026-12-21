using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SharedObjectHomeTests
    {
        private const int CallerBytes = 8;
        private const uint Launch = 0x51;

        private static readonly MemberIncarnation Creator = new MemberIncarnation(0, 0x10, 1);
        private static readonly MemberIncarnation Launched = new MemberIncarnation(1, 0x20, 2);
        private static readonly SharedOwner CreatorMain = new SharedOwner(Creator, 100, 1000);

        private readonly SharedObjectTable _table = new SharedObjectTable(() => 0, static _ => false, 8);

        private static bool IsManualReset(int Index) => Index % 3 != 0;

        // The mailbox gives a request one buffer: the input starts where the output starts.
        private SharedElement[] Publish(byte[] Buffer, int Count)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, CreatorMain.ProcessId);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.AsSpan(4), CreatorMain.ThreadId);
            Span<byte> Body = Buffer.AsSpan(CallerBytes);
            Body.Slice(0, SharedObjectHome.LaunchHeaderBytes).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Body, Count);
            for (int Index = 0; Index < Count; Index++)
                Body[SharedObjectHome.LaunchHeaderBytes + Index] = IsManualReset(Index) ? (byte)1 : (byte)0;

            int InputBytes = CallerBytes + SharedObjectHome.LaunchHeaderBytes + Count;
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectPublish, 0, 0, Buffer.AsSpan(0, InputBytes),
                Buffer, out ulong Epoch, out int Length));
            Assert.Equal(_table.Epoch, Epoch);
            Assert.Equal(Count * SharedObjectHome.RecordBytes, Length);

            SharedElement[] Records = new SharedElement[Count];
            for (int Index = 0; Index < Count; Index++)
            {
                ReadOnlySpan<byte> Entry = Buffer.AsSpan(Index * SharedObjectHome.RecordBytes);
                Records[Index] = new SharedElement(SharedObjectKind.Event, BinaryPrimitives.ReadInt32LittleEndian(Entry), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4)));
            }

            return Records;
        }

        [Fact]
        public void ARescanRequestReadsTheEndsOfTheSendersWaits()
        {
            bool Ended = false;
            int Reads = 0;
            SharedObjectTable Table = new SharedObjectTable(() => 0, Waits =>
            {
                Reads++;
                foreach (SharedObjectTable.QueuedWait Wait in Waits)
                    Wait.FirstEnded = Ended ? 0 : -1;
                return true;
            }, 8);
            Table.CreateEvent(Creator, true, false, out int Id, out uint Generation);
            SharedElement[] Objects = { new SharedElement(SharedObjectKind.Event, Id, Generation), SharedElement.Process(Launched, 2) };
            Assert.Equal(NTSTATUS.STATUS_PENDING, Table.Wait(CreatorMain, 1000, 1, Objects, false, long.MaxValue));
            Assert.Equal(1, Reads);

            byte[] Request = new byte[CallerBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, CreatorMain.ProcessId);
            Ended = true;

            Assert.True(SharedObjectHome.Serves(SessionOperation.ObjectRescan));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(Table, Launched, SessionOperation.ObjectRescan, 0, 0, Request, Span<byte>.Empty, out _, out _));
            Assert.Equal(1, Reads);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(Table, Creator, SessionOperation.ObjectRescan, 0, 0, Request, Span<byte>.Empty, out _, out int Length));
            Assert.Equal(0, Length);
            Assert.Equal(2, Reads);

            List<SharedResult> Results = new List<SharedResult>();
            Table.Collect(Creator, 0, 16, Results);
            Assert.Equal((NTSTATUS)1, Assert.Single(Results).Status);
        }

        private NTSTATUS Associate(in SharedElement Event, ulong Sequence, out ulong Result)
        {
            byte[] Request = new byte[CallerBytes + SharedObjectHome.PacketBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, CreatorMain.ProcessId);
            BinaryPrimitives.WriteUInt32LittleEndian(Request.AsSpan(4), CreatorMain.ThreadId);
            BinaryPrimitives.WriteUInt64LittleEndian(Request.AsSpan(CallerBytes), Sequence);
            return SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectAssociatePacket, (uint)Event.Id, Event.Generation, Request, Span<byte>.Empty,
                out Result, out _);
        }

        [Fact]
        public void APacketRequestAnswersTheGrantOrTheEpochOfTheTableThatArmedIt()
        {
            Assert.True(SharedObjectHome.Serves(SessionOperation.ObjectAssociatePacket));
            _table.CreateEvent(Creator, false, true, out int Id, out uint Generation);
            SharedElement Event = new SharedElement(SharedObjectKind.Event, Id, Generation);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Associate(Event, 5, out _));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 6, out ulong Epoch));
            Assert.Equal(_table.Epoch, Epoch);

            byte[] Short = new byte[CallerBytes + SharedObjectHome.PacketBytes - 1];
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectAssociatePacket, (uint)Id, Generation, Short,
                Span<byte>.Empty, out _, out _));
        }

        private NTSTATUS CancelPacket(ulong Sequence, out ulong Result)
        {
            byte[] Request = new byte[CallerBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, CreatorMain.ProcessId);
            return SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectCancelPacket, 0, Sequence, Request, Span<byte>.Empty, out Result, out _);
        }

        [Fact]
        public void APacketCancelRequestGivesTheThreeAnswers()
        {
            Assert.True(SharedObjectHome.Serves(SessionOperation.ObjectCancelPacket));
            _table.CreateEvent(Creator, false, false, out int Id, out uint Generation);
            SharedElement Event = new SharedElement(SharedObjectKind.Event, Id, Generation);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 5, out _));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 6, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Creator, Id, Generation, true, out _));

            Assert.Equal(SharedObjectHome.CancelStatus(SharedCancel.Decided), CancelPacket(5, out ulong Won));
            Assert.Equal((ulong)(uint)NTSTATUS.STATUS_SUCCESS, Won);
            Assert.Equal(SharedObjectHome.CancelStatus(SharedCancel.Cancelled), CancelPacket(6, out _));
            Assert.Equal(SharedObjectHome.CancelStatus(SharedCancel.Unknown), CancelPacket(6, out _));
        }

        [Fact]
        public void ACollectAnswersTheWordOfItsAnswer()
        {
            _table.CreateEvent(Creator, false, false, out int Id, out uint Generation);
            SharedElement Event = new SharedElement(SharedObjectKind.Event, Id, Generation);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 5, out _));

            byte[] Request = new byte[CallerBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, CreatorMain.ProcessId);
            byte[] Output = new byte[4 * SharedObjectHome.ResultSize];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectCollect, 0, 0, Request, Output, out ulong Word,
                out int Length));
            Assert.Equal(0, Length);
            Assert.Equal(_table.LastResult(Creator), Word);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Creator, Id, Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectCollect, 0, 0, Request, Output, out ulong Moved,
                out Length));
            Assert.Equal(SharedObjectHome.ResultSize, Length);
            Assert.Equal(Word + 1, Moved);
            Assert.Equal(_table.LastResult(Creator), Moved);
        }

        [Fact]
        public void AMemberEndRequestDropsThePacketsOfItsSender()
        {
            Assert.True(SharedObjectHome.Serves(SessionOperation.ObjectEndPackets));
            _table.CreateEvent(Creator, false, false, out int Id, out uint Generation);
            SharedElement Event = new SharedElement(SharedObjectKind.Event, Id, Generation);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 5, out _));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(Event, 6, out _));

            byte[] Request = new byte[CallerBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Request, CreatorMain.ProcessId);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectEndPackets, 0, 0, Request, Span<byte>.Empty,
                out ulong Dropped, out _));
            Assert.Equal(2ul, Dropped);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Creator, Id, Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(CreatorMain, 1, new[] { Event }, false));
            Assert.Equal(SharedObjectHome.CancelStatus(SharedCancel.Unknown), CancelPacket(5, out _));
        }

        [Fact]
        public void PublishInOneBufferKeepsTheModeOfEveryEvent()
        {
            const int Count = 12;
            SharedElement[] Records = Publish(new byte[Count * SharedObjectHome.RecordBytes], Count);

            for (int Index = 0; Index < Count; Index++)
            {
                SharedElement[] One = { Records[Index] };
                Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(CreatorMain, 1, One, false));
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Creator, Records[Index].Id, Records[Index].Generation, true, out _));
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(CreatorMain, 1, One, false));
                Assert.Equal(IsManualReset(Index) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_TIMEOUT, _table.TryWait(CreatorMain, 1, One, false));
            }
        }

        [Fact]
        public void ExportInOneBufferGivesATicketForEveryRecord()
        {
            const int Count = 12;
            byte[] Buffer = new byte[CallerBytes + SharedObjectHome.LaunchHeaderBytes + Count * SharedObjectHome.RecordBytes];
            SharedElement[] Records = Publish(Buffer, Count);

            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, CreatorMain.ProcessId);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.AsSpan(4), CreatorMain.ThreadId);
            Span<byte> Body = Buffer.AsSpan(CallerBytes);
            Body.Slice(0, SharedObjectHome.LaunchHeaderBytes).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Body, Count);
            for (int Index = 0; Index < Count; Index++)
                SharedObjectHome.EncodeRecord(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RecordBytes), Records[Index].Id, Records[Index].Generation);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectExport, Launch, unchecked((ulong)long.MaxValue), Buffer,
                Buffer, out _, out int Length));
            Assert.Equal(Count * SharedObjectHome.TicketBytes, Length);

            for (int Index = 0; Index < Count; Index++)
            {
                ulong Ticket = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.AsSpan(Index * SharedObjectHome.TicketBytes));
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Launched, Launch, Ticket, Records[Index].Id, Records[Index].Generation));
            }
        }

        private static int WriteCaller(byte[] Buffer, int BodyBytes)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, CreatorMain.ProcessId);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.AsSpan(4), CreatorMain.ThreadId);
            Buffer.AsSpan(CallerBytes, SharedObjectHome.LaunchHeaderBytes).Clear();
            return CallerBytes + BodyBytes;
        }

        private NTSTATUS RedeemAsMember(in MemberIncarnation Sender, byte[] Buffer, ulong Ticket, in SharedElement Record)
        {
            int Bytes = WriteCaller(Buffer, SharedObjectHome.LaunchHeaderBytes + SharedObjectHome.RedeemBytes);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.AsSpan(CallerBytes), 1);
            SharedObjectHome.EncodeRedeem(Buffer.AsSpan(CallerBytes + SharedObjectHome.LaunchHeaderBytes), Ticket, new SharedEventKey(Record.Id, Record.Generation, _table.Epoch));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Sender, SessionOperation.ObjectRedeem, 0, 0, Buffer.AsSpan(0, Bytes), Buffer, out _,
                out int Length));
            Assert.Equal(4, Length);
            return (NTSTATUS)BinaryPrimitives.ReadUInt32LittleEndian(Buffer);
        }

        // The member stands behind the records, where the tickets of the answer land in a mailbox buffer.
        [Fact]
        public void ExportForAMemberNamesItBehindTheRecords()
        {
            const int Count = 3;
            int RecordsEnd = SharedObjectHome.LaunchHeaderBytes + Count * SharedObjectHome.RecordBytes;
            byte[] Buffer = new byte[CallerBytes + RecordsEnd + SharedObjectHome.MemberBytes];
            SharedElement[] Records = Publish(Buffer, Count);

            int Bytes = WriteCaller(Buffer, RecordsEnd + SharedObjectHome.MemberBytes);
            Span<byte> Body = Buffer.AsSpan(CallerBytes);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Count);
            for (int Index = 0; Index < Count; Index++)
                SharedObjectHome.EncodeRecord(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RecordBytes), Records[Index].Id, Records[Index].Generation);

            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectExport, 0, unchecked((ulong)long.MaxValue),
                Buffer.AsSpan(0, CallerBytes + RecordsEnd), Buffer, out _, out _));

            SharedObjectHome.EncodeMember(Body.Slice(RecordsEnd), Launched);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectExport, 0, unchecked((ulong)long.MaxValue),
                Buffer.AsSpan(0, Bytes), Buffer, out _, out int Length));
            Assert.Equal(Count * SharedObjectHome.TicketBytes, Length);

            ulong[] Tickets = new ulong[Count];
            for (int Index = 0; Index < Count; Index++)
                Tickets[Index] = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.AsSpan(Index * SharedObjectHome.TicketBytes));

            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, RedeemAsMember(Creator, Buffer, Tickets[0], Records[0]));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, RedeemAsMember(Launched, Buffer, Tickets[0], Records[0]));

            // An end with no spawn token names one ticket, and only its writer ends it.
            int EndBytes = WriteCaller(Buffer, 0);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Launched, SessionOperation.ObjectEndTickets, 0, Tickets[1], Buffer.AsSpan(0, EndBytes),
                Buffer, out _, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectEndTickets, 0, Tickets[2], Buffer.AsSpan(0, EndBytes),
                Buffer, out _, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, RedeemAsMember(Launched, Buffer, Tickets[1], Records[1]));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, RedeemAsMember(Launched, Buffer, Tickets[2], Records[2]));
        }

        // The record of the answer lands where the state of the request stood.
        [Fact]
        public void PublishOfAMutexCarriesItsState()
        {
            byte[] Buffer = new byte[CallerBytes + SharedObjectHome.MutexStateBytes];
            int Bytes = WriteCaller(Buffer, SharedObjectHome.MutexStateBytes);
            SharedObjectHome.EncodeMutexState(Buffer.AsSpan(CallerBytes), 77, 5, 2, false);
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Mutex, 0,
                Buffer.AsSpan(0, Bytes - 1), Buffer, out _, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Mutex, 0,
                Buffer.AsSpan(0, Bytes), Buffer, out ulong Epoch, out int Length));
            Assert.Equal(SharedObjectHome.RecordBytes, Length);
            Assert.Equal(_table.Epoch, Epoch);

            int Id = BinaryPrimitives.ReadInt32LittleEndian(Buffer);
            uint Generation = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.AsSpan(4));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(new SharedOwner(Creator, CreatorMain.ProcessId, 77), Id, Generation, out SharedMutexState State));
            Assert.Equal(new SharedMutexState(-1, true, false, CreatorMain.ProcessId, 77), State);
        }

        [Theory]
        [InlineData(0u, 1, false)]
        [InlineData(77u, 0, false)]
        [InlineData(77u, 1, true)]
        [InlineData(77u, -1, false)]
        public void PublishOfAMutexRefusesAStateThatCannotBe(uint OwnerThread, int Recursion, bool Abandoned)
        {
            byte[] Buffer = new byte[CallerBytes + SharedObjectHome.MutexStateBytes];
            int Bytes = WriteCaller(Buffer, SharedObjectHome.MutexStateBytes);
            SharedObjectHome.EncodeMutexState(Buffer.AsSpan(CallerBytes), OwnerThread, 0, Recursion, Abandoned);
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectPublish, (ulong)SharedObjectKind.Mutex, 0,
                Buffer.AsSpan(0, Bytes), Buffer, out _, out _));
            Assert.True(_table.IsEmpty);
        }

        // The mark that a handle arrived is one body byte of the end request.
        [Fact]
        public void ADeliveredTicketStaysWhenItsWriterIsSwept()
        {
            const int Count = 2;
            int RecordsEnd = SharedObjectHome.LaunchHeaderBytes + Count * SharedObjectHome.RecordBytes;
            byte[] Buffer = new byte[CallerBytes + RecordsEnd + SharedObjectHome.MemberBytes];
            SharedElement[] Records = Publish(Buffer, Count);

            int Bytes = WriteCaller(Buffer, RecordsEnd + SharedObjectHome.MemberBytes);
            Span<byte> Body = Buffer.AsSpan(CallerBytes);
            BinaryPrimitives.WriteInt32LittleEndian(Body, Count);
            for (int Index = 0; Index < Count; Index++)
                SharedObjectHome.EncodeRecord(Body.Slice(SharedObjectHome.LaunchHeaderBytes + Index * SharedObjectHome.RecordBytes), Records[Index].Id, Records[Index].Generation);
            SharedObjectHome.EncodeMember(Body.Slice(RecordsEnd), Launched);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectExport, 0, unchecked((ulong)long.MaxValue),
                Buffer.AsSpan(0, Bytes), Buffer, out _, out _));
            ulong Arrived = BinaryPrimitives.ReadUInt64LittleEndian(Buffer);
            ulong InFlight = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.AsSpan(SharedObjectHome.TicketBytes));

            int EndBytes = WriteCaller(Buffer, 1);
            Buffer[CallerBytes] = SharedObjectHome.TicketDelivered;
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, SharedObjectHome.Serve(_table, Creator, SessionOperation.ObjectEndTickets, 0, Arrived, Buffer.AsSpan(0, EndBytes),
                Buffer, out _, out _));

            _table.Sweep(Creator);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, RedeemAsMember(Launched, Buffer, InFlight, Records[1]));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, RedeemAsMember(Launched, Buffer, Arrived, Records[0]));
        }
    }
}
