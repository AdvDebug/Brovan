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
    }
}
