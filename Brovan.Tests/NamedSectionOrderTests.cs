using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    // The order NT answers a create of a named section in, as tests/named_section_status.c measured it.
    public sealed class NamedSectionOrderTests : IDisposable
    {
        private const string Name = @"\Sessions\1\BaseNamedObjects\_Order";
        private const int CallerBytes = 8;
        private const uint SecCommit = 0x08000000;
        private const uint PageReadWrite = 0x04;

        private static readonly MemberIncarnation Parent = new MemberIncarnation(0, 0x10, 1);
        private static readonly MemberIncarnation Child = new MemberIncarnation(1, 0x20, 2);
        private static readonly SharedOwner ParentMain = new SharedOwner(Parent, 100, 1000);
        private static readonly SharedOwner ChildMain = new SharedOwner(Child, 200, 2000);

        private readonly SharedObjectTable _table = new SharedObjectTable(static () => 0, static _ => true, 8);

        private GuestSharedMemory _memory;

        private SharedSection Section(ulong Size, byte[] Descriptor = null)
        {
            _memory ??= GuestSharedMemory.Create(0x3000, Lasting: true);
            return new SharedSection(_memory.Location, Size, PageReadWrite, SecCommit, Descriptor);
        }

        public void Dispose()
        {
            _table.Sweep(Parent);
            _table.Sweep(Child);
            _memory?.Dispose();
        }

        private NTSTATUS Ask(in SharedOwner Caller, SharedObjectKind Kind, SharedDisposition Disposition, in SharedCreation Creation, out SharedObjectTable.Record Found)
        {
            NTSTATUS Status = _table.CreateOrOpen(Caller, 0, Kind, Name, true, Disposition, Creation, out Found, out ulong Reservation);
            if (Found != null)
                _table.Commit(Caller.Member, Reservation);
            return Status;
        }

        [Theory]
        [InlineData(SecCommit, false, 0ul, NTSTATUS.STATUS_INVALID_PARAMETER_4)]
        [InlineData(0x12345678u, false, 0x10000ul, NTSTATUS.STATUS_INVALID_PARAMETER_6)]
        [InlineData(SecCommit, false, 0x10000ul, NTSTATUS.STATUS_SUCCESS)]
        [InlineData(SecCommit, true, 0ul, NTSTATUS.STATUS_SUCCESS)]
        public void TheSizeAndTheAttributesAreCheckedBeforeTheName(uint Attributes, bool HasFile, ulong Size, NTSTATUS Expected)
            => Assert.Equal(Expected, NtCreateSection.CheckBeforeName(Attributes, HasFile, Size));

        [Fact]
        public void AnExistingNameAnswersItsOwnSectionAtItsOwnSize()
        {
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Ask(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, new SharedCreation(Section: Section(0x3000)), out _));

            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_EXISTS,
                Ask(ChildMain, SharedObjectKind.Section, SharedDisposition.OpenIf, new SharedCreation(Section: Section(0x10000)), out SharedObjectTable.Record Found));
            Assert.Equal(0x3000ul, Found.Section.Size);

            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_COLLISION,
                Ask(ChildMain, SharedObjectKind.Section, SharedDisposition.Create, new SharedCreation(Section: Section(0x10000)), out Found));
            Assert.Null(Found);
        }

        [Fact]
        public void AnotherKindAnswersTheTypeBeforeTheCollision()
        {
            Ask(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, new SharedCreation(Section: Section(0x3000)), out _);

            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, Ask(ChildMain, SharedObjectKind.Event, SharedDisposition.Open, default, out _));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, Ask(ChildMain, SharedObjectKind.Event, SharedDisposition.Create, default, out _));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, Ask(ChildMain, SharedObjectKind.Mutex, SharedDisposition.OpenIf, default, out _));
        }

        [Fact]
        public void ACreateWithNoMemoryToNameIsRefused()
        {
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, Ask(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, default, out _));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        // The mailbox gives a request one buffer: the input starts where the output starts.
        private NTSTATUS Serve(in MemberIncarnation Sender, SharedDisposition Disposition, in SharedCreation Creation, byte[] Buffer, out int Length)
        {
            int Bytes = SharedObjectHome.EncodeName(Buffer.AsSpan(CallerBytes), SharedObjectKind.Section, Disposition, true, Creation, Name, null);
            Assert.True(Bytes > 0);
            return SharedObjectHome.Serve(_table, Sender, SessionOperation.ObjectCreateOrOpen, 0, 0, Buffer.AsSpan(0, CallerBytes + Bytes), Buffer, out _, out Length);
        }

        [Fact]
        public void AnOpenerGetsWhatTheCreatorsSectionKeeps()
        {
            byte[] Descriptor = { 1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
            byte[] Buffer = new byte[CallerBytes + SharedObjectHome.MaxSectionAnswerBytes];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Serve(Parent, SharedDisposition.Create, new SharedCreation(Section: Section(0x3000, Descriptor)), Buffer, out _));

            Array.Clear(Buffer);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Serve(Child, SharedDisposition.Open, default, Buffer, out int Length));
            Assert.True(SharedObjectHome.TryReadOpenName(Buffer.AsSpan(0, Length), out string KeptName, out int StateOffset));
            Assert.Equal(Name, KeptName);
            Assert.True(SharedObjectHome.TryDecodeSection(Buffer.AsSpan(StateOffset, Length - StateOffset), out SharedSection Kept));
            Assert.Equal(Section(0x3000).Location, Kept.Location);
            Assert.Equal(0x3000ul, Kept.Size);
            Assert.Equal(PageReadWrite, Kept.Protection);
            Assert.Equal(SecCommit, Kept.Attributes);
            Assert.Equal(Descriptor, Kept.Descriptor);
            Assert.Equal(_table.Epoch, BinaryPrimitives.ReadUInt64LittleEndian(Buffer.AsSpan(16)));
        }

        [Fact]
        public void AnAnswerThatDoesNotFitLeavesNoReservation()
        {
            byte[] Buffer = new byte[CallerBytes + SharedObjectHome.MaxSectionAnswerBytes];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Serve(Parent, SharedDisposition.Create, new SharedCreation(Section: Section(0x3000)), Buffer, out _));
            _table.Commit(Parent, BinaryPrimitives.ReadUInt64LittleEndian(Buffer.AsSpan(8)));

            int Bytes = SharedObjectHome.EncodeName(Buffer.AsSpan(CallerBytes), SharedObjectKind.Section, SharedDisposition.Open, true, default, Name, null);
            Assert.Equal(NTSTATUS.STATUS_BUFFER_TOO_SMALL, SharedObjectHome.Serve(_table, Child, SessionOperation.ObjectCreateOrOpen, 0, 0,
                Buffer.AsSpan(0, CallerBytes + Bytes), Buffer.AsSpan(0, SharedObjectHome.OpenAnswerBytes), out _, out _));

            _table.Sweep(Parent);
            Assert.True(_table.IsEmpty);
        }
    }
}
