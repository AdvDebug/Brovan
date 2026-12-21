using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    // A named record ends at its last holder, in each way a holder ends: the last close, the end of the process and a
    // home that hands the table over.
    public sealed class NamedRecordLifetimeTests
    {
        private const string Name = @"\Sessions\1\BaseNamedObjects\_Lifetime";

        private static readonly MemberIncarnation Parent = new MemberIncarnation(0, 0x10, 1);
        private static readonly MemberIncarnation Child = new MemberIncarnation(1, 0x20, 2);
        private static readonly SharedOwner ParentMain = new SharedOwner(Parent, 100, 1000);
        private static readonly SharedOwner ChildMain = new SharedOwner(Child, 200, 2000);

        private SharedObjectTable _table = new SharedObjectTable(static () => 1000, static _ => true, 8);

        private SharedElement Hold(in SharedOwner Caller, SharedObjectKind Kind, SharedDisposition Disposition, in SharedCreation Creation = default)
        {
            Assert.Equal(NTSTATUS.STATUS_SUCCESS,
                _table.CreateOrOpen(Caller, 0, Kind, Name, true, Disposition, Creation, out SharedObjectTable.Record Found, out ulong Reservation));
            _table.Commit(Caller.Member, Reservation);
            return new SharedElement(Kind, Found.Id, Found.Generation);
        }

        private void HandOver()
        {
            using MemoryStream Stream = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Stream, System.Text.Encoding.UTF8, true))
                _table.Save(Writer);

            Stream.Position = 0;
            using BinaryReader Reader = new BinaryReader(Stream);
            SharedObjectTable Previous = _table;
            _table = SharedObjectTable.Load(Reader, static () => 1000, static _ => true, 8);
            Previous.ReleaseSectionMappings();
            Assert.NotNull(_table);
        }

        [Fact]
        public void ANamedEventEndsAtTheLastClose()
        {
            SharedElement Event = Hold(ParentMain, SharedObjectKind.Event, SharedDisposition.Create);
            Assert.Equal(Event, Hold(ChildMain, SharedObjectKind.Event, SharedDisposition.Open));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, Event.Id, Event.Generation));
            Assert.Equal(SharedObjectKind.Event, _table.LookupKind(Name, true));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Event.Id, Event.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, Event.Id, Event.Generation, true, out _));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ANamedEventEndsWhenItsLastHolderEnds()
        {
            SharedElement Event = Hold(ParentMain, SharedObjectKind.Event, SharedDisposition.Create);
            Hold(ChildMain, SharedObjectKind.Event, SharedDisposition.Open);

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Event, _table.LookupKind(Name, true));

            _table.Sweep(Child);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.NotEqual(Event, Hold(ParentMain, SharedObjectKind.Event, SharedDisposition.Create));
        }

        [Fact]
        public void ANamedEventKeepsItsNameItsStateAndItsHoldersAcrossAHandover()
        {
            SharedElement Event = Hold(ParentMain, SharedObjectKind.Event, SharedDisposition.Create, new SharedCreation(ManualReset: true, Signaled: true));
            Hold(ChildMain, SharedObjectKind.Event, SharedDisposition.Open);

            HandOver();

            Assert.Equal(SharedObjectKind.Event, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ChildMain, 0, new[] { Event }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ChildMain, 0, new[] { Event }, false));

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Event, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Event.Id, Event.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        private static SharedCreation SectionState(GuestSharedMemory Memory)
            => new SharedCreation(Section: new SharedSection(Memory.Location, 0x3000, 0x04, 0x08000000, null));

        [Fact]
        public void ANamedSectionEndsAtTheLastClose()
        {
            using GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            SharedCreation Creation = SectionState(Maker);
            SharedElement Section = Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, Creation);
            Assert.Equal(Section, Hold(ChildMain, SharedObjectKind.Section, SharedDisposition.Open));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, Section.Id, Section.Generation));
            Assert.Equal(Section, Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Open));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, Section.Id, Section.Generation));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Section.Id, Section.Generation));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND,
                _table.CreateOrOpen(ParentMain, 0, SharedObjectKind.Section, Name, true, SharedDisposition.Open, default, out _, out _));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ANamedSectionEndsWhenItsLastHolderEnds()
        {
            using GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            SharedCreation Creation = SectionState(Maker);
            SharedElement Section = Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, Creation);
            Hold(ChildMain, SharedObjectKind.Section, SharedDisposition.Open);

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Section, _table.LookupKind(Name, true));

            _table.Sweep(Child);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.NotEqual(Section, Hold(ChildMain, SharedObjectKind.Section, SharedDisposition.Create, Creation));
            _table.Sweep(Child);
        }

        [Fact]
        public void ANamedSectionKeepsItsMemoryAndItsHoldersAcrossAHandover()
        {
            using GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            SharedCreation Creation = SectionState(Maker);
            SharedElement Section = Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, Creation);
            Hold(ChildMain, SharedObjectKind.Section, SharedDisposition.Open);

            HandOver();

            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_EXISTS,
                _table.CreateOrOpen(ChildMain, 0, SharedObjectKind.Section, Name, true, SharedDisposition.OpenIf, default, out SharedObjectTable.Record Found, out ulong Again));
            _table.Unreserve(Child, Again);
            Assert.Equal(Creation.Section.Location, Found.Section.Location);
            Assert.Equal(Creation.Section.Size, Found.Section.Size);
            Assert.Equal(Creation.Section.Protection, Found.Section.Protection);
            Assert.Equal(Creation.Section.Attributes, Found.Section.Attributes);

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Section, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Section.Id, Section.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        private static readonly SharedCreation SemaphoreState = new SharedCreation(Count: 1, Maximum: 2);

        [Fact]
        public void ANamedSemaphoreEndsAtTheLastClose()
        {
            SharedElement Semaphore = Hold(ParentMain, SharedObjectKind.Semaphore, SharedDisposition.Create, SemaphoreState);
            Assert.Equal(Semaphore, Hold(ChildMain, SharedObjectKind.Semaphore, SharedDisposition.Open));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, Semaphore.Id, Semaphore.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.ReleaseSemaphore(Child, Semaphore.Id, Semaphore.Generation, 1, out int Previous));
            Assert.Equal(1, Previous);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Semaphore.Id, Semaphore.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.ReleaseSemaphore(Child, Semaphore.Id, Semaphore.Generation, 1, out _));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ANamedSemaphoreEndsWhenItsLastHolderEnds()
        {
            SharedElement Semaphore = Hold(ParentMain, SharedObjectKind.Semaphore, SharedDisposition.Create, SemaphoreState);
            Hold(ChildMain, SharedObjectKind.Semaphore, SharedDisposition.Open);

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Semaphore, _table.LookupKind(Name, true));

            _table.Sweep(Child);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.NotEqual(Semaphore, Hold(ChildMain, SharedObjectKind.Semaphore, SharedDisposition.Create, SemaphoreState));
        }

        [Fact]
        public void ANamedSemaphoreKeepsItsCountAndItsHoldersAcrossAHandover()
        {
            SharedElement Semaphore = Hold(ParentMain, SharedObjectKind.Semaphore, SharedDisposition.Create, SemaphoreState);
            Hold(ChildMain, SharedObjectKind.Semaphore, SharedDisposition.Open);

            HandOver();

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.QuerySemaphore(Child, Semaphore.Id, Semaphore.Generation, out int Count, out int Maximum));
            Assert.Equal(1, Count);
            Assert.Equal(2, Maximum);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ChildMain, 0, new[] { Semaphore }, false));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ChildMain, 0, new[] { Semaphore }, false));

            _table.Sweep(Parent);
            Assert.Equal(SharedObjectKind.Semaphore, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Semaphore.Id, Semaphore.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public unsafe void AnOpenReservationKeepsSectionMemoryAcrossAHandover(bool Commit)
        {
            using GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            Assert.NotNull(Maker);
            *(byte*)Maker.Pointer = 0x5A;
            string Location = Maker.Location;
            if (OperatingSystem.IsWindows())
                Assert.Null(Maker.BackingFile);
            SharedCreation Creation = SectionState(Maker);
            SharedElement Section = Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, Creation);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.CreateOrOpen(ChildMain, 0, SharedObjectKind.Section, Name, true,
                SharedDisposition.Open, default, out _, out ulong Reservation));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.CreateOrOpen(ChildMain, 0, SharedObjectKind.Section, Name, true,
                SharedDisposition.Open, default, out _, out ulong Second));

            _table.Sweep(Parent);
            Maker.Dispose();
            _table.Unreserve(Child, Second);
            HandOver();

            if (Commit)
            {
                using GuestSharedMemory Opener = GuestSharedMemory.Open(Location, 0x3000);
                Assert.NotNull(Opener);
                _table.Commit(Child, Reservation);
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, Section.Id, Section.Generation));
                Assert.Equal(0x5A, *(byte*)Opener.Pointer);
            }
            else
            {
                _table.Unreserve(Child, Reservation);
            }

            Assert.True(_table.IsEmpty);
            Assert.Null(GuestSharedMemory.Open(Location, 0x3000));
        }

        [Fact]
        public void AFailedReopenEndsOnlyTheMissingSection()
        {
            if (!OperatingSystem.IsWindows())
                return;

            using GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            SharedElement Section = Hold(ParentMain, SharedObjectKind.Section, SharedDisposition.Create, SectionState(Maker));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.CreateOrOpen(ChildMain, 0, SharedObjectKind.Section, Name, true,
                SharedDisposition.Open, default, out _, out ulong Reservation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.CreateOrOpen(ChildMain, 0, SharedObjectKind.Event, Name + "Event", true,
                SharedDisposition.Create, default, out _, out ulong Other));

            Maker.Dispose();
            _table.ReleaseSectionMappings();
            HandOver();
            _table.Commit(Child, Reservation);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Close(Parent, Section.Id, Section.Generation));
            Assert.Equal(SharedObjectKind.Event, _table.LookupKind(Name + "Event", true));
            _table.Unreserve(Child, Other);
            Assert.True(_table.IsEmpty);
        }

        // NT: the views keep the memory of a section after its name went. The memory of a named section opens by its
        // location while any process maps it, also after the process that made it let go.
        [Fact]
        public unsafe void TheMemoryOfANamedSectionOutlivesItsMaker()
        {
            GuestSharedMemory Maker = GuestSharedMemory.Create(0x3000, Lasting: true);
            Assert.NotNull(Maker);
            string Location = Maker.Location;
            *(byte*)Maker.Pointer = 0x5A;

            GuestSharedMemory Opener = GuestSharedMemory.Open(Location, 0x3000);
            Assert.NotNull(Opener);
            Maker.Dispose();

            GuestSharedMemory Later = GuestSharedMemory.Open(Location, 0x3000);
            Assert.NotNull(Later);
            Assert.Equal(0x5A, *(byte*)Later.Pointer);
            Assert.Null(GuestSharedMemory.Open(Location, 0x4000));

            Opener.Dispose();
            Later.Dispose();
            Assert.Null(GuestSharedMemory.Open(Location, 0x3000));
        }
    }
}
