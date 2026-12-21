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
            _table = SharedObjectTable.Load(Reader, static () => 1000, static _ => true, 8);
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
    }
}
