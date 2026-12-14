using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ProcessIdentityTests
    {
        private const uint SharedId = 4242;

        [Fact]
        public void RegisteredMeansTheSameObject()
        {
            WinProcess Registered = new WinProcess { PID = SharedId };
            WinProcess Stale = new WinProcess { PID = SharedId };
            List<WinProcess> Processes = new List<WinProcess> { new WinProcess { PID = 4 }, Registered };

            Assert.True(WinSysHelper.IsRegisteredProcess(Processes, Registered));
            Assert.False(WinSysHelper.IsRegisteredProcess(Processes, Stale));
            Assert.False(WinSysHelper.IsRegisteredProcess(Processes, null));
        }

        [Fact]
        public void LookupByIdFindsTheLocalEntry()
        {
            WinProcess Target = new WinProcess { PID = SharedId };
            List<WinProcess> Processes = new List<WinProcess> { new WinProcess { PID = 4 }, Target };

            Assert.Same(Target, WinSysHelper.FindProcessById(Processes, SharedId, out WinProcess Ended));
            Assert.Null(Ended);
        }

        [Fact]
        public void LookupByIdKeepsAnExitedLocalProcess()
        {
            WinProcess Target = new WinProcess { PID = SharedId };
            Target.MarkExited(1);
            List<WinProcess> Processes = new List<WinProcess> { Target };

            Assert.Same(Target, WinSysHelper.FindProcessById(Processes, SharedId, out WinProcess Ended));
            Assert.Null(Ended);
        }

        [Fact]
        public void LookupByIdFindsNothingForAnUnknownId()
        {
            List<WinProcess> Processes = new List<WinProcess> { new WinProcess { PID = 4 } };

            Assert.Null(WinSysHelper.FindProcessById(Processes, SharedId, out WinProcess Ended));
            Assert.Null(Ended);
        }

        [Fact]
        public void AnIdStaysRegisteredWhileAnotherEntryHasIt()
        {
            WinProcess Old = new WinProcess { PID = SharedId, MainThreadId = 100 };
            WinProcess New = new WinProcess { PID = SharedId, MainThreadId = 200 };
            List<WinProcess> Processes = new List<WinProcess> { Old, New };

            Processes.Remove(Old);

            Assert.True(WinSysHelper.IsRegisteredProcess(Processes, New));
            Assert.True(WinSysHelper.IsProcessIdRegistered(Processes, SharedId));
            Assert.True(WinSysHelper.IsProcessIdRegistered(Processes, 200));
            Assert.False(WinSysHelper.IsProcessIdRegistered(Processes, 100));
        }

        [Fact]
        public void AJobKeepsEachMemberObjectOnce()
        {
            WinProcess Old = new WinProcess { PID = SharedId };
            WinProcess New = new WinProcess { PID = SharedId };
            WinJob Job = new WinJob();

            Job.AddMember(Old);
            Job.AddMember(Old);
            Job.AddMember(New);

            Assert.Equal(2, Job.Members.Count);
            Assert.Same(Old, Job.Members[0]);
            Assert.Same(New, Job.Members[1]);
        }

        [Fact]
        public void TwoProcessesWithOneIdHaveDifferentObjectIds()
        {
            WinProcess Old = new WinProcess { PID = SharedId };
            WinProcess New = new WinProcess { PID = SharedId };

            Assert.NotEqual(Old.ObjectId, New.ObjectId);
        }

        [Fact]
        public void ObjectIdDoesNotFollowTheProcessId()
        {
            WinProcess Process = new WinProcess();
            string Before = Process.ObjectId;

            Process.PID = SharedId;

            Assert.Equal(Before, Process.ObjectId);
        }
    }
}
