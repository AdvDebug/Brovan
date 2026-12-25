using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // An open of \Connect with the attach attribute. The process parameters of the target name the console.
    internal static class ConsoleAttach
    {
        private const int MaxLocationBytes = 0x400;

        private enum Found : ulong
        {
            Own,
            OwnHidden,
            Served,
        }

        internal static NTSTATUS Start(BinaryEmulator Instance, uint ProcessId, in ConsoleOpen Open, byte[] ServerData)
        {
            if (ProcessId == Instance.WinHelper.PID)
            {
                byte[] Location = new byte[MaxLocationBytes];
                NTSTATUS Status = Answer(Instance, Location, out ulong Kind, out int Bytes);
                return Status == NTSTATUS.STATUS_SUCCESS ? Join(Instance, in Open, ServerData, (Found)Kind, Location.AsSpan(0, Bytes), null) : Status;
            }

            List<SessionMember> Members = new List<SessionMember>(GuestSession.SlotCount);
            GuestSession.ListLive(Members);
            foreach (SessionMember Member in Members)
            {
                if (Member.Process.ProcessId != ProcessId)
                    continue;

                // One that has not started has no console yet.
                return Member.Started
                    ? RemoteCalls.Start(Instance, new Question(RemoteGuestProcess.ForQuery(ProcessId, Member.Incarnation, Instance), in Open, ServerData))
                    : NTSTATUS.STATUS_INVALID_HANDLE;
            }

            // A process that only the list has shares Brovan's own console.
            return WinSysHelper.FindProcessById(Instance.WinHelper.GetProcessList(), ProcessId, out _) is { Remote: null }
                ? Join(Instance, in Open, ServerData, Found.Own, default, null)
                : NTSTATUS.STATUS_INVALID_CID;
        }

        // Runs in the target.
        internal static NTSTATUS Answer(BinaryEmulator Instance, Span<byte> Location, out ulong Kind, out int Bytes)
        {
            Kind = 0;
            Bytes = 0;
            NTSTATUS Status = ConsoleDriver.FindConnection(Instance, null, out WinFile Connection);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ConsoleFile.Of(Connection) is not ConsoleFile Served)
            {
                Kind = (ulong)(HostTerminal.IsHidden ? Found.OwnHidden : Found.Own);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Kind = (ulong)Found.Served;
            return Encoding.UTF8.TryGetBytes(Served.Console.Record.Location, Location, out Bytes) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
        }

        private static NTSTATUS Join(BinaryEmulator Instance, in ConsoleOpen Open, byte[] ServerData, Found Kind, ReadOnlySpan<byte> Location, ParkedIoRequest Waiter)
        {
            if (Kind == Found.Served)
            {
                ConsoleConnection Console = GuestSession.OwnSlot < 0 ? null : Instance.WinHelper.MakeConsoles().Open(Encoding.UTF8.GetString(Location));
                return Console == null ? NTSTATUS.STATUS_PIPE_DISCONNECTED : ConsoleOpenWait.Connect(Instance, Console, in Open, ServerData, Waiter);
            }

            if (HostTerminal.TryUse(Kind == Found.OwnHidden, Instance.WinHelper.ReadOemCodePage))
                return ConsoleDriver.Publish(Instance, in Open, ConsoleObjectKind.Connect);

            Utils.LogError("[Console] This process has used Brovan's own console and cannot change to a hidden one, or back.");
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }

        private sealed class Question : RemoteCall
        {
            private readonly ConsoleOpen Open;
            private readonly byte[] ServerData;

            internal Question(RemoteGuestProcess Target, in ConsoleOpen Open, byte[] ServerData)
                : base(Target, SessionOperation.QueryConsole, 0, 0, Array.Empty<byte>(), MaxLocationBytes)
            {
                this.Open = Open;
                this.ServerData = ServerData;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                NTSTATUS Final = StatusOf(Outcome, Status);
                if (LostThread || Final != NTSTATUS.STATUS_SUCCESS)
                    return Final;

                Final = Join(Instance, in Open, ServerData, (Found)Result, Answer, this);
                EndsLater = Final == NTSTATUS.STATUS_PENDING;
                return Final;
            }
        }
    }
}
