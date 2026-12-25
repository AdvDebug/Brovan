using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    // Both ends of a channel lie in this process, and DrainRemote plays the pump of the client.
    public sealed class AlpcChannelTests : IDisposable
    {
        private const byte FrameReply = 5;
        private const int HeaderBytes = 48;
        private const int Requests = 70;
        private static ulong NextId = ((ulong)Environment.ProcessId << 32) + 1;

        private readonly AlpcConnection Client;
        private readonly AlpcConnection Server;
        private readonly List<NTSTATUS> Answers = new();

        public AlpcChannelTests()
        {
            AlpcChannel Made = AlpcChannel.Create(NextId++, 0);
            AlpcChannel Opened = AlpcChannel.OpenServerEnd(Made.Id, GuestSession.OwnHolder);
            Assert.NotNull(Opened);

            Client = Connect(new WinPort { IsRemote = true }, new AlpcRemotePeer { Channel = Made, IsClient = true, PeerSlot = -1, PeerHolder = GuestSession.OwnHolder });
            Server = Connect(new WinPort { Queue = new AlpcServerQueue() }, new AlpcRemotePeer { Channel = Opened, PeerSlot = -1, PeerHolder = GuestSession.OwnHolder });
            for (uint Id = 1; Id <= Requests; Id++)
                Client.AwaitingReply.Add(new AlpcMessage { MessageId = Id, HostReply = (Status, _, _) => Answers.Add(Status) });
        }

        private static AlpcConnection Connect(WinPort Port, AlpcRemotePeer Peer)
        {
            AlpcConnection Connection = new AlpcConnection { ConnectionPort = Port, Remote = Peer, State = AlpcConnectionState.Connected, ClientReachable = true };
            AlpcMessaging.Track(Connection);
            return Connection;
        }

        public void Dispose()
        {
            AlpcMessaging.ReleasePeer(Client);
            AlpcMessaging.ReleasePeer(Server);
        }

        private bool TryAnswer(uint Id, int DataBytes)
        {
            byte[] Frame = new byte[HeaderBytes + DataBytes];
            Frame[0] = FrameReply;
            BinaryPrimitives.WriteUInt32LittleEndian(Frame.AsSpan(4), Id);
            BinaryPrimitives.WriteUInt16LittleEndian(Frame.AsSpan(42), (ushort)DataBytes);
            return Server.Remote.Outbound.TryWriteFrame(Frame);
        }

        private void Pump()
        {
            for (int Pass = 0; Pass < 4; Pass++)
                AlpcMessaging.DrainRemote(null);
        }

        [Fact]
        public void EveryFrameOfAPeerThatEndedIsRead()
        {
            for (uint Id = 1; Id < Requests; Id++)
                Assert.True(TryAnswer(Id, 16));
            Client.Remote.PeerEnded = true;

            Pump();

            Assert.Equal(Requests, Answers.Count);
            Assert.All(Answers.Take(Requests - 1), static Status => Assert.Equal(NTSTATUS.STATUS_SUCCESS, Status));
            Assert.Equal(NTSTATUS.STATUS_MESSAGE_LOST, Answers[^1]);
            Assert.True(Client.Remote.Released);
        }

        [Fact]
        public void ACloseBehindAFullRingArrives()
        {
            uint Id = 1;
            while (TryAnswer(Id, 0xF000))
                Id++;
            while (Server.Remote.Outbound.Free >= HeaderBytes + 4)
                Assert.True(TryAnswer(Id++, Math.Min(Server.Remote.Outbound.Free - HeaderBytes - 4, 0xF000)));
            int Written = (int)Id - 1;
            Assert.InRange(Written, 2, Requests - 1);

            AlpcMessaging.CloseServer(null, Server);
            Pump();

            Assert.Equal(Requests, Answers.Count);
            Assert.Equal(Written, Answers.Count(static Status => Status == NTSTATUS.STATUS_SUCCESS));
            Assert.Equal(Requests - Written, Answers.Count(static Status => Status == NTSTATUS.STATUS_MESSAGE_LOST));
            Assert.True(Client.Remote.Released);
        }
    }
}
