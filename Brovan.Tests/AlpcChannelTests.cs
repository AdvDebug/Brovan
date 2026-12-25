using System.Buffers.Binary;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Settings;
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
            WinPort Port = new WinPort { Queue = new AlpcServerQueue() };
            Server = Connect(Port, new AlpcRemotePeer { Channel = Opened, PeerSlot = -1, PeerHolder = GuestSession.OwnHolder });
            Port.ServerQueue.Connections.Add(Server);
            for (uint Id = 1; Id <= Requests; Id++)
                Client.AwaitingReply.Add(new AlpcMessage { MessageId = Id, HostReply = (Status, _, _) => Answers.Add(Status) });
        }

        private static AlpcConnection Connect(WinPort Port, AlpcRemotePeer Peer)
        {
            AlpcConnection Connection = new AlpcConnection
            {
                ConnectionPort = Port,
                Remote = Peer,
                State = AlpcConnectionState.Connected,
                ClientReachable = true,
                Host = new AlpcHost(),
                Client = new AlpcSecurityContext(),
            };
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

        // Answers from the last request to the first, each with the number of its request.
        private sealed class LateServer : AlpcLaterServer
        {
            internal readonly List<(AlpcHostRequest Request, byte[] Data)> Kept = new();
            internal readonly List<byte[]> Posted = new();

            internal override int RingBytes => 0x20000;

            internal override bool Connect(BinaryEmulator Instance, AlpcConnection Connection, ReadOnlySpan<byte> Data, out byte[] Reply, out object State)
            {
                Reply = null;
                State = null;
                return true;
            }

            internal override void Receive(BinaryEmulator Instance, AlpcConnection Connection, AlpcHostRequest Request, ReadOnlySpan<byte> Data)
            {
                if (Request == null)
                    Posted.Add(Data.ToArray());
                else
                    Kept.Add((Request, Data.ToArray()));
            }

            internal override void Disconnected(BinaryEmulator Instance, AlpcConnection Connection)
            {
            }
        }

        private LateServer AnswerLater()
        {
            LateServer Late = new();
            Server.ConnectionPort.HostServer = Late;
            Server.Remote.Waiting = new Queue<byte[]>();
            Client.Remote.Waiting = new Queue<byte[]>();
            Client.AwaitingReply.Clear();
            return Late;
        }

        private static byte[] Message(int Number, int Length)
        {
            byte[] Data = new byte[Length];
            Data.AsSpan().Fill((byte)Number);
            return Data;
        }

        [Fact]
        public void LaterAnswersWaitForRoomAndKeepTheirOrder()
        {
            LateServer Late = AnswerLater();
            List<byte[]> Seen = new();
            for (int Number = 0; Number < 60; Number++)
            {
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, AlpcMessaging.SendHost(null, Client, Message(Number, 40), default, (Status, Reply, _) =>
                {
                    Assert.Equal(NTSTATUS.STATUS_SUCCESS, Status);
                    Seen.Add(Reply.ToArray());
                }));
            }

            Pump();
            Assert.Equal(60, Late.Kept.Count);
            Assert.Empty(Seen);

            for (int Number = 59; Number >= 0; Number--)
            {
                Assert.Equal(Message(Number, 40), Late.Kept[Number].Data);
                Assert.True(Late.Kept[Number].Request.Answer(Message(Number, 0x8000)));
                Assert.False(Late.Kept[Number].Request.Answer(default));
            }

            Assert.True(Server.Remote.WaitingBytes > 0);
            while (Seen.Count < 60)
            {
                int Before = Seen.Count;
                Pump();
                Assert.True(Seen.Count > Before);
            }

            Assert.Equal(Enumerable.Range(0, 60).Reverse().Select(static Number => Message(Number, 0x8000)), Seen);
            Assert.Equal(0, Server.Remote.WaitingBytes);
        }

        [Fact]
        public void OnlyARequestIsRefusedForWantOfRoom()
        {
            LateServer Late = AnswerLater();
            int Sent = 0;
            while (AlpcMessaging.SendHost(null, Client, Message(Sent, 0x8000), default, static (_, _, _) => { }) == NTSTATUS.STATUS_SUCCESS)
                Sent++;

            Assert.InRange(Sent * 0x8000L, MemoryBudget.AlpcWaitingBytes, MemoryBudget.AlpcWaitingBytes + 0x100000 + 0x8000);
            Assert.True(AlpcMessaging.PostHost(null, Client, Message(7, 0x8000)));
            while (Client.Remote.WaitingBytes != 0)
                Pump();
            Pump();

            Assert.Equal(Sent, Late.Kept.Count);
            Assert.Equal(Message(7, 0x8000), Assert.Single(Late.Posted));
        }

        [Fact]
        public void AClosedHostPortEndsTheOpenRequests()
        {
            LateServer Late = AnswerLater();
            NTSTATUS Ended = NTSTATUS.STATUS_SUCCESS;
            AlpcMessaging.SendHost(null, Client, Message(1, 40), default, (Status, _, _) => Ended = Status);
            Pump();
            AlpcMessaging.CloseHostPort(null, Server.ConnectionPort);
            Pump();

            Assert.Equal(NTSTATUS.STATUS_MESSAGE_LOST, Ended);
            Assert.False(Late.Kept[0].Request.Answer(default));
            Assert.Equal(NTSTATUS.STATUS_PORT_DISCONNECTED, AlpcMessaging.SendHost(null, Client, Message(1, 40), default, static (_, _, _) => { }));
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
