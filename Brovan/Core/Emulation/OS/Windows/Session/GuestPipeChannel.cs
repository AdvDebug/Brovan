using System;
using System.Diagnostics;
using System.Linq;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal readonly record struct PipeProcess(uint ProcessId, uint SessionId)
    {
        internal static PipeProcess Of(BinaryEmulator Instance)
            => new PipeProcess(Instance.WinHelper.PID, Instance.WinHelper.OwnProcess.GetPrimaryToken().SessionId);
    }

    // NT keeps these on the pipe. Its first instance sets them, and every later instance shares them.
    internal readonly record struct PipeOrigin(PipeProcess Server, long DefaultTimeout);

    internal enum PipeAvailability
    {
        Absent,
        Busy,
        Listening,
    }

    // All ring state is in the mapped file, so an inherited end continues where its creator stopped. A frame is a
    // 32 bit length and the bytes. A lock word is the host process id in its high half and a request token below.
    internal sealed unsafe class GuestPipeChannel : IPendingIoSource, IDisposable
    {
        internal const uint StateFree = 0;
        internal const uint StateListening = 1;
        internal const uint StateConnected = 2;
        private const uint StateCreating = 3;
        private const uint StateDeleting = 4;
        private const uint StateDisconnected = 5;

        private const int FrameHeaderBytes = SessionRing.FrameHeaderBytes;

        private const uint HeaderMagic = 0x32505642;
        private const uint HeaderVersion = 7;

        private const int MagicOffset = 0x00;
        private const int VersionOffset = 0x04;
        private const int StateOffset = 0x08;
        private const int GenerationOffset = 0x0C;
        private const int PipeTypeOffset = 0x10;
        private const int MaxInstancesOffset = 0x14;
        private const int OutboundQuotaOffset = 0x18;
        private const int InboundQuotaOffset = 0x1C;
        private const int NameLengthOffset = 0x20;
        private const int NameOffset = 0x24;
        private const int MaxNameBytes = 0x200;
        private const int HolderSlots = 64;
        private const int ServerHoldersOffset = 0x240;
        private const int ClientHoldersOffset = ServerHoldersOffset + HolderSlots * SessionHolders.EntryBytes;
        private const int ServerProcessOffset = 0x640;
        private const int ClientProcessOffset = 0x648;
        private const int DefaultTimeoutOffset = 0x650;
        private const int ActivityOffset = 0x658;
        private const int TransitionOwnerOffset = 0x660;
        private const int CreatedOffset = 0x668;
        private const int ServerToClientOffset = 0x700;
        private const int ClientToServerOffset = 0x800;
        private const int DataOffset = 0x900;

        // The lock words follow the fields of SessionRing in each ring block.
        private const int WriteLockField = 0xC0;
        private const int ReadLockField = 0xC8;
        private const int WaitingReadField = 0xD0;

        // SessionWaiters of the processes that wait to read the ring and to write it.
        private const int ReadWaitersField = 0xD8;
        private const int WriteWaitersField = 0xE0;

        private const int MinCapacity = 0x1000;
        private const int MaxCapacity = 0x100000;
        private const int MaxInstanceCount = 64;
        internal const string PipeExtension = ".pipe";

        private static readonly uint OwnProcessId = (uint)Environment.ProcessId;

        private SessionMapping Mapping;
        private byte* Base;

        private readonly SessionRing Inbound;
        private readonly SessionRing Outbound;
        private readonly int HolderTable;
        private readonly int PeerHolderTable;
        private int HolderSlot = -1;
        private uint ClientGeneration;
        private bool Disposed;

        internal bool IsServer { get; }

        internal string GuestName { get; }

        internal string BackingPath { get; }

        private GuestPipeChannel(bool IsServer, string GuestName, string BackingPath, SessionMapping Mapping, int ServerToClient, int ClientToServer)
        {
            this.IsServer = IsServer;
            this.GuestName = GuestName;
            this.BackingPath = BackingPath;
            this.Mapping = Mapping;
            Base = Mapping.Base;

            SessionRing ServerToClientRing = new SessionRing(Base, ServerToClientOffset, DataOffset, ServerToClient);
            SessionRing ClientToServerRing = new SessionRing(Base, ClientToServerOffset, DataOffset + ServerToClient, ClientToServer);

            Outbound = IsServer ? ServerToClientRing : ClientToServerRing;
            Inbound = IsServer ? ClientToServerRing : ServerToClientRing;
            HolderTable = IsServer ? ServerHoldersOffset : ClientHoldersOffset;
            PeerHolderTable = IsServer ? ClientHoldersOffset : ServerHoldersOffset;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private uint ReadField(int Offset) => Volatile.Read(ref Unsafe.AsRef<uint>(Base + Offset));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void WriteField(int Offset, uint Value) => Volatile.Write(ref Unsafe.AsRef<uint>(Base + Offset), Value);

        private static uint ReadFieldAt(byte* From, int Offset) => Volatile.Read(ref Unsafe.AsRef<uint>(From + Offset));

        private static void WriteFieldAt(byte* At, int Offset, uint Value) => Volatile.Write(ref Unsafe.AsRef<uint>(At + Offset), Value);

        private static uint CompareExchangeAt(byte* At, int Offset, uint Value, uint Comparand)
            => Interlocked.CompareExchange(ref Unsafe.AsRef<uint>(At + Offset), Value, Comparand);

        // The state and the generation are one word. A decision that rests on the holders compares both, because another
        // process can take the instance in between and bring it back to the same state.
        private readonly record struct InstanceWord(uint State, uint Generation)
        {
            internal static InstanceWord ReadAt(byte* At)
            {
                ulong Word = Volatile.Read(ref Unsafe.AsRef<ulong>(At + StateOffset));
                return new InstanceWord((uint)Word, (uint)(Word >> 32));
            }

            private ulong Packed => (ulong)Generation << 32 | State;

            internal bool TryReplaceAt(byte* At, InstanceWord Next)
                => Interlocked.CompareExchange(ref Unsafe.AsRef<ulong>(At + StateOffset), Next.Packed, Packed) == Packed;
        }

        private static PipeProcess ReadProcessAt(byte* At, int Offset)
            => new PipeProcess(ReadFieldAt(At, Offset), ReadFieldAt(At, Offset + sizeof(uint)));

        private static void WriteProcessAt(byte* At, int Offset, PipeProcess Process)
        {
            WriteFieldAt(At, Offset + sizeof(uint), Process.SessionId);
            WriteFieldAt(At, Offset, Process.ProcessId);
        }

        private static PipeOrigin ReadOriginAt(byte* At)
            => new PipeOrigin(ReadProcessAt(At, ServerProcessOffset), Volatile.Read(ref Unsafe.AsRef<long>(At + DefaultTimeoutOffset)));

        bool IPendingIoSource.RingsDoorbell => true;

        // The changes of the pipe, and the ends of other processes, which close their ends without a word.
        long IPendingIoSource.Generation => Base == null ? 0 : ReadField(ActivityOffset) + GuestSession.MemberChanges;

        // A listen waits for a state, and a change of the state rings every mark.
        internal bool MarkWaiting(bool Reads, bool Writes)
        {
            if (Base == null)
                return false;

            return (Reads && SessionWaiters.Mark((ulong*)(Base + Inbound.Block + ReadWaitersField)))
                | (Writes && SessionWaiters.Mark((ulong*)(Base + Outbound.Block + WriteWaitersField)));
        }

        // After a change that can end a request of one kind.
        private void Announce(int Waiters)
        {
            Interlocked.Increment(ref Unsafe.AsRef<uint>(Base + ActivityOffset));
            SessionWaiters.Ring((ulong*)(Base + Waiters));
        }

        // After a change of the state or the end of an end.
        private void AnnounceToAll()
        {
            Interlocked.Increment(ref Unsafe.AsRef<uint>(Base + ActivityOffset));
            foreach (int Block in (ReadOnlySpan<int>)[Inbound.Block, Outbound.Block])
            {
                SessionWaiters.Ring((ulong*)(Base + Block + ReadWaitersField));
                SessionWaiters.Ring((ulong*)(Base + Block + WriteWaitersField));
            }
        }

        internal PipeProcess ServerProcess => Base == null ? default : ReadProcessAt(Base, ServerProcessOffset);

        // The process that opened the client end, until the server disconnects it.
        internal PipeProcess ClientProcess => Base == null ? default : ReadProcessAt(Base, ClientProcessOffset);

        internal uint PipeType => Base == null ? 0 : ReadField(PipeTypeOffset);

        internal uint MaximumInstances => Base == null ? 1 : ReadField(MaxInstancesOffset);

        private static int InstanceChanges;
        private (uint Count, long Tick, int Changes) Counted;

        // The count reads a file for each instance, so it is kept for one tick of the host clock.
        internal uint CurrentInstances
        {
            get
            {
                if (MaximumInstances == 1)
                    return 1;

                long Tick = Environment.TickCount64;
                int Changes = Volatile.Read(ref InstanceChanges);
                if (Counted.Count == 0 || Counted.Tick != Tick || Counted.Changes != Changes)
                    Counted = ((uint)LiveInstances(GuestName).Count, Tick, Changes);
                return Counted.Count;
            }
        }

        internal uint InboundQuota => Base == null ? 0 : ReadField(InboundQuotaOffset);

        internal uint OutboundQuota => Base == null ? 0 : ReadField(OutboundQuotaOffset);

        internal int InboundCapacity => Inbound.Capacity;

        private uint WriteQuota => IsServer ? OutboundQuota : InboundQuota;

        private long FreeQuota => (long)WriteQuota - Outbound.ReadField(SessionRing.PayloadField);

        internal bool OverQuota => Base != null && FreeQuota < 0;

        internal uint WriteSpace => Base == null ? 0 : PipeType == GuestNamedPipe.FILE_PIPE_MESSAGE_MODE
            ? (uint)Outbound.Free
            : (uint)Math.Max(0, FreeQuota - Outbound.ReadField(WaitingReadField) - Outbound.ReadField(SessionRing.WriteFrameRemainingField));

        // A disconnect moves the generation on, so an old client stays disconnected after a new one connects.
        internal uint ConnectedGeneration => ClientGeneration;

        internal uint CurrentConnection => Base == null ? 0 : ReadField(GenerationOffset);

        internal bool Disconnected => !IsServer && Base != null && ReadField(GenerationOffset) != ClientGeneration;

        internal bool Connected
        {
            get
            {
                if (Base == null || ReadField(StateOffset) != StateConnected)
                    return false;

                return IsServer || ReadField(GenerationOffset) == ClientGeneration;
            }
        }

        internal bool Listening => Base != null && ReadField(StateOffset) == StateListening;

        internal bool PeerClosed => Base == null || Disconnected || Inbound.IsBroken || !HasLiveHolder(PeerHolderTable);

        internal bool OutboundBroken => Base != null && Outbound.IsBroken;

        internal bool InboundBroken => Base != null && Inbound.IsBroken;

        internal int InboundPayload
        {
            get
            {
                if (Base == null)
                    return 0;

                long Payload = Math.Min(Inbound.ReadField(SessionRing.PayloadField), (uint)Inbound.Capacity);
                if (PipeType != GuestNamedPipe.FILE_PIPE_MESSAGE_MODE)
                    Payload += Inbound.ReadField(SessionRing.WriteFrameRemainingField);
                return (int)Math.Min(Payload, int.MaxValue);
            }
        }

        internal bool InboundHasBytes => Base != null && Inbound.Used() != 0;

        internal uint WrittenTo => Base == null ? 0 : Outbound.ReadField(SessionRing.WriteCursorField);

        // Whether the other end has read what was written up to this cursor.
        internal bool HasRead(uint Written) => Base == null || unchecked((int)(Outbound.ReadField(SessionRing.ReadCursorField) - Written)) >= 0;

        internal bool FitsOutbound(int PayloadBytes) => (long)PayloadBytes + FrameHeaderBytes <= Outbound.Capacity;

        private bool TryLock(int Field, ulong Token, out bool Stolen)
        {
            Stolen = false;
            if (Base == null)
                return false;

            ref ulong Word = ref Unsafe.AsRef<ulong>(Base + Field);
            ulong Mine = ((ulong)OwnProcessId << 32) | (uint)Token;
            ulong Current = Interlocked.CompareExchange(ref Word, Mine, 0);
            if (Current == 0 || Current == Mine)
                return true;

            // A lock holder also holds an end, and its holder entry tells whether it still runs.
            uint Holder = (uint)(Current >> 32);
            if (Holder == OwnProcessId || SessionHolders.HasLiveProcess(Base + ServerHoldersOffset, HolderSlots, Holder) ||
                SessionHolders.HasLiveProcess(Base + ClientHoldersOffset, HolderSlots, Holder))
                return false;

            if (Interlocked.CompareExchange(ref Word, Mine, Current) != Current)
                return false;

            Stolen = true;
            return true;
        }

        private void Unlock(int Field, ulong Token)
        {
            if (Base == null)
                return;

            ulong Mine = ((ulong)OwnProcessId << 32) | (uint)Token;
            Interlocked.CompareExchange(ref Unsafe.AsRef<ulong>(Base + Field), 0, Mine);
        }

        internal bool TryLockRead(ulong Token, int Length)
        {
            if (!TryLock(Inbound.Block + ReadLockField, Token, out _))
                return false;

            Inbound.WriteField(WaitingReadField, (uint)Length);
            return true;
        }

        // A request that ends hands the lock on. One that found nothing changed nothing for the others, and two of them that
        // told each other would never stop. A request that met its lock in that moment waits for the next full try.
        internal void UnlockRead(ulong Token, bool Ends)
        {
            if (Base == null || Disconnected)
                return;

            Inbound.WriteField(WaitingReadField, 0);
            Unlock(Inbound.Block + ReadLockField, Token);
            if (Ends)
                Announce(Inbound.Block + ReadWaitersField);
        }

        internal bool TryLockWrite(ulong Token)
        {
            if (!TryLock(Outbound.Block + WriteLockField, Token, out bool Stolen))
                return false;

            if (Stolen)
                AbandonWrite();

            return true;
        }

        internal void UnlockWrite(ulong Token, bool Ends)
        {
            if (Base == null || Disconnected)
                return;

            AbandonWrite();
            Unlock(Outbound.Block + WriteLockField, Token);
            if (Ends)
                Announce(Outbound.Block + WriteWaitersField);
        }

        private void AbandonWrite()
        {
            if (Outbound.ReadField(SessionRing.WriteFrameRemainingField) == 0)
                return;

            // Only a partial message leaves an incomplete frame.
            if (PipeType == GuestNamedPipe.FILE_PIPE_MESSAGE_MODE)
                Outbound.MarkBroken();
            else
                Outbound.WriteField(SessionRing.WriteFrameRemainingField, 0);

            Announce(Outbound.Block + ReadWaitersField);
        }

        // Byte mode takes whatever is queued, across frame boundaries.
        internal int ReadBytes(Span<byte> Destination, int Wanted, out bool More)
        {
            More = false;
            if (Base == null || Inbound.IsBroken)
                return 0;

            int Copied = 0;
            uint Before = Inbound.ReadField(SessionRing.ReadCursorField);
            while (Copied < Destination.Length)
            {
                int Available = Inbound.Used();
                if (Available == 0)
                    break;

                uint Cursor = Inbound.ReadField(SessionRing.ReadCursorField);
                uint Remaining = Inbound.ReadField(SessionRing.ReadFrameRemainingField);

                if (Remaining == 0)
                {
                    if (Available < FrameHeaderBytes)
                        break;

                    uint Length = Inbound.ReadLength(Cursor);
                    if (Length > MaxFrameBytes)
                    {
                        Inbound.MarkBroken();
                        break;
                    }

                    Inbound.WriteField(SessionRing.ReadFrameRemainingField, Length);
                    Inbound.WriteField(SessionRing.ReadCursorField, unchecked(Cursor + FrameHeaderBytes));
                    continue;
                }

                int Take = (int)Math.Min(Math.Min(Remaining, (uint)(Destination.Length - Copied)), (uint)Available);
                Inbound.CopyOut(Cursor, Destination.Slice(Copied, Take));
                Inbound.WriteField(SessionRing.ReadFrameRemainingField, Remaining - (uint)Take);
                Inbound.WriteField(SessionRing.ReadCursorField, unchecked(Cursor + (uint)Take));
                Inbound.AddPayload(-Take);
                Copied += Take;
            }

            if (Copied != 0)
                Inbound.WriteField(WaitingReadField, (uint)(Wanted - Copied));
            if (Inbound.ReadField(SessionRing.ReadCursorField) != Before)
                Announce(Inbound.Block + WriteWaitersField);

            More = Inbound.ReadField(SessionRing.WriteFrameRemainingField) != 0 || Inbound.Used() != 0;
            return Copied;
        }

        internal bool TrySkipEmptyMessage()
        {
            if (Base == null || Inbound.IsBroken || Inbound.ReadField(SessionRing.ReadFrameRemainingField) != 0 || Inbound.Used() < FrameHeaderBytes
                || Inbound.ReadLength(Inbound.ReadField(SessionRing.ReadCursorField)) != 0)
                return false;

            return ReadMessage(Span<byte>.Empty, out _, out _);
        }

        // False when no message has started.
        internal bool ReadMessage(Span<byte> Destination, out int Copied, out bool MessageLeft)
        {
            Copied = 0;
            MessageLeft = false;

            if (Base == null || Inbound.IsBroken)
                return false;

            int Available = Inbound.Used();
            uint Cursor = Inbound.ReadField(SessionRing.ReadCursorField);
            uint Remaining = Inbound.ReadField(SessionRing.ReadFrameRemainingField);
            bool Starts = Remaining == 0;

            if (Starts)
            {
                if (Available < FrameHeaderBytes)
                    return false;

                uint Length = Inbound.ReadLength(Cursor);
                if (Length > MaxFrameBytes)
                {
                    Inbound.MarkBroken();
                    return false;
                }

                // A frame that fits the ring is published whole, so a reader never starts one that is still arriving.
                if (Length + FrameHeaderBytes <= (uint)Inbound.Capacity && Available < FrameHeaderBytes + (long)Length)
                    return false;

                Cursor = unchecked(Cursor + FrameHeaderBytes);
                Available -= FrameHeaderBytes;
                Remaining = Length;
                Inbound.WriteField(SessionRing.ReadFrameRemainingField, Remaining);
                Inbound.WriteField(SessionRing.ReadCursorField, Cursor);
            }

            int Take = (int)Math.Min(Math.Min(Remaining, (uint)Destination.Length), (uint)Available);
            if (Take > 0)
            {
                Inbound.CopyOut(Cursor, Destination.Slice(0, Take));
                Inbound.WriteField(SessionRing.ReadFrameRemainingField, Remaining - (uint)Take);
                Inbound.WriteField(SessionRing.ReadCursorField, unchecked(Cursor + (uint)Take));
                Inbound.AddPayload(-Take);
            }

            Copied = Take;
            MessageLeft = Remaining - (uint)Take != 0;
            if (Starts || Take > 0)
                Announce(Inbound.Block + WriteWaitersField);
            return true;
        }

        // In message mode the copy stops at the end of the current message, and MessageLength is what is left of it.
        internal int Peek(Span<byte> Destination, bool MessageMode, out uint MessageLength)
        {
            MessageLength = 0;
            if (Base == null || Inbound.IsBroken)
                return 0;

            int Available = Inbound.Used();
            uint Cursor = Inbound.ReadField(SessionRing.ReadCursorField);
            uint Remaining = Inbound.ReadField(SessionRing.ReadFrameRemainingField);
            bool FirstFrame = true;
            int Copied = 0;

            while (true)
            {
                if (Remaining == 0)
                {
                    if (Available < FrameHeaderBytes)
                        break;

                    Remaining = Inbound.ReadLength(Cursor);
                    if (Remaining > MaxFrameBytes)
                        break;

                    Cursor = unchecked(Cursor + FrameHeaderBytes);
                    Available -= FrameHeaderBytes;
                }

                if (FirstFrame)
                {
                    MessageLength = Remaining;
                    FirstFrame = false;
                }

                int Take = (int)Math.Min(Math.Min(Remaining, (uint)(Destination.Length - Copied)), (uint)Available);
                if (Take > 0)
                    Inbound.CopyOut(Cursor, Destination.Slice(Copied, Take));

                Copied += Take;
                Cursor = unchecked(Cursor + (uint)Take);
                Available -= Take;
                Remaining -= (uint)Take;

                if (MessageMode || Copied == Destination.Length || Available == 0 || Remaining != 0)
                    break;
            }

            return Copied;
        }

        internal int ByteWriteSize(int Remaining, bool Blocking)
        {
            if (Base == null || Outbound.IsBroken || Remaining == 0)
                return 0;

            int Free = Math.Max(0, Outbound.Free - FrameHeaderBytes);
            if (Blocking)
                return Math.Min(Remaining, Free);

            int Read = (int)Math.Min((uint)Remaining, Outbound.ReadField(WaitingReadField));
            return Remaining - Read <= FreeQuota && Remaining <= Free ? Remaining : Math.Min(Read, Free);
        }

        internal void WriteBytes(ReadOnlySpan<byte> Source, int Left)
        {
            // A reader must see the continuation before the first piece and its end after the last piece.
            if (Left > 0)
                Outbound.WriteField(SessionRing.WriteFrameRemainingField, (uint)Left);

            Outbound.PublishFrame(Source);
            if (Left == 0)
                Outbound.WriteField(SessionRing.WriteFrameRemainingField, 0);

            Announce(Outbound.Block + ReadWaitersField);
        }

        internal bool TryWriteFrame(ReadOnlySpan<byte> Source)
        {
            if (Base == null || !Outbound.TryWriteFrame(Source))
                return false;

            Announce(Outbound.Block + ReadWaitersField);
            return true;
        }

        // A message larger than the ring goes in pieces under the write lock. -1 when the length does not fit yet.
        internal int WriteMessagePiece(ReadOnlySpan<byte> Rest, int TotalLength, bool First)
        {
            if (Base == null || Outbound.IsBroken)
                return -1;

            int Free = Outbound.Free;
            uint Cursor = Outbound.ReadField(SessionRing.WriteCursorField);

            if (First)
            {
                if (Free <= FrameHeaderBytes)
                    return -1;

                Span<byte> Header = stackalloc byte[FrameHeaderBytes];
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(Header, (uint)TotalLength);
                Outbound.CopyIn(Cursor, Header);
                Cursor = unchecked(Cursor + FrameHeaderBytes);
                Free -= FrameHeaderBytes;
                Outbound.WriteField(SessionRing.WriteFrameRemainingField, (uint)TotalLength);
            }

            int Take = Math.Min(Rest.Length, Free);
            if (Take > 0)
                Outbound.CopyIn(Cursor, Rest.Slice(0, Take));

            uint Left = Outbound.ReadField(SessionRing.WriteFrameRemainingField) - (uint)Take;
            Outbound.WriteField(SessionRing.WriteFrameRemainingField, Left);
            Outbound.AddPayload(Take);
            Outbound.WriteField(SessionRing.WriteCursorField, unchecked(Cursor + (uint)Take));
            if (First || Take > 0)
                Announce(Outbound.Block + ReadWaitersField);
            return Take;
        }

        internal const int MaxFrameBytes = 0x400000;

        private bool HasLiveHolder(int Table) => SessionHolders.HasLive(Base + Table, HolderSlots, true);

        private static bool HasLiveHolderAt(byte* At, int Table) => SessionHolders.HasLive(At + Table, HolderSlots, false);

        private bool TryRegisterHolder()
        {
            HolderSlot = SessionHolders.Register(Base + HolderTable, HolderSlots);
            return HolderSlot >= 0;
        }

        private void ReleaseHolder()
        {
            if (HolderSlot < 0 || Base == null)
                return;

            // A disconnect emptied the client table, and the slot can belong to a new connection of this process.
            if (!Disconnected)
                SessionHolders.Release(Base + HolderTable, HolderSlot);

            HolderSlot = -1;
        }

        private void ClearClientState()
        {
            ClearRing(in Inbound);
            ClearRing(in Outbound);
            SessionHolders.Clear(Base + ClientHoldersOffset, HolderSlots);
            WriteProcessAt(Base, ClientProcessOffset, default);
        }

        private void ClearRing(in SessionRing Ring)
        {
            Ring.Clear();
            Ring.WriteField(WaitingReadField, 0);
            Volatile.Write(ref Unsafe.AsRef<ulong>(Base + Ring.Block + WriteLockField), 0);
            Volatile.Write(ref Unsafe.AsRef<ulong>(Base + Ring.Block + ReadLockField), 0);
        }

        // A create, a connect, a disconnect and a listen change the state with what belongs to it, one process at a time. A process that
        // ends in between, or that the host does not run, leaves its name, and the next one takes over.
        private static void EnterTransition(byte* At)
        {
            const int LongestTransitionMilliseconds = 1000;

            ref ulong Owner = ref Unsafe.AsRef<ulong>(At + TransitionOwnerOffset);
            long Start = Environment.TickCount64;
            SpinWait Spin = default;
            while (true)
            {
                ulong Current = Interlocked.CompareExchange(ref Owner, GuestSession.OwnHolder, 0);
                if (Current == 0)
                    return;

                bool Left = Current == GuestSession.OwnHolder || !GuestSession.MayHolderBeAlive(Current)
                    || Environment.TickCount64 - Start > LongestTransitionMilliseconds;
                if (Spin.NextSpinWillYield && Left && Interlocked.CompareExchange(ref Owner, GuestSession.OwnHolder, Current) == Current)
                    return;

                Spin.SpinOnce();
            }
        }

        private static void LeaveTransition(byte* At)
            => Interlocked.CompareExchange(ref Unsafe.AsRef<ulong>(At + TransitionOwnerOffset), 0, GuestSession.OwnHolder);

        // NT: a disconnected instance takes no client until its server listens again.
        internal bool Disconnect()
        {
            if (Base == null || !IsServer)
                return false;

            EnterTransition(Base);
            uint Observed;
            do
            {
                Observed = ReadField(StateOffset);
            }
            while (Observed != StateDisconnected && CompareExchangeAt(Base, StateOffset, StateDisconnected, Observed) != Observed);

            if (Observed != StateDisconnected)
            {
                WriteField(GenerationOffset, unchecked(ReadField(GenerationOffset) + 1));
                ClearClientState();
            }

            LeaveTransition(Base);
            AnnounceToAll();
            return Observed != StateDisconnected;
        }

        internal void Listen()
        {
            if (Base == null || !IsServer)
                return;

            EnterTransition(Base);
            CompareExchangeAt(Base, StateOffset, StateListening, StateDisconnected);
            LeaveTransition(Base);
        }

        private static int RoundCapacity(uint Quota, uint PipeType)
        {
            long Wanted = Quota;
            if (PipeType != GuestNamedPipe.FILE_PIPE_MESSAGE_MODE)
                Wanted += FrameHeaderBytes;

            int Capacity = MinCapacity;
            while (Capacity < Wanted && Capacity < MaxCapacity)
                Capacity <<= 1;

            return Capacity;
        }

        private static string InstancePath(string GuestName, int Instance) => SessionNames.InstancePath(SessionNames.Pipes, GuestName, Instance, PipeExtension);

        // Another process can delete the file at any time, so a failure to open it is no error.
        private static bool TryMap(string Path, FileMode Mode, long Length, out SessionMapping Mapping)
        {
            Mapping = null;
            FileStream Stream;
            try
            {
                Stream = new FileStream(Path, Mode, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);

                if (Length > 0 && Stream.Length < Length)
                    Stream.SetLength(Length);
            }
            catch (Exception)
            {
                return false;
            }

            if (Stream.Length < DataOffset + (MinCapacity * 2))
            {
                Stream.Dispose();
                return false;
            }

            Mapping = SessionMapping.MapFile(Stream, Stream.Length, Path);
            return Mapping != null;
        }

        private static bool HeaderValid(byte* At, long FileLength, out int ServerToClient, out int ClientToServer, out string Name)
        {
            ServerToClient = 0;
            ClientToServer = 0;
            Name = null;

            if (ReadFieldAt(At, MagicOffset) != HeaderMagic || ReadFieldAt(At, VersionOffset) != HeaderVersion)
                return false;

            uint PipeType = ReadFieldAt(At, PipeTypeOffset);
            int First = RoundCapacity(ReadFieldAt(At, OutboundQuotaOffset), PipeType);
            int Second = RoundCapacity(ReadFieldAt(At, InboundQuotaOffset), PipeType);

            if (DataOffset + (long)First + Second > FileLength)
                return false;

            uint NameBytes = ReadFieldAt(At, NameLengthOffset);
            if (NameBytes > MaxNameBytes || (NameBytes & 1) != 0)
                return false;

            Name = NameBytes == 0 ? string.Empty : Encoding.Unicode.GetString(At + NameOffset, (int)NameBytes);
            ServerToClient = First;
            ClientToServer = Second;
            return true;
        }

        private static bool HeaderMatches(byte* At, string GuestName, long FileLength, out int ServerToClient, out int ClientToServer)
        {
            if (!HeaderValid(At, FileLength, out ServerToClient, out ClientToServer, out string Stored))
                return false;

            return string.Equals(Stored, GuestName, StringComparison.OrdinalIgnoreCase);
        }

        private static string[] ExistingInstancePaths(string GuestName) => SessionNames.InstancePaths(SessionNames.Pipes, GuestName, PipeExtension);

        private readonly record struct LiveInstance(uint State, uint Maximum, PipeOrigin Origin);

        private static List<LiveInstance> LiveInstances(string GuestName)
        {
            List<LiveInstance> Live = new List<LiveInstance>();
            foreach (string Path in ExistingInstancePaths(GuestName))
            {
                if (!TryMap(Path, FileMode.Open, 0, out SessionMapping Mapping))
                    continue;

                using (Mapping)
                {
                    byte* At = Mapping.Base;
                    if (HeaderMatches(At, GuestName, Mapping.Length, out _, out _) && HasLiveHolderAt(At, ServerHoldersOffset))
                        Live.Add(new LiveInstance(ReadFieldAt(At, StateOffset), ReadFieldAt(At, MaxInstancesOffset), ReadOriginAt(At)));
                }
            }

            return Live;
        }

        // NT: NpQueryDirectory. The names stand in the order of their first instances, and the sizes count instances.
        internal static List<WinDirectoryEntry> ListPipes(string Mask)
        {
            Dictionary<string, (WinDirectoryEntry Entry, long Made)> Pipes = new(StringComparer.OrdinalIgnoreCase);
            foreach (string Path in SessionNames.AllInstancePaths(SessionNames.Pipes, PipeExtension))
            {
                if (!TryMap(Path, FileMode.Open, 0, out SessionMapping Mapping))
                    continue;

                using (Mapping)
                {
                    byte* At = Mapping.Base;
                    if (!HeaderValid(At, Mapping.Length, out _, out _, out string GuestName) || !GuestNamedPipe.TryGetListedName(GuestName, out string Name)
                        || InstanceWord.ReadAt(At).State == StateCreating || !HasLiveHolderAt(At, ServerHoldersOffset))
                        continue;

                    if (!Pipes.TryGetValue(Name, out (WinDirectoryEntry Entry, long Made) Listed))
                        Listed = (new WinDirectoryEntry { Name = Name, FileAttributes = (uint)FileAttributes.Normal, AllocationSize = ReadFieldAt(At, MaxInstancesOffset) }, long.MaxValue);

                    Listed.Entry.EndOfFile++;
                    Pipes[Name] = (Listed.Entry, Math.Min(Listed.Made, Volatile.Read(ref Unsafe.AsRef<long>(At + CreatedOffset))));
                }
            }

            return Pipes.Values.Where(Each => NtQueryDirectoryFileCommon.MatchesMask(Each.Entry.Name, Mask)).OrderBy(Each => Each.Made).Select(Each => Each.Entry).ToList();
        }

        internal static PipeAvailability FindServer(string GuestName, out long DefaultTimeout)
        {
            DefaultTimeout = 0;
            PipeAvailability Found = PipeAvailability.Absent;
            foreach (LiveInstance Instance in LiveInstances(GuestName))
            {
                if (Instance.State == StateListening)
                    return PipeAvailability.Listening;

                Found = PipeAvailability.Busy;
                DefaultTimeout = Instance.Origin.DefaultTimeout;
            }

            return Found;
        }

        internal static NTSTATUS TryCreateServer(string GuestName, uint PipeType, uint MaxInstances,
            uint InboundQuota, uint OutboundQuota, PipeOrigin Origin, bool MustBeFirst, out GuestPipeChannel Channel, out bool IsFirst)
        {
            const int FirstInstanceAttempts = 64;

            Channel = null;
            IsFirst = false;
            try
            {
                SessionNames.EnsureDirectory(SessionNames.Pipes);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestPipeChannel] Cannot create the pipe directory: {Error.Message}");
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            for (int Attempt = 0; ; Attempt++)
            {
                List<LiveInstance> Live = LiveInstances(GuestName);
                IsFirst = Live.Count == 0;
                if (IsFirst)
                {
                    // NT: NpCreateNewNamedPipe. Only a relative timeout counts.
                    if (MaxInstances == 0 || Origin.DefaultTimeout >= 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                }
                else
                {
                    if ((uint)Live.Count >= Live[0].Maximum)
                        return NTSTATUS.STATUS_INSTANCE_NOT_AVAILABLE;

                    if (MustBeFirst)
                        return NTSTATUS.STATUS_ACCESS_DENIED;

                    Origin = Live[0].Origin;
                    MaxInstances = Live[0].Maximum;
                }

                // Two creators that both saw no instance compete for the first slot, and the loser looks again. A slot that
                // its creator left half made is passed over in the end.
                bool FirstSlotOnly = IsFirst && Attempt < FirstInstanceAttempts;
                int Slots = FirstSlotOnly ? 1 : IsFirst ? MaxInstanceCount : (int)Math.Min(MaxInstances, MaxInstanceCount);
                for (int Slot = 0; Slot < Slots; Slot++)
                {
                    if (TryClaimInstance(GuestName, Slot, PipeType, MaxInstances, InboundQuota, OutboundQuota, Origin, out Channel))
                        return NTSTATUS.STATUS_SUCCESS;
                }

                if (!FirstSlotOnly)
                    return IsFirst ? NTSTATUS.STATUS_INSUFFICIENT_RESOURCES : NTSTATUS.STATUS_INSTANCE_NOT_AVAILABLE;

                Thread.Yield();
            }
        }

        private static bool IsInUse(byte* At, InstanceWord Observed)
            => Observed.State == StateDeleting || (Observed.State is not (StateFree or StateCreating) && HasLiveHolderAt(At, ServerHoldersOffset));

        private static bool IsCreatorGone(byte* At)
        {
            ulong Creator = Volatile.Read(ref Unsafe.AsRef<ulong>(At + TransitionOwnerOffset));
            return Creator != 0 && !GuestSession.MayHolderBeAlive(Creator);
        }

        private static bool TryClaimInstance(string GuestName, int Slot, uint PipeType, uint MaxInstances, uint InboundQuota, uint OutboundQuota,
            in PipeOrigin Origin, out GuestPipeChannel Channel)
        {
            Channel = null;
            int ServerToClient = RoundCapacity(OutboundQuota, PipeType);
            int ClientToServer = RoundCapacity(InboundQuota, PipeType);
            long Length = DataOffset + ServerToClient + ClientToServer;
            string Path = InstancePath(GuestName, Slot);
            if (!TryMap(Path, FileMode.OpenOrCreate, Length, out SessionMapping Mapping))
                return false;

            byte* At = Mapping.Base;
            if (Mapping.Length < Length || IsInUse(At, InstanceWord.ReadAt(At)))
            {
                Mapping.Dispose();
                return false;
            }

            // A creator holds the transition until the instance listens, so StateCreating in here was left by one that is gone.
            EnterTransition(At);
            InstanceWord Observed = InstanceWord.ReadAt(At);
            if (IsInUse(At, Observed) || !Observed.TryReplaceAt(At, new InstanceWord(StateCreating, unchecked(Observed.Generation + 1))))
            {
                LeaveTransition(At);
                Mapping.Dispose();
                return false;
            }

            new Span<byte>(At, StateOffset).Clear();
            new Span<byte>(At + PipeTypeOffset, TransitionOwnerOffset - PipeTypeOffset).Clear();
            new Span<byte>(At + TransitionOwnerOffset + sizeof(ulong), DataOffset - TransitionOwnerOffset - sizeof(ulong)).Clear();

            byte[] Name = Encoding.Unicode.GetBytes(GuestName);
            int NameBytes = Math.Min(Name.Length, MaxNameBytes) & ~1;
            if (NameBytes > 0)
                Name.AsSpan(0, NameBytes).CopyTo(new Span<byte>(At + NameOffset, NameBytes));

            WriteFieldAt(At, NameLengthOffset, (uint)NameBytes);
            WriteFieldAt(At, PipeTypeOffset, PipeType);
            WriteFieldAt(At, MaxInstancesOffset, MaxInstances);
            WriteFieldAt(At, OutboundQuotaOffset, OutboundQuota);
            WriteFieldAt(At, InboundQuotaOffset, InboundQuota);
            WriteProcessAt(At, ServerProcessOffset, Origin.Server);
            Volatile.Write(ref Unsafe.AsRef<long>(At + DefaultTimeoutOffset), Origin.DefaultTimeout);
            Volatile.Write(ref Unsafe.AsRef<long>(At + CreatedOffset), Stopwatch.GetTimestamp());
            SessionHolders.Claim(At + ServerHoldersOffset, 0);
            WriteFieldAt(At, VersionOffset, HeaderVersion);

            // Written last, so a client sees a finished header or none.
            WriteFieldAt(At, MagicOffset, HeaderMagic);
            WriteFieldAt(At, StateOffset, StateListening);
            LeaveTransition(At);

            Channel = new GuestPipeChannel(true, GuestName, Path, Mapping, ServerToClient, ClientToServer) { HolderSlot = 0 };
            Interlocked.Increment(ref InstanceChanges);
            return true;
        }

        internal static NTSTATUS TryConnectClient(string GuestName, PipeProcess Opener, out GuestPipeChannel Channel)
        {
            Channel = null;
            bool Seen = false;

            foreach (string Path in ExistingInstancePaths(GuestName))
            {
                NTSTATUS Status = TryConnectInstance(Path, GuestName, Opener, out Channel);
                if (Status == NTSTATUS.STATUS_SUCCESS)
                    return Status;

                if (Status == NTSTATUS.STATUS_PIPE_BUSY)
                    Seen = true;
            }

            return Seen ? NTSTATUS.STATUS_PIPE_BUSY : NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
        }

        internal static NTSTATUS TryConnectInstance(string BackingPath, string GuestName, PipeProcess Opener, out GuestPipeChannel Channel)
        {
            Channel = null;

            if (!TryMap(BackingPath, FileMode.Open, 0, out SessionMapping Mapping))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            byte* At = Mapping.Base;
            bool Claimed = false;
            try
            {
                if (!HeaderMatches(At, GuestName, Mapping.Length, out int ServerToClient, out int ClientToServer))
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                if (!HasLiveHolderAt(At, ServerHoldersOffset))
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                if (ReadFieldAt(At, StateOffset) != StateListening)
                    return NTSTATUS.STATUS_PIPE_BUSY;

                GuestPipeChannel Client = new GuestPipeChannel(false, GuestName, BackingPath, Mapping, ServerToClient, ClientToServer);
                EnterTransition(At);
                NTSTATUS Status = Client.Connect(Opener);
                LeaveTransition(At);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                Client.AnnounceToAll();
                Channel = Client;
                Claimed = true;
                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                if (!Claimed)
                    Mapping.Dispose();
            }
        }

        // The server sees the connection only after the client is written down.
        private NTSTATUS Connect(PipeProcess Opener)
        {
            if (ReadField(StateOffset) != StateListening)
                return NTSTATUS.STATUS_PIPE_BUSY;

            ClientGeneration = ReadField(GenerationOffset);
            if (!TryRegisterHolder())
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            // An operation of the last client that was under way in the disconnect can have stored its cursor after it.
            ClearRing(in Inbound);
            ClearRing(in Outbound);

            WriteProcessAt(Base, ClientProcessOffset, Opener);
            if (CompareExchangeAt(Base, StateOffset, StateConnected, StateListening) == StateListening)
                return NTSTATUS.STATUS_SUCCESS;

            WriteProcessAt(Base, ClientProcessOffset, default);
            SessionHolders.Release(Base + HolderTable, HolderSlot);
            HolderSlot = -1;
            return NTSTATUS.STATUS_PIPE_BUSY;
        }

        internal static NTSTATUS TryOpenEnd(string BackingPath, bool Server, uint Generation, out GuestPipeChannel Channel)
        {
            Channel = null;

            if (!TryMap(BackingPath, FileMode.Open, 0, out SessionMapping Mapping))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            bool Claimed = false;
            try
            {
                if (!HeaderValid(Mapping.Base, Mapping.Length, out int ServerToClient, out int ClientToServer, out string Name))
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                GuestPipeChannel End = new GuestPipeChannel(Server, Name, BackingPath, Mapping, ServerToClient, ClientToServer);
                End.ClientGeneration = Generation;

                // The holders of the client end belong to the connection of now, and an end of an older one is none of them.
                EnterTransition(Mapping.Base);
                bool Held = End.Disconnected || End.TryRegisterHolder();
                LeaveTransition(Mapping.Base);
                if (!Held)
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                Channel = End;
                Claimed = true;
                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                if (!Claimed)
                    Mapping.Dispose();
            }
        }

        // StateCreating means a server is still setting the file up, unless it is gone. StateDeleting is taken by compare and
        // exchange, so no creator can claim the file before it is gone.
        internal static void RemoveIfAbandoned(string Location)
        {
            if (!TryMap(Location, FileMode.Open, 0, out SessionMapping Mapping))
                return;

            bool Abandoned;
            using (Mapping)
            {
                byte* At = Mapping.Base;
                InstanceWord Observed = InstanceWord.ReadAt(At);
                Abandoned = ReadFieldAt(At, MagicOffset) == HeaderMagic &&
                            (ReadFieldAt(At, VersionOffset) != HeaderVersion ||
                             (Observed.State != StateCreating && !HasLiveHolderAt(At, ServerHoldersOffset) &&
                              Observed.TryReplaceAt(At, Observed with { State = StateDeleting }))) ||
                            (Observed.State == StateCreating && IsCreatorGone(At) && Observed.TryReplaceAt(At, Observed with { State = StateDeleting }));
            }

            if (Abandoned)
                SessionNames.Delete(Location);
        }

        public void Dispose()
        {
            if (Disposed)
                return;

            Disposed = true;

            bool RemoveInstance = false;
            if (Base != null)
            {
                ReleaseHolder();

                while (IsServer && !RemoveInstance)
                {
                    InstanceWord Observed = InstanceWord.ReadAt(Base);
                    if (Observed.State is StateCreating or StateDeleting || HasLiveHolder(ServerHoldersOffset))
                        break;

                    RemoveInstance = Observed.TryReplaceAt(Base, Observed with { State = StateDeleting });
                }

                Interlocked.Increment(ref InstanceChanges);

                AnnounceToAll();
            }

            Mapping?.Dispose();
            Mapping = null;
            Base = null;

            if (RemoveInstance && BackingPath != null)
            {
                try
                {
                    File.Delete(BackingPath);
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[GuestPipeChannel] Cannot remove a closed pipe: {Error.Message}");
                }
            }
        }
    }
}
