using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal readonly record struct GamepadState(ushort Buttons, byte LeftTrigger, byte RightTrigger, short LeftX, short LeftY, short RightX, short RightY);

    internal readonly record struct GamepadReading(long Claim, uint Packet, GamepadState State)
    {
        internal bool Connected => Claim != 0;
    }

    internal interface IHostGamepadSource
    {
        // Runs once, with no lock held.
        void Stop();

        // Runs on a guest thread with no table lock held. Must not block.
        void MotorsChanged(int Slot, ushort LowMotor, ushort HighMotor);
    }

    internal sealed class HostGamepads : IDisposable
    {
        private struct Slot
        {
            internal IHostGamepadSource Owner;
            internal long Claim;
            internal uint Packet;
            internal GamepadState State;
            internal byte Indicator;
            internal ushort LowMotor;
            internal ushort HighMotor;
            internal ulong Sequence;
            internal ulong HistoryFloor;
        }

        private readonly object StartSync = new object();
        private readonly object Sync = new object();
        private readonly Slot[] Slots;
        private readonly List<IHostGamepadSource> Sources = new List<IHostGamepadSource>();
        private readonly WakeSignal Wake;
        private long LastClaim;
        private long Membership;
        private long Generation;
        // NT queues at most 512 HID reports for one reader.
        private const int HistoryStates = 512;

        private GamepadState[] History;
        private int HistoryLength;
        private bool Started;
        private bool Stopped;

        internal HostGamepads(WakeSignal Wake)
        {
            this.Wake = Wake;
            Slots = new Slot[Math.Max(1, MemoryBudget.HostGamepads)];
        }

        internal bool NeedsStart => !Volatile.Read(ref Started);

        internal void EnsureStarted()
        {
            lock (StartSync)
            {
                lock (Sync)
                {
                    if (Started)
                        return;

                    if (Stopped)
                    {
                        Started = true;
                        return;
                    }
                }

                try
                {
                    HostGamepadScript.StartFromEnvironment(this);
                    if (Android.AndroidHost.IsActive)
                        Android.AndroidGamepads.Attach(this);
                    else if (OperatingSystem.IsWindows())
                        HostXInputGamepads.Start(this);
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[Gamepads] A source did not start: {Error.Message}");
                }

                Volatile.Write(ref Started, true);
            }
        }

        internal int Capacity => Slots.Length;

        internal long MembershipGeneration => Volatile.Read(ref Membership);

        internal long StateGeneration => Volatile.Read(ref Generation);

        internal void KeepHistory()
        {
            lock (Sync)
            {
                if (History != null)
                    return;

                HistoryLength = HistoryStates;
                History = new GamepadState[Slots.Length * HistoryLength];
                for (int Index = 0; Index < Slots.Length; Index++)
                    Slots[Index].HistoryFloor = Slots[Index].Sequence;
            }
        }

        internal bool TryGetSequence(int Index, long Claim, out ulong Sequence)
        {
            lock (Sync)
            {
                Sequence = 0;
                if (!IsClaim(Index, Claim))
                    return false;

                Sequence = Slots[Index].Sequence;
                return true;
            }
        }

        // NT drops the oldest report of a full queue.
        internal bool TryReadHistory(int Index, long Claim, int Keep, ref ulong Sequence, Span<GamepadState> Into, out int Count)
        {
            lock (Sync)
            {
                Count = 0;
                if (!IsClaim(Index, Claim) || History == null)
                    return IsClaim(Index, Claim);

                ref Slot Current = ref Slots[Index];
                ulong Kept = (ulong)Math.Clamp(Keep, 1, HistoryLength);
                ulong Oldest = Math.Max(Current.HistoryFloor, Current.Sequence > Kept ? Current.Sequence - Kept : 0);
                ulong Next = Math.Max(Sequence, Oldest) + 1;
                while (Next <= Current.Sequence && Count < Into.Length)
                {
                    Into[Count++] = History[Index * HistoryLength + (int)(Next % (ulong)HistoryLength)];
                    Sequence = Next++;
                }

                return true;
            }
        }

        internal bool TryAddSource(IHostGamepadSource Source)
        {
            lock (Sync)
            {
                if (Stopped)
                    return false;

                Sources.Add(Source);
                return true;
            }
        }

        internal bool TryClaim(IHostGamepadSource Source, out int Index)
        {
            lock (Sync)
            {
                Index = -1;
                if (Stopped)
                    return false;

                for (int Candidate = 0; Candidate < Slots.Length; Candidate++)
                {
                    if (Slots[Candidate].Claim != 0)
                        continue;

                    ref Slot Free = ref Slots[Candidate];
                    uint Packet = Free.Packet + 1;
                    ulong Sequence = Free.Sequence;
                    Free = default;
                    Free.Owner = Source;
                    Free.Claim = ++LastClaim;
                    Free.Packet = Packet;
                    Free.Sequence = Sequence;
                    Free.HistoryFloor = Sequence;
                    Index = Candidate;
                    break;
                }

                if (Index < 0)
                    return false;

                Interlocked.Increment(ref Membership);
                Interlocked.Increment(ref Generation);
            }

            Wake?.Bump();
            return true;
        }

        internal void Publish(IHostGamepadSource Source, int Index, in GamepadState State)
        {
            lock (Sync)
            {
                if (!IsOwner(Source, Index) || Slots[Index].State == State)
                    return;

                ref Slot Current = ref Slots[Index];
                Current.State = State;
                Current.Packet++;
                Current.Sequence++;
                if (History != null)
                    History[Index * HistoryLength + (int)(Current.Sequence % (ulong)HistoryLength)] = State;

                Interlocked.Increment(ref Generation);
            }

            Wake?.Bump();
        }

        internal void Release(IHostGamepadSource Source, int Index)
        {
            lock (Sync)
            {
                if (!IsOwner(Source, Index))
                    return;

                ResetSlot(Index);
                Interlocked.Increment(ref Membership);
                Interlocked.Increment(ref Generation);
            }

            Wake?.Bump();
        }

        internal GamepadReading Read(int Index)
        {
            lock (Sync)
            {
                if ((uint)Index >= (uint)Slots.Length)
                    return default;

                ref Slot Current = ref Slots[Index];
                return new GamepadReading(Current.Claim, Current.Packet, Current.State);
            }
        }

        internal bool TryGetIndicator(int Index, long Claim, out byte Indicator)
        {
            lock (Sync)
            {
                Indicator = 0;
                if (!IsClaim(Index, Claim))
                    return false;

                Indicator = Slots[Index].Indicator;
                return true;
            }
        }

        internal bool TrySetOutputs(int Index, long Claim, byte? Indicator, ushort? LowMotor, ushort? HighMotor)
        {
            IHostGamepadSource Owner;
            Slot Changed;
            lock (Sync)
            {
                if (!IsClaim(Index, Claim))
                    return false;

                ref Slot Current = ref Slots[Index];
                Slot Before = Current;
                if (Indicator is byte NewIndicator)
                    Current.Indicator = NewIndicator;
                if (LowMotor is ushort Low)
                    Current.LowMotor = Low;
                if (HighMotor is ushort High)
                    Current.HighMotor = High;

                if (Current.LowMotor == Before.LowMotor && Current.HighMotor == Before.HighMotor)
                    return true;

                Owner = Current.Owner;
                Changed = Current;
            }

            Owner.MotorsChanged(Index, Changed.LowMotor, Changed.HighMotor);
            return true;
        }

        private void ResetSlot(int Index)
        {
            uint Packet = Slots[Index].Packet + 1;
            ulong Sequence = Slots[Index].Sequence;
            Slots[Index] = default;
            Slots[Index].Packet = Packet;
            Slots[Index].Sequence = Sequence;
        }

        private bool IsClaim(int Index, long Claim) => (uint)Index < (uint)Slots.Length && Claim != 0 && Slots[Index].Claim == Claim;

        private bool IsOwner(IHostGamepadSource Source, int Index) =>
            (uint)Index < (uint)Slots.Length && Slots[Index].Claim != 0 && ReferenceEquals(Slots[Index].Owner, Source);

        internal void StopSources()
        {
            IHostGamepadSource[] Stopping;
            lock (Sync)
            {
                if (Stopped)
                    return;

                Stopped = true;
                Stopping = Sources.ToArray();
                Sources.Clear();
                for (int Index = 0; Index < Slots.Length; Index++)
                    ResetSlot(Index);

                Interlocked.Increment(ref Membership);
                Interlocked.Increment(ref Generation);
            }

            foreach (IHostGamepadSource Source in Stopping)
            {
                try
                {
                    Source.Stop();
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[Gamepads] A source did not stop: {Error.Message}");
                }
            }

            Wake?.Bump();
        }

        public void Dispose() => StopSources();
    }
}
