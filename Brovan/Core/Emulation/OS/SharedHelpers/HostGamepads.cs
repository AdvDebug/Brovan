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
        }

        private readonly object Sync = new object();
        private readonly Slot[] Slots;
        private readonly List<IHostGamepadSource> Sources = new List<IHostGamepadSource>();
        private readonly WakeSignal Wake;
        private long LastClaim;
        private long Membership;
        private bool Stopped;

        internal HostGamepads(WakeSignal Wake)
        {
            this.Wake = Wake;
            Slots = new Slot[Math.Max(1, MemoryBudget.HostGamepads)];
        }

        internal int Capacity => Slots.Length;

        internal long MembershipGeneration => Volatile.Read(ref Membership);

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
                    Free = default;
                    Free.Owner = Source;
                    Free.Claim = ++LastClaim;
                    Free.Packet = Packet;
                    Index = Candidate;
                    break;
                }

                if (Index < 0)
                    return false;

                Interlocked.Increment(ref Membership);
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

                Slots[Index].State = State;
                Slots[Index].Packet++;
            }

            Wake?.Bump();
        }

        internal void Release(IHostGamepadSource Source, int Index)
        {
            lock (Sync)
            {
                if (!IsOwner(Source, Index))
                    return;

                uint Packet = Slots[Index].Packet + 1;
                Slots[Index] = default;
                Slots[Index].Packet = Packet;
                Interlocked.Increment(ref Membership);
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
            lock (Sync)
            {
                if (!IsClaim(Index, Claim))
                    return false;

                ref Slot Current = ref Slots[Index];
                if (Indicator is byte NewIndicator)
                    Current.Indicator = NewIndicator;
                if (LowMotor is ushort Low)
                    Current.LowMotor = Low;
                if (HighMotor is ushort High)
                    Current.HighMotor = High;
                return true;
            }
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
                {
                    uint Packet = Slots[Index].Packet + 1;
                    Slots[Index] = default;
                    Slots[Index].Packet = Packet;
                }

                Interlocked.Increment(ref Membership);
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
