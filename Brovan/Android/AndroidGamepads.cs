using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Android
{
    // Lock order: Sync, then the table's lock.
    internal sealed class AndroidGamepads : IHostGamepadSource
    {
        private sealed class Pad
        {
            internal int Id;
            internal int Slot = -1;
            internal GamepadState State;
            internal ushort LowMotor;
            internal ushort HighMotor;
        }

        private static readonly AndroidGamepads Instance = new AndroidGamepads();

        private readonly object Sync = new object();
        private readonly List<Pad> Pads = new List<Pad>();
        private HostGamepads Table;
        private bool Focused = true;
        private IntPtr RumbleSink;

        internal static void Attach(HostGamepads Table) => Instance.AttachTable(Table);

        internal static void SetRumbleSink(IntPtr Sink) => Volatile.Write(ref Instance.RumbleSink, Sink);

        internal static void Connect(int Id) => Instance.Add(Id);

        internal static void Disconnect(int Id) => Instance.Remove(Id);

        internal static void Publish(int Id, in GamepadState State) => Instance.Store(Id, State);

        // An unfocused activity gets no input, so held buttons and motors stop here.
        internal static void Focus(bool Focused) => Instance.SetFocus(Focused);

        private void AttachTable(HostGamepads Pads)
        {
            lock (Sync)
            {
                if (!Pads.TryAddSource(this))
                    return;

                Table = Pads;
                foreach (Pad Known in this.Pads)
                    Claim(Known);
            }
        }

        public void Stop()
        {
            lock (Sync)
            {
                Table = null;
                foreach (Pad Known in Pads)
                {
                    Known.Slot = -1;
                    SetMotors(Known, 0, 0);
                }
            }
        }

        public void MotorsChanged(int Slot, ushort LowMotor, ushort HighMotor)
        {
            lock (Sync)
            {
                Pad Owner = FindBySlot(Slot);
                if (Owner != null)
                    SetMotors(Owner, LowMotor, HighMotor);
            }
        }

        private void Add(int Id)
        {
            lock (Sync)
            {
                if (FindById(Id) != null)
                    return;

                Pad Added = new Pad { Id = Id };
                Pads.Add(Added);
                Claim(Added);
            }
        }

        private void Remove(int Id)
        {
            lock (Sync)
            {
                Pad Leaving = FindById(Id);
                if (Leaving == null)
                    return;

                // The vibrator outlives the touch pad.
                SetMotors(Leaving, 0, 0);
                Pads.Remove(Leaving);
                if (Table != null && Leaving.Slot >= 0)
                    Table.Release(this, Leaving.Slot);
            }
        }

        private void Store(int Id, in GamepadState State)
        {
            lock (Sync)
            {
                Pad Target = FindById(Id);
                if (Target == null)
                    return;

                Target.State = State;
                if (Focused && Table != null && Target.Slot >= 0)
                    Table.Publish(this, Target.Slot, State);
            }
        }

        private void SetFocus(bool Focused)
        {
            lock (Sync)
            {
                this.Focused = Focused;
                foreach (Pad Known in Pads)
                {
                    if (Table != null && Known.Slot >= 0)
                        Table.Publish(this, Known.Slot, Focused ? Known.State : default);

                    if (Known.LowMotor != 0 || Known.HighMotor != 0)
                        SendRumble(Known.Id, Focused ? Known.LowMotor : (ushort)0, Focused ? Known.HighMotor : (ushort)0);
                }
            }
        }

        private void SetMotors(Pad Target, ushort LowMotor, ushort HighMotor)
        {
            if (Target.LowMotor == LowMotor && Target.HighMotor == HighMotor)
                return;

            Target.LowMotor = LowMotor;
            Target.HighMotor = HighMotor;
            if (Focused)
                SendRumble(Target.Id, LowMotor, HighMotor);
        }

        // The sink only posts to Java's main thread, so it may run under Sync.
        private unsafe void SendRumble(int Id, ushort LowMotor, ushort HighMotor)
        {
            IntPtr Sink = Volatile.Read(ref RumbleSink);
            if (Sink != IntPtr.Zero)
                ((delegate* unmanaged<int, int, int, void>)Sink)(Id, LowMotor, HighMotor);
        }

        private Pad FindById(int Id)
        {
            foreach (Pad Known in Pads)
            {
                if (Known.Id == Id)
                    return Known;
            }

            return null;
        }

        private Pad FindBySlot(int Slot)
        {
            foreach (Pad Known in Pads)
            {
                if (Known.Slot == Slot)
                    return Known;
            }

            return null;
        }

        private void Claim(Pad Target)
        {
            if (Table == null || !Table.TryClaim(this, out Target.Slot))
            {
                Target.Slot = -1;
                return;
            }

            Table.Publish(this, Target.Slot, Focused ? Target.State : default);
        }
    }
}
