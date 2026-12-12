using System;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // A read of an empty XInput user costs far more than a read of a connected one.
    [SupportedOSPlatform("windows")]
    internal sealed partial class HostXInputGamepads : IHostGamepadSource
    {
        private const int Users = 4;
        private const int PollMilliseconds = 4;
        private const long ScanMilliseconds = 1000;
        private const uint ErrorSuccess = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct XInputState
        {
            internal uint PacketNumber;
            internal ushort Buttons;
            internal byte LeftTrigger;
            internal byte RightTrigger;
            internal short ThumbLX;
            internal short ThumbLY;
            internal short ThumbRX;
            internal short ThumbRY;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct XInputVibration
        {
            internal ushort LeftMotorSpeed;
            internal ushort RightMotorSpeed;
        }

        [LibraryImport("xinput1_4.dll", EntryPoint = "XInputGetState")]
        private static partial uint XInputGetState(uint UserIndex, out XInputState State);

        [LibraryImport("xinput1_4.dll", EntryPoint = "XInputSetState")]
        private static partial uint XInputSetState(uint UserIndex, ref XInputVibration Vibration);

        private readonly HostGamepads Pads;
        private readonly int[] Slots = { -1, -1, -1, -1 };
        private readonly uint[] Packets = new uint[Users];
        private readonly ManualResetEventSlim Stopping = new ManualResetEventSlim(false);
        private readonly object MotorSync = new object();
        private readonly XInputVibration[] Motors = new XInputVibration[Users];
        private readonly bool[] MotorsPending = new bool[Users];
        private Thread Poller;
        private long NextScan;

        private HostXInputGamepads(HostGamepads Pads)
        {
            this.Pads = Pads;
        }

        internal static void Start(HostGamepads Pads)
        {
            HostXInputGamepads Source = new HostXInputGamepads(Pads);
            if (!Pads.TryAddSource(Source))
                return;

            Source.Read(true);
            Source.Poller = new Thread(Source.Poll) { IsBackground = true, Name = "Brovan host XInput" };
            Source.Poller.Start();
        }

        public void Stop()
        {
            Stopping.Set();
            if (Poller != null && Poller != Thread.CurrentThread)
                Poller.Join();

            XInputVibration Off = default;
            for (uint User = 0; User < Users; User++)
            {
                if (Slots[User] >= 0)
                    XInputSetState(User, ref Off);
            }
        }

        public void MotorsChanged(int Slot, ushort LowMotor, ushort HighMotor)
        {
            lock (MotorSync)
            {
                for (int User = 0; User < Users; User++)
                {
                    if (Volatile.Read(ref Slots[User]) != Slot)
                        continue;

                    Motors[User] = new XInputVibration { LeftMotorSpeed = LowMotor, RightMotorSpeed = HighMotor };
                    MotorsPending[User] = true;
                }
            }
        }

        private void Poll()
        {
            try
            {
                while (!Stopping.Wait(AnyConnected() ? PollMilliseconds : (int)Math.Max(1, NextScan - Environment.TickCount64)))
                {
                    Read(Environment.TickCount64 >= NextScan);
                    ApplyMotors();
                }
            }
            catch (Exception Error)
            {
                Utils.LogError($"[Gamepads] Host XInput stopped: {Error.Message}");
            }
        }

        private void Read(bool ScanEmpty)
        {
            if (ScanEmpty)
                NextScan = Environment.TickCount64 + ScanMilliseconds;

            for (uint User = 0; User < Users; User++)
            {
                int Slot = Slots[User];
                if (Slot < 0 && !ScanEmpty)
                    continue;

                if (XInputGetState(User, out XInputState State) != ErrorSuccess)
                {
                    if (Slot >= 0)
                    {
                        Pads.Release(this, Slot);
                        Volatile.Write(ref Slots[User], -1);
                    }

                    continue;
                }

                if (Slot < 0)
                {
                    if (!Pads.TryClaim(this, out Slot))
                        continue;

                    Volatile.Write(ref Slots[User], Slot);
                }
                else if (State.PacketNumber == Packets[User])
                {
                    continue;
                }

                Packets[User] = State.PacketNumber;
                Pads.Publish(this, Slot, new GamepadState(State.Buttons, State.LeftTrigger, State.RightTrigger,
                    State.ThumbLX, State.ThumbLY, State.ThumbRX, State.ThumbRY));
            }
        }

        private void ApplyMotors()
        {
            for (uint User = 0; User < Users; User++)
            {
                XInputVibration Next;
                lock (MotorSync)
                {
                    if (!MotorsPending[User])
                        continue;

                    MotorsPending[User] = false;
                    Next = Motors[User];
                }

                if (Slots[User] >= 0)
                    XInputSetState(User, ref Next);
            }
        }

        private bool AnyConnected()
        {
            for (int User = 0; User < Users; User++)
            {
                if (Slots[User] >= 0)
                    return true;
            }

            return false;
        }
    }
}
