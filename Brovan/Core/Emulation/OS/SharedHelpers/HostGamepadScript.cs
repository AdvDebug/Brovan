using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class HostGamepadScript : IHostGamepadSource
    {
        private const string Variable = "BROVAN_GAMEPAD_SCRIPT";
        private const long MaxFileBytes = 64 * 1024;
        private const int MaxSteps = 4096;

        private enum Action
        {
            Connect,
            Disconnect,
            State,
        }

        private readonly record struct Step(long Milliseconds, Action Action, GamepadState State);

        private readonly HostGamepads Pads;
        private readonly Step[] Steps;
        private readonly ManualResetEventSlim Stopping = new ManualResetEventSlim(false);
        private Thread Player;
        private int Slot = -1;
        private int Played;
        private long Start;

        private HostGamepadScript(HostGamepads Pads, Step[] Steps)
        {
            this.Pads = Pads;
            this.Steps = Steps;
        }

        internal static void StartFromEnvironment(HostGamepads Pads)
        {
            string Path = Environment.GetEnvironmentVariable(Variable);
            if (string.IsNullOrEmpty(Path))
                return;

            if (!TryParse(Path, out Step[] Steps, out string Problem))
            {
                Utils.LogError($"[Gamepads] {Variable}: {Problem}");
                return;
            }

            HostGamepadScript Script = new HostGamepadScript(Pads, Steps);
            if (!Pads.TryAddSource(Script))
                return;

            Script.Start = Environment.TickCount64;
            while (Script.Played < Steps.Length && Steps[Script.Played].Milliseconds == 0)
                Script.Apply(Steps[Script.Played++]);

            Script.Player = new Thread(Script.Play) { IsBackground = true, Name = "Brovan gamepad script" };
            Script.Player.Start();
        }

        public void Stop()
        {
            Stopping.Set();
            if (Player != null && Player != Thread.CurrentThread)
                Player.Join();
        }

        public void MotorsChanged(int Slot, ushort LowMotor, ushort HighMotor)
        {
        }

        private void Play()
        {
            for (; Played < Steps.Length; Played++)
            {
                Step Next = Steps[Played];
                long Wait = Start + Next.Milliseconds - Environment.TickCount64;
                if (Wait > 0 && Stopping.Wait(TimeSpan.FromMilliseconds(Wait)))
                    return;
                if (Stopping.IsSet)
                    return;

                Apply(Next);
            }
        }

        private void Apply(Step Next)
        {
            switch (Next.Action)
            {
                case Action.Connect:
                    if (Slot < 0 && !Pads.TryClaim(this, out Slot))
                        Slot = -1;
                    break;
                case Action.Disconnect:
                    if (Slot >= 0)
                        Pads.Release(this, Slot);
                    Slot = -1;
                    break;
                default:
                    if (Slot >= 0)
                        Pads.Publish(this, Slot, Next.State);
                    break;
            }
        }

        private static bool TryParse(string Path, out Step[] Steps, out string Problem)
        {
            Steps = null;
            string[] Lines;
            try
            {
                FileInfo Info = new FileInfo(Path);
                if (!Info.Exists || Info.Length > MaxFileBytes)
                {
                    Problem = $"{Path} is missing or larger than {MaxFileBytes} bytes.";
                    return false;
                }

                Lines = File.ReadAllLines(Path);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Problem = Error.Message;
                return false;
            }

            List<Step> Parsed = new List<Step>();
            long Previous = 0;
            for (int Number = 0; Number < Lines.Length; Number++)
            {
                string Line = Lines[Number];
                int Comment = Line.IndexOf('#');
                if (Comment >= 0)
                    Line = Line.Substring(0, Comment);

                string[] Fields = Line.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (Fields.Length == 0)
                    continue;

                if (Parsed.Count == MaxSteps || !long.TryParse(Fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out long Time)
                    || Time < Previous || !TryParseStep(Fields, Time, out Step Next))
                {
                    Problem = $"line {Number + 1} is not a step.";
                    return false;
                }

                Previous = Time;
                Parsed.Add(Next);
            }

            Steps = Parsed.ToArray();
            Problem = null;
            return true;
        }

        private static bool TryParseStep(string[] Fields, long Time, out Step Parsed)
        {
            Parsed = default;
            if (Fields.Length == 2 && Fields[1].Equals("connect", StringComparison.OrdinalIgnoreCase))
            {
                Parsed = new Step(Time, Action.Connect, default);
                return true;
            }

            if (Fields.Length == 2 && Fields[1].Equals("disconnect", StringComparison.OrdinalIgnoreCase))
            {
                Parsed = new Step(Time, Action.Disconnect, default);
                return true;
            }

            if (Fields.Length != 8)
                return false;

            string Buttons = Fields[1].StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Fields[1].Substring(2) : Fields[1];
            if (!ushort.TryParse(Buttons, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort Mask)
                || !byte.TryParse(Fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out byte Left)
                || !byte.TryParse(Fields[3], NumberStyles.None, CultureInfo.InvariantCulture, out byte Right))
                return false;

            Span<short> Axes = stackalloc short[4];
            for (int Axis = 0; Axis < 4; Axis++)
            {
                if (!short.TryParse(Fields[4 + Axis], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out Axes[Axis]))
                    return false;
            }

            Parsed = new Step(Time, Action.State, new GamepadState(Mask, Left, Right, Axes[0], Axes[1], Axes[2], Axes[3]));
            return true;
        }
    }
}
