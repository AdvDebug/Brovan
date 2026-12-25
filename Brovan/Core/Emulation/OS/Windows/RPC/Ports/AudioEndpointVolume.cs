namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // The range, the taper and the rounding are those of audiosrv's CVolumeSoftware and CVolumeUnit.
    internal sealed class AudioEndpointVolume
    {
        internal const float MinLevel = -96f;
        internal const float MaxLevel = 0f;
        internal const float LevelIncrement = 1.5f;
        internal const uint StepCount = 51;

        private const double TaperExponent = 1.75;
        private const float SilentLevel = -192f;
        private static readonly double LowTaper = ToTaper(ToScalar(MinLevel));

        private readonly float[] Levels;
        private int Loudest;

        internal uint MuteValue;

        internal AudioEndpointVolume(int Channels)
        {
            Levels = new float[Channels];
        }

        internal int ChannelCount => Levels.Length;

        internal float MasterLevel => Levels[Loudest];

        internal float MasterSlider => ToSlider(MasterLevel);

        internal float GetLevel(int Channel) => Levels[Channel];

        internal float GetSlider(int Channel) => ToSlider(Levels[Channel]);

        internal uint Step => Math.Min((uint)MathF.Floor((StepCount - 1) * MasterSlider + 0.5f), StepCount - 1);

        internal bool TrySetMasterLevel(float Level, out bool Unchanged)
        {
            Unchanged = Level == MasterLevel;
            if (!(Level >= MinLevel && Level <= MaxLevel))
                return false;

            if (!Unchanged)
                MoveMaster(Level);
            return true;
        }

        internal bool TrySetMasterSlider(float Slider, out bool Unchanged)
        {
            Unchanged = Slider == MasterSlider;
            if (!IsSlider(Slider))
                return false;

            if (!Unchanged)
                MoveMaster(ToLevel(Slider));
            return true;
        }

        internal void StepBy(int Steps, out bool Unchanged)
        {
            float Last = StepCount - 1;
            float Slider = MathF.Floor(Last * MasterSlider + 0.5f + Steps) / Last;
            TrySetMasterSlider(Math.Clamp(Slider, 0f, 1f), out Unchanged);
        }

        internal bool TrySetChannelLevel(uint Channel, float Level, out bool Unchanged)
        {
            Unchanged = false;
            if (Channel >= Levels.Length || !(Level >= MinLevel && Level <= MaxLevel))
                return false;

            Unchanged = Levels[Channel] == Level;
            Levels[Channel] = Level;
            FindLoudest();
            return true;
        }

        internal bool TrySetChannelSlider(uint Channel, float Slider, out bool Unchanged)
        {
            Unchanged = false;
            return IsSlider(Slider) && TrySetChannelLevel(Channel, ToLevel(Slider), out Unchanged);
        }

        internal float GetGain(int Channel) => MuteValue != 0 ? 0f : (float)ToScalar(Levels[Channel]);

        // NT moves the other channels by the same number of decibels, so their balance stays until one meets the end of the range.
        private void MoveMaster(float Level)
        {
            float Shift = Level - MasterLevel;
            for (int Channel = 0; Channel < Levels.Length; Channel++)
                Levels[Channel] = Channel == Loudest ? Level : Math.Clamp(Levels[Channel] + Shift, MinLevel, MaxLevel);
        }

        private void FindLoudest()
        {
            Loudest = 0;
            for (int Channel = 1; Channel < Levels.Length; Channel++)
            {
                if (Levels[Channel] > Levels[Loudest])
                    Loudest = Channel;
            }
        }

        private static bool IsSlider(float Slider) => Slider >= 0f && Slider <= 1f;

        private static double ToScalar(float Level) => Math.Pow(10, Level / 20.0);

        private static double ToTaper(double Scalar) => Math.Pow(Scalar, 1 / TaperExponent);

        private static float ToSlider(float Level) => (float)Math.Clamp((ToTaper(ToScalar(Level)) - LowTaper) / (1 - LowTaper), 0, 1);

        private static float ToLevel(float Slider)
        {
            double Scalar = Math.Pow((1 - LowTaper) * Slider + LowTaper, TaperExponent);
            float Level = Scalar >= Math.Pow(10, SilentLevel / 20) ? (float)(Math.Log10(Scalar) * 20) : SilentLevel;
            return Math.Clamp(Level, MinLevel, MaxLevel);
        }
    }
}
