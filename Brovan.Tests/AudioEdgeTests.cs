using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows.RPC.Ports;
using Xunit;

namespace Brovan.Tests
{
    public sealed class AudioEdgeTests
    {
        private const int Channels = 2;
        private const int BlockFrames = 480;
        private const float Level = 0.5f;

        private static byte[] Tone(int Frames, float Left = Level, float Right = -Level) =>
            MemoryMarshal.AsBytes(Enumerable.Range(0, Frames * Channels).Select(Index => Index % Channels == 0 ? Left : Right).ToArray().AsSpan()).ToArray();

        private static AudioEdgeRamp NewRamp() => new AudioEdgeRamp(Channels, BlockFrames * Channels * sizeof(float), BlockFrames * Channels * sizeof(float));

        private static float LargestStep(List<float> Played)
        {
            float Largest = 0;
            for (int Index = 0; Index < Played.Count; Index++)
                Largest = Math.Max(Largest, Math.Abs(Played[Index] - (Index < Channels ? 0 : Played[Index - Channels])));
            return Largest;
        }

        // A block after a gap can be a few frames long, so the ramp has to run on into the next one.
        [Theory]
        [InlineData(BlockFrames)]
        [InlineData(8)]
        public void AGapLeavesNoStep(int FirstBlockFrames)
        {
            AudioEdgeRamp Ramp = NewRamp();
            List<float> Played = new();
            void Play(ReadOnlySpan<byte> Block) => Played.AddRange(MemoryMarshal.Cast<byte, float>(Block).ToArray());

            Play(Ramp.Enter(Tone(FirstBlockFrames)));
            Play(Ramp.Enter(Tone(BlockFrames)));
            Play(Ramp.Leave());
            Play(Ramp.Leave());
            Play(Ramp.Enter(Tone(FirstBlockFrames)));
            Play(Ramp.Leave());
            Play(Ramp.Enter(Tone(BlockFrames)));
            Play(Ramp.Leave());

            Assert.InRange(LargestStep(Played), 0f, Level / BlockFrames * 1.01f);
            Assert.Equal(0f, Played[^1]);
        }

        [Fact]
        public void AnUnbrokenStreamPassesThroughUnchanged()
        {
            AudioEdgeRamp Ramp = NewRamp();
            Ramp.Enter(Tone(BlockFrames));
            byte[] Block = Tone(BlockFrames);

            Assert.True(Ramp.Enter(Block).SequenceEqual(Block));
        }

        [Fact]
        public void AStreamThatStartsQuietIsNotFaded()
        {
            byte[] Block = Tone(BlockFrames);
            Block.AsSpan(0, Channels * sizeof(float)).Clear();

            Assert.True(NewRamp().Enter(Block).SequenceEqual(Block));
        }
    }
}
