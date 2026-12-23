using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class AudioOutputTests
    {
        private static readonly AudioSinkFormat Format = new AudioSinkFormat(48000, 2, 32);
        private static readonly byte[] Block = new byte[Format.BytesPerSecond / 100];

        private sealed class Device : IAudioSink
        {
            public bool Lost;
            public bool Disposed;
            public int Blocks;

            public int QueuedBytes => 0;

            public bool Write(ReadOnlySpan<byte> Samples)
            {
                Assert.False(Disposed);
                Blocks++;
                Thread.Sleep(10);
                return !Lost;
            }

            public void WaitForProgress(int TimeoutMilliseconds)
            {
            }

            public void Dispose() => Disposed = true;
        }

        private static void Play(AudioOutput Output, int Milliseconds)
        {
            for (long End = Environment.TickCount64 + Milliseconds; Environment.TickCount64 < End;)
            {
                Output.ReopenIfDue();
                Output.Write(Block);
            }
        }

        [Fact]
        public void AStreamWithoutADeviceGetsOneLater()
        {
            Device Late = null;
            using AudioOutput Output = new AudioOutput(Format, (AudioSinkFormat Wanted, out string Backend) =>
            {
                Backend = Late == null ? "silent" : "late";
                return Late == null ? new SilentAudioSink(Wanted) : Late;
            });

            Late = new Device();
            Play(Output, 1500);

            Assert.Equal("late", Output.Backend);
            Assert.True(Late.Blocks > 0);
        }

        [Fact]
        public void ALostDeviceIsReplacedAtOnce()
        {
            List<Device> Opened = new();
            using AudioOutput Output = new AudioOutput(Format, (AudioSinkFormat Wanted, out string Backend) =>
            {
                Backend = "device";
                Opened.Add(new Device());
                return Opened[^1];
            });

            Play(Output, 1100);
            Opened[0].Lost = true;
            Output.Write(Block);

            Assert.True(Output.ReopenIfDue());
            Assert.True(Opened[0].Disposed);
            Output.Write(Block);
            Assert.Equal(1, Opened[1].Blocks);
        }

        // A failing open can take long itself, so the pause counts from its end.
        [Fact]
        public void AFailingDeviceIsNotTriedWithoutAPause()
        {
            int Opens = 0;
            using AudioOutput Output = new AudioOutput(Format, (AudioSinkFormat Wanted, out string Backend) =>
            {
                Backend = "slow";
                if (Opens++ > 0)
                    Thread.Sleep(1200);
                return new Device { Lost = true };
            });

            Play(Output, 3500);

            Assert.Equal(2, Opens);
        }
    }
}
