using System;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Android
{
    internal sealed unsafe class AndroidAudioSink : IAudioSink
    {
        private const int FormatPcmFloat = 2;
        private const int PerformanceModeLowLatency = 12;
        private const long WriteTimeoutNanoseconds = 1_000_000_000;

        // A low latency stream opens with a queue of a few bursts, under the floor AudioStreamEngine keeps.
        private const int QueueMilliseconds = 40;
        private const int StuckMilliseconds = 200;

        [DllImport("libaaudio.so")]
        private static extern int AAudio_createStreamBuilder(out IntPtr Builder);

        [DllImport("libaaudio.so")]
        private static extern void AAudioStreamBuilder_setFormat(IntPtr Builder, int Format);

        [DllImport("libaaudio.so")]
        private static extern void AAudioStreamBuilder_setChannelCount(IntPtr Builder, int Channels);

        [DllImport("libaaudio.so")]
        private static extern void AAudioStreamBuilder_setSampleRate(IntPtr Builder, int SampleRate);

        [DllImport("libaaudio.so")]
        private static extern void AAudioStreamBuilder_setPerformanceMode(IntPtr Builder, int Mode);

        [DllImport("libaaudio.so")]
        private static extern void AAudioStreamBuilder_setBufferCapacityInFrames(IntPtr Builder, int Frames);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStreamBuilder_openStream(IntPtr Builder, out IntPtr Stream);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStreamBuilder_delete(IntPtr Builder);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStream_setBufferSizeInFrames(IntPtr Stream, int Frames);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStream_requestStart(IntPtr Stream);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStream_write(IntPtr Stream, void* Buffer, int Frames, long TimeoutNanoseconds);

        [DllImport("libaaudio.so")]
        private static extern long AAudioStream_getFramesWritten(IntPtr Stream);

        [DllImport("libaaudio.so")]
        private static extern long AAudioStream_getFramesRead(IntPtr Stream);

        [DllImport("libaaudio.so")]
        private static extern int AAudioStream_close(IntPtr Stream);

        private readonly int BlockAlign;
        private IntPtr Stream;
        private long LastRead;
        private long ProgressAt;

        public AndroidAudioSink(AudioSinkFormat Format)
        {
            BlockAlign = Format.BlockAlign;
            int QueueFrames = (int)Format.SampleRate * QueueMilliseconds / 1000;

            if (AAudio_createStreamBuilder(out IntPtr Builder) != 0 || Builder == IntPtr.Zero)
                throw new InvalidOperationException("AAudio_createStreamBuilder failed.");

            try
            {
                AAudioStreamBuilder_setFormat(Builder, FormatPcmFloat);
                AAudioStreamBuilder_setChannelCount(Builder, Format.Channels);
                AAudioStreamBuilder_setSampleRate(Builder, (int)Format.SampleRate);
                AAudioStreamBuilder_setPerformanceMode(Builder, PerformanceModeLowLatency);
                AAudioStreamBuilder_setBufferCapacityInFrames(Builder, QueueFrames * 2);

                if (AAudioStreamBuilder_openStream(Builder, out Stream) != 0 || Stream == IntPtr.Zero)
                    throw new InvalidOperationException("AAudioStreamBuilder_openStream failed.");
            }
            finally
            {
                AAudioStreamBuilder_delete(Builder);
            }

            AAudioStream_setBufferSizeInFrames(Stream, QueueFrames);
            if (AAudioStream_requestStart(Stream) != 0)
            {
                Dispose();
                throw new InvalidOperationException("AAudioStream_requestStart failed.");
            }
        }

        public int QueuedBytes
        {
            get
            {
                if (Stream == IntPtr.Zero)
                    return 0;

                long Read = AAudioStream_getFramesRead(Stream);
                long Frames = AAudioStream_getFramesWritten(Stream) - Read;
                if (Frames <= 0)
                    return 0;

                // The counters of a lost stream stand still, and only a write reports the loss.
                if (Read == LastRead && Environment.TickCount64 - ProgressAt > StuckMilliseconds)
                    return 0;

                if (Read != LastRead)
                {
                    LastRead = Read;
                    ProgressAt = Environment.TickCount64;
                }

                return (int)Math.Min(Frames * BlockAlign, int.MaxValue);
            }
        }

        public void WaitForProgress(int TimeoutMilliseconds) => System.Threading.Thread.Sleep(TimeoutMilliseconds);

        public bool Write(ReadOnlySpan<byte> Samples)
        {
            if (Stream == IntPtr.Zero)
                return false;

            ProgressAt = Environment.TickCount64;
            fixed (byte* Base = Samples)
            {
                int Offset = 0;
                while (Offset < Samples.Length)
                {
                    int Frames = (Samples.Length - Offset) / BlockAlign;
                    if (Frames == 0)
                        break;

                    int Written = AAudioStream_write(Stream, Base + Offset, Frames, WriteTimeoutNanoseconds);
                    if (Written <= 0)
                        return false;

                    Offset += Written * BlockAlign;
                }
            }

            return true;
        }

        public void Dispose()
        {
            if (Stream == IntPtr.Zero)
                return;

            AAudioStream_close(Stream);
            Stream = IntPtr.Zero;
        }
    }
}
