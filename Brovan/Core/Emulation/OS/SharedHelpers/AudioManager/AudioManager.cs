using System;
using System.Diagnostics;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    /// <summary>
    /// A host playback device. <see cref="Write"/> blocks until the device has taken the samples.
    /// </summary>
    public interface IAudioSink : IDisposable
    {
        // False when the device is gone.
        bool Write(ReadOnlySpan<byte> Samples);

        /// <summary>
        /// Bytes handed to the device that it has not played yet.
        /// </summary>
        int QueuedBytes { get; }

        /// <summary>
        /// Blocks until the device has played some of what is queued, or the timeout expires.
        /// </summary>
        void WaitForProgress(int TimeoutMilliseconds);
    }

    public readonly struct AudioSinkFormat
    {
        public readonly uint SampleRate;
        public readonly ushort Channels;
        public readonly ushort BitsPerSample;

        public AudioSinkFormat(uint SampleRate, ushort Channels, ushort BitsPerSample)
        {
            this.SampleRate = SampleRate;
            this.Channels = Channels;
            this.BitsPerSample = BitsPerSample;
        }

        public int BlockAlign => Channels * (BitsPerSample / 8);

        public int BytesPerSecond => (int)SampleRate * BlockAlign;
    }

    internal delegate IAudioSink AudioSinkOpener(AudioSinkFormat Format, out string Backend);

    public static class AudioSinkFactory
    {
        public static IAudioSink Create(AudioSinkFormat Format, out string Backend)
        {
            try
            {
                if (Android.AndroidHost.IsActive)
                {
                    Backend = "AAudio";
                    return new Android.AndroidAudioSink(Format);
                }

                if (GeneralHelper.IsWindows)
                {
                    Backend = "waveOut";
                    return new WindowsAudioSink(Format);
                }

                if (OperatingSystem.IsLinux())
                {
                    Backend = "ALSA";
                    return new LinuxAudioSink(Format);
                }
            }
            catch (Exception)
            {
            }

            Backend = "silent";
            return new SilentAudioSink(Format);
        }
    }

    internal sealed class AudioOutput : IDisposable
    {
        private const int SteadyMilliseconds = 1000;
        private const int LongestRetryMilliseconds = 8000;

        private readonly AudioSinkFormat Format;
        private readonly AudioSinkOpener Open;
        private IAudioSink Sink;
        private long OpenedAt;
        private long RetryAt;
        private int RetryDelay = SteadyMilliseconds;

        public AudioOutput(AudioSinkFormat Format, AudioSinkOpener Open)
        {
            this.Format = Format;
            this.Open = Open;
            OpenSink();
        }

        public string Backend { get; private set; }

        public int QueuedBytes => Sink.QueuedBytes;

        public void WaitForProgress(int TimeoutMilliseconds) => Sink.WaitForProgress(TimeoutMilliseconds);

        public bool ReopenIfDue()
        {
            if (Environment.TickCount64 < RetryAt)
                return false;

            Sink.Dispose();
            OpenSink();
            return true;
        }

        public void Write(ReadOnlySpan<byte> Samples)
        {
            if (Sink.Write(Samples))
                return;

            Utils.LogError($"[Audio] The {Backend} device is gone.");
            Sink.Dispose();
            Sink = new SilentAudioSink(Format);

            if (Environment.TickCount64 - OpenedAt < SteadyMilliseconds)
            {
                ScheduleRetry();
                return;
            }

            RetryDelay = SteadyMilliseconds;
            RetryAt = 0;
        }

        private void OpenSink()
        {
            Sink = Open(Format, out string Opened);
            Backend = Opened;
            OpenedAt = Environment.TickCount64;
            RetryAt = long.MaxValue;
            if (Sink is SilentAudioSink)
                ScheduleRetry();
        }

        private void ScheduleRetry()
        {
            RetryAt = Environment.TickCount64 + RetryDelay;
            RetryDelay = Math.Min(RetryDelay * 2, LongestRetryMilliseconds);
        }

        public void Dispose() => Sink.Dispose();
    }

    /// <summary>
    /// Used when the host has no usable device. It still has to consume at real time, because the guest's
    /// ring only drains as fast as the sink accepts.
    /// </summary>
    internal sealed class SilentAudioSink : IAudioSink
    {
        private const int PauseMilliseconds = 100;

        private readonly AudioSinkFormat Format;
        private readonly Stopwatch Elapsed = Stopwatch.StartNew();
        private long WrittenBytes;

        public SilentAudioSink(AudioSinkFormat Format)
        {
            this.Format = Format;
        }

        public bool Write(ReadOnlySpan<byte> Samples)
        {
            if (Elapsed.ElapsedMilliseconds - WrittenBytes * 1000 / Format.BytesPerSecond > PauseMilliseconds)
            {
                WrittenBytes = 0;
                Elapsed.Restart();
            }

            WrittenBytes += Samples.Length;

            long DueMs = WrittenBytes * 1000 / Format.BytesPerSecond;
            long BehindMs = DueMs - Elapsed.ElapsedMilliseconds;
            if (BehindMs > 0)
                Thread.Sleep((int)Math.Min(BehindMs, 100));

            return true;
        }

        public int QueuedBytes
        {
            get
            {
                long Played = Elapsed.ElapsedMilliseconds * Format.BytesPerSecond / 1000;
                return (int)Math.Clamp(WrittenBytes - Played, 0, int.MaxValue);
            }
        }

        public void WaitForProgress(int TimeoutMilliseconds) => Thread.Sleep(TimeoutMilliseconds);

        public void Dispose()
        {
        }
    }
}
