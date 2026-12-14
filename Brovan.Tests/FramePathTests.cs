using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class FramePathTests
    {
        private const ulong Window = 0x10010;
        private const int WaitMilliseconds = 10000;

        private sealed class HostWindow : IWindow
        {
            public string Title { get; set; }

            public int Width { get; set; }

            public int Height { get; set; }

            public bool Visible { get; set; }

            public WindowState State { get; set; }

            public bool Resizable => false;

            public bool Decorated { get; set; }

            public IntPtr NativeHandle => 1;

            public void Present()
            {
            }

            public void WarpCursor(int clientX, int clientY)
            {
            }

            public void SetCursorClip(bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom)
            {
            }

            public void SetCursorVisible(bool visible)
            {
            }

            public void Show()
            {
            }

            public void Hide()
            {
            }

            public void Close()
            {
            }

            public void Dispose()
            {
            }
        }

        private sealed class HostDisplay : IDisplayConnection, IGdiRenderSupport
        {
            private readonly SemaphoreSlim Woken = new(0);
            internal readonly ManualResetEventSlim Entered = new(false);
            internal readonly ManualResetEventSlim Leave = new(true);
            internal readonly List<GdiPrimitive> Drawn = new();

            public bool IsConnected => true;

            public IntPtr NativeHandle => 1;

            public IWindow CreateWindow(WindowOptions options) => new HostWindow();

            public void PumpEvents()
            {
            }

            public void WaitForEvents(int timeoutMilliseconds) => Woken.Wait(timeoutMilliseconds);

            public void Wake() => Woken.Release();

            public void ExecuteGdiPrimitive(IntPtr windowHandle, GdiPrimitive primitive)
            {
                lock (Drawn)
                    Drawn.Add(primitive);

                Entered.Set();
                Leave.Wait(WaitMilliseconds);
            }

            public void Dispose()
            {
            }
        }

        private static GuiThreadManager Start(out HostDisplay Display)
        {
            HostDisplay Created = new HostDisplay();
            GuiThreadManager Gui = new GuiThreadManager(() => Created, null);
            Assert.NotNull(Gui.CreateWindow(new WindowOptions()));
            Display = Created;
            return Gui;
        }

        private static GdiPrimitive Frame(uint[] Pixels, int Width, int Height) => new GdiPrimitive
        {
            Hwnd = Window,
            Kind = GdiPrimitiveKind.Blit,
            X2 = Width,
            Y2 = Height,
            Pixels = Pixels,
            SourceWidth = Width,
            SourceHeight = Height,
        };

        [Fact]
        public void AWindowReleasedDuringItsDrawIsConsumedWhenTheDrawEnds()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            try
            {
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Slot, out long Serial));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));

                Gui.ReleaseFrameSlot(Window);
                Assert.False(Slot.HasConsumed(Serial));

                Display.Leave.Set();
                Assert.True(SpinWait.SpinUntil(() => Slot.HasConsumed(long.MaxValue), WaitMilliseconds));
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
            }
        }

        [Fact]
        public void AWindowReleasedBeforeItsDrawIsConsumedAtOnce()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            try
            {
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot First, out long FirstSerial));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));
                Assert.True(Gui.TrySubmitFrame(Window + 1, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Second, out long SecondSerial));

                Gui.ReleaseFrameSlot(Window + 1);
                Assert.True(Second.HasConsumed(SecondSerial));
                Assert.False(First.HasConsumed(FirstSerial));

                Display.Leave.Set();
                Assert.True(SpinWait.SpinUntil(() => First.HasConsumed(FirstSerial), WaitMilliseconds));
                Assert.False(First.HasConsumed(long.MaxValue));
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
            }
        }
    }
}
