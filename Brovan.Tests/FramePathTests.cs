using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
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
            internal readonly List<uint[]> DrawnPixels = new();
            internal bool TakesRows;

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
                {
                    Drawn.Add(primitive);
                    DrawnPixels.Add(primitive.Pixels?.AsSpan(0, primitive.SourceWidth * primitive.SourceHeight).ToArray());
                }

                Entered.Set();
                Leave.Wait(WaitMilliseconds);
            }

            public bool DrawsRows(in GdiPrimitive primitive) => TakesRows;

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

        private static uint SwapRedBlue(uint Pixel) => (Pixel & 0xFF00FF00) | ((Pixel & 0xFF) << 16) | ((Pixel >> 16) & 0xFF);

        private static GdiPrimitive RowsFrame(IntPtr Rows, int Width, int Height, int Pitch, bool RedFirst) => new GdiPrimitive
        {
            Hwnd = Window,
            Kind = GdiPrimitiveKind.Blit,
            X2 = Width,
            Y2 = Height,
            Rows = Rows,
            RowPitch = Pitch,
            RowsRedFirst = RedFirst,
            SourceWidth = Width,
            SourceHeight = Height,
        };

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void RowsBecomePixelsInBlueFirstOrder(bool RedFirst)
        {
            Random Rng = new Random(31);
            for (int Width = 1; Width <= 35; Width++)
            {
                int Height = 1 + Width % 4;
                int Pitch = Width * 4 + (Width % 3) * 5;
                byte[] Storage = new byte[Pitch * Height];
                Rng.NextBytes(Storage);
                GCHandle Pin = GCHandle.Alloc(Storage, GCHandleType.Pinned);
                try
                {
                    GdiPrimitive Copied = BlitRows.WithOwnPixels(RowsFrame(Pin.AddrOfPinnedObject(), Width, Height, Pitch, RedFirst));
                    Assert.Equal(IntPtr.Zero, Copied.Rows);
                    Assert.False(Copied.RowsRedFirst);
                    Assert.True(Copied.Pixels.Length >= Width * Height);
                    for (int Row = 0; Row < Height; Row++)
                    {
                        for (int Column = 0; Column < Width; Column++)
                        {
                            uint Pixel = BitConverter.ToUInt32(Storage, Row * Pitch + Column * 4);
                            Assert.Equal(RedFirst ? SwapRedBlue(Pixel) : Pixel, Copied.Pixels[Row * Width + Column]);
                        }
                    }

                    if (Copied.PixelsPooled)
                        System.Buffers.ArrayPool<uint>.Shared.Return(Copied.Pixels);
                }
                finally
                {
                    Pin.Free();
                }
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ADisplayGetsRowsOnlyWhenItDrawsThem(bool TakesRows)
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            uint[] Storage = [1, 2, 3, 0xAAAAAAAA, 4, 5, 6, 0xBBBBBBBB];
            GCHandle Pin = GCHandle.Alloc(Storage, GCHandleType.Pinned);
            try
            {
                Display.TakesRows = TakesRows;
                Assert.True(Gui.TrySubmitFrame(Window, RowsFrame(Pin.AddrOfPinnedObject(), 3, 2, 16, false), out GuiThreadManager.FrameSlot Slot,
                    out long Serial));
                Assert.True(SpinWait.SpinUntil(() => Slot.HasConsumed(Serial), WaitMilliseconds));

                GdiPrimitive Drawn = Assert.Single(Display.Drawn);
                if (TakesRows)
                {
                    Assert.Equal(Pin.AddrOfPinnedObject(), Drawn.Rows);
                    Assert.Equal(16, Drawn.RowPitch);
                    Assert.Null(Drawn.Pixels);
                }
                else
                {
                    Assert.Equal(IntPtr.Zero, Drawn.Rows);
                    Assert.Equal(new uint[] { 1, 2, 3, 4, 5, 6 }, Display.DrawnPixels[0]);
                }
            }
            finally
            {
                Gui.Dispose();
                Pin.Free();
            }
        }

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
        public void AFrameWithdrawnWhileAnOlderOneDrawsIsConsumedWhenThatDrawEnds()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            try
            {
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Slot, out long Drawing));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out long Undrawn));

                Assert.True(Gui.Withdraw(Slot, Undrawn));
                Assert.False(Slot.HasConsumed(Drawing));

                Display.Leave.Set();
                Assert.True(SpinWait.SpinUntil(() => Slot.HasConsumed(Undrawn), WaitMilliseconds));
                lock (Display.Drawn)
                    Assert.Single(Display.Drawn);
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
            }
        }

        [Fact]
        public void WithdrawingAReplacedFrameLeavesTheNewerOne()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            try
            {
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Slot, out long Drawing));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out long Replaced));
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out long Newer));

                Assert.False(Gui.Withdraw(Slot, Replaced));
                Assert.False(Slot.HasConsumed(Drawing));

                Display.Leave.Set();
                Assert.True(SpinWait.SpinUntil(() => Slot.HasConsumed(Newer), WaitMilliseconds));
                lock (Display.Drawn)
                    Assert.Equal(2, Display.Drawn.Count);
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
            }
        }

        [Fact]
        public void AFrameWithdrawnWithNoDrawIsConsumedAtOnce()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            try
            {
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out _));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));
                Assert.True(Gui.TrySubmitFrame(Window + 1, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Other, out long Serial));

                Assert.True(Gui.Withdraw(Other, Serial));
                Assert.True(Other.HasConsumed(Serial));
                Assert.False(Gui.Withdraw(null, Serial));
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
            }
        }

        [Fact]
        public void EndingBorrowedFramesWaitsForTheDrawThatReadsRows()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            uint[] Storage = new uint[4];
            GCHandle Pin = GCHandle.Alloc(Storage, GCHandleType.Pinned);
            try
            {
                Display.TakesRows = true;
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, RowsFrame(Pin.AddrOfPinnedObject(), 2, 2, 8, false), out GuiThreadManager.FrameSlot Slot,
                    out long Serial));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));

                Assert.False(Gui.EndBorrowedFrames(50));
                Assert.False(Gui.TrySubmitFrame(Window, RowsFrame(Pin.AddrOfPinnedObject(), 2, 2, 8, false), out _, out _));
                Assert.False(Slot.HasConsumed(Serial));
                Assert.False(Gui.BorrowedReadsEnded.IsCompleted);

                Display.Leave.Set();
                Assert.True(Gui.BorrowedReadsEnded.Wait(WaitMilliseconds));
                Assert.True(Gui.EndBorrowedFrames(WaitMilliseconds));
                Assert.True(Slot.HasConsumed(Serial));
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out _));
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
                Pin.Free();
            }
        }

        [Fact]
        public void EndingBorrowedFramesDropsTheUndrawnOnes()
        {
            GuiThreadManager Gui = Start(out HostDisplay Display);
            uint[] Storage = new uint[4];
            GCHandle Pin = GCHandle.Alloc(Storage, GCHandleType.Pinned);
            try
            {
                Display.TakesRows = true;
                Display.Leave.Reset();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out _, out _));
                Assert.True(Display.Entered.Wait(WaitMilliseconds));
                Assert.True(Gui.TrySubmitFrame(Window + 1, RowsFrame(Pin.AddrOfPinnedObject(), 2, 2, 8, false), out GuiThreadManager.FrameSlot Slot,
                    out long Serial));

                Assert.True(Gui.EndBorrowedFrames(WaitMilliseconds));
                Assert.True(Slot.HasConsumed(Serial));

                Display.Leave.Set();
                Assert.True(Gui.TrySubmitFrame(Window, Frame(new uint[4], 2, 2), out GuiThreadManager.FrameSlot Later, out long LaterSerial));
                Assert.True(SpinWait.SpinUntil(() => Later.HasConsumed(LaterSerial), WaitMilliseconds));
                lock (Display.Drawn)
                    Assert.DoesNotContain(Display.Drawn, Drawn => Drawn.Rows != IntPtr.Zero);
            }
            finally
            {
                Display.Leave.Set();
                Gui.Dispose();
                Pin.Free();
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
