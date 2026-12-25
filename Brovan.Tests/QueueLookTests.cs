using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;
using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;

namespace Brovan.Tests;

public sealed class QueueLookTests
{
    private const uint Posted = QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;

    private static Win32kMessage Post(uint Number) => new(0, 0x8000 + Number, 0, 0, 0, 0, 0, 1);

    private static Win32kMessage Key(uint Number) => new(1, WM_KEYDOWN, Number, 0, 0, 0, 0, IsInput: true);

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void ArrivalsStayWithTheirMessages(int Seed)
    {
        Random Random = new(Seed);
        Win32kMessageQueue Queue = new();
        List<(uint Message, ulong Arrival)> Expected = new();
        for (uint Step = 0; Step < 5000; Step++)
        {
            int Choice = Random.Next(Expected.Count > 60 ? 6 : 10);
            int Index = Expected.Count == 0 ? 0 : Random.Next(Expected.Count);
            if (Expected.Count == 0 || Choice > 5)
            {
                Queue.Enqueue(Post(Step));
                Expected.Add((0x8000 + Step, Queue.LastArrival));
            }
            else if (Choice > 3)
            {
                Queue.Dequeue();
                Expected.RemoveAt(0);
            }
            else if (Choice > 0)
            {
                Queue.RemoveAt(Index);
                Expected.RemoveAt(Index);
            }
            else
            {
                Queue.Replace(Index, Post(Step));
                Expected[Index] = (0x8000 + Step, Queue.LastArrival);
            }

            Assert.Equal(Expected.Count, Queue.Count);
            for (int i = 0; i < Expected.Count; i++)
                Assert.Equal(Expected[i], (Queue[i].Message, Queue.ArrivalOf(i)));
        }
    }

    [Fact]
    public void AChangeOfTheReaderRenewsInputAlone()
    {
        Win32kMessageQueue Queue = new();
        Queue.Enqueue(Post(0));
        Queue.Enqueue(Key(0));
        ulong Before = Queue.LastArrival;
        Queue.RenewInput();
        Assert.True(Queue.ArrivalOf(0) < Before);
        Assert.True(Queue.ArrivalOf(1) > Before);
        Queue.Enqueue(Key(1));
        Assert.True(Queue.ArrivalOf(2) > Queue.ArrivalOf(1));
    }

    [Fact]
    public void ALookTakesOnlyTheKindsItAsksFor()
    {
        QueueLook Look = new();
        Assert.Equal(Posted, Look.NewOf(Posted, 1));
        Look.Note(QS_POSTMESSAGE | QS_KEY, 5, 0, false, 0, false);
        Assert.Equal(QS_ALLPOSTMESSAGE, Look.NewOf(Posted, 5));
        Assert.Equal(0u, Look.NewOf(QS_KEY, 5));
        Assert.Equal(QS_KEY, Look.NewOf(QS_KEY, 6));
        Assert.Equal(QS_MOUSEMOVE, Look.NewOf(QS_MOUSEMOVE, 1));
        Assert.Equal(long.MinValue, Look.TimerTime);
        Look.Note(QS_TIMER, 5, 70, false, 0, false);
        Assert.Equal(70, Look.TimerTime);
    }

    [Fact]
    public void APaintOrASentMessageThatALookDidNotFindIsNew()
    {
        QueueLook Look = new();
        Look.Note(QS_PAINT | QS_SENDMESSAGE, 5, 0, false, 3, false);
        Assert.True(Look.IsPaintNew(3));
        Assert.True(Look.IsSentNew(5));
        Look.Note(QS_PAINT | QS_SENDMESSAGE, 5, 0, true, 3, true);
        Assert.False(Look.IsPaintNew(3));
        Assert.True(Look.IsPaintNew(4));
        Assert.False(Look.IsSentNew(5));
        Assert.True(Look.IsSentNew(6));
    }

    [Theory]
    [InlineData(0u, 0u, QS_ALLREAD & ~QS_SENDMESSAGE)]
    [InlineData(0x8000u, 0x8010u, QS_POSTMESSAGE | QS_HOTKEY)]
    [InlineData(WM_KEYDOWN, 0x109u, QS_POSTMESSAGE | QS_HOTKEY | QS_KEY)]
    [InlineData(WM_PAINT, WM_PAINT, QS_POSTMESSAGE | QS_HOTKEY | QS_PAINT)]
    [InlineData(WM_TIMER, WM_TIMER, QS_POSTMESSAGE | QS_HOTKEY | QS_TIMER)]
    [InlineData(WM_MOUSEMOVE, WM_MOUSEMOVE, QS_POSTMESSAGE | QS_HOTKEY | QS_MOUSEMOVE)]
    [InlineData(0xA0u, 0xA9u, QS_POSTMESSAGE | QS_HOTKEY | QS_MOUSE)]
    [InlineData(0u, WM_INPUT, QS_POSTMESSAGE | QS_HOTKEY | QS_MOUSE | QS_RAWINPUT | QS_PAINT)]
    [InlineData(0x300u, 0x200u, QS_POSTMESSAGE | QS_HOTKEY)]
    public void AFilterLimitsWhatAReadLooksAt(uint Min, uint Max, uint Expected)
    {
        Assert.Equal(Expected, QueueLook.AskedByRead(QS_ALLREAD, Min, Max) & ~(QS_TOUCH | QS_POINTER) | Expected & (QS_TOUCH | QS_POINTER));
    }
}
