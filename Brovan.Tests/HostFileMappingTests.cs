using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests;

public sealed class HostFileMappingTests : IDisposable
{
    private const int UserMappedFile = unchecked((int)0x800704C8);

    private readonly string Name = "mapping-" + Guid.NewGuid().ToString("N");

    private string GuestFolder => @"C:\" + Name;

    private string StoreFolder => Path.Combine(GeneralHelper.IO.VirtualFileSystemRoot, "C", Name);

    public void Dispose()
    {
        if (Directory.Exists(StoreFolder))
            Directory.Delete(StoreFolder, true);
        WindowsFileStream.InvalidateGuestPathCache();
    }

    private WindowsFileStream Put(string File, string Text)
    {
        Directory.CreateDirectory(StoreFolder);
        System.IO.File.WriteAllText(Path.Combine(StoreFolder, File), Text);
        WindowsFileStream.InvalidateGuestPathCache();
        return WindowsFileStream.FromGuestPath(GuestFolder + "\\" + File);
    }

    [Fact]
    public void AWriteThroughTheMappingIsInTheFile()
    {
        using WindowsFileStream Stream = Put("a.bin", "old");
        Assert.Equal(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, 0x5000, out HostFileMapping? Mapping));
        using (Mapping)
        {
            Assert.Equal(0x5000, Stream.Length);
            Assert.Equal((byte)'o', Marshal.ReadByte(Mapping!.Pointer));
            Marshal.WriteByte(Mapping.Pointer + 0x4FFF, 7);
            byte[] Read = new byte[1];
            Assert.Equal(1, Stream.ReadAt(0x4FFF, Read, 0, 1));
            Assert.Equal(7, Read[0]);
            Stream.WriteAt(1, new byte[] { 9 }, 0, 1);
            Assert.Equal(9, Marshal.ReadByte(Mapping.Pointer + 1));
        }
    }

    [Fact]
    public void AMappedFileGrowsButIsNotCut()
    {
        using WindowsFileStream Stream = Put("b.bin", "0123456789");
        Assert.Equal(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, 10, out HostFileMapping? Mapping));
        using (Mapping)
        {
            Stream.SetLength(20);
            Assert.Equal(UserMappedFile, Assert.ThrowsAny<IOException>(() => Stream.SetLength(5)).HResult);
            Assert.Equal(UserMappedFile, Assert.ThrowsAny<IOException>(() => Stream.Truncate(true)).HResult);
            Assert.Equal(20, Stream.Length);
        }

        Stream.SetLength(5);
        Assert.Equal(5, Stream.Length);
    }

    [Theory]
    [InlineData(false, 10)]
    [InlineData(true, 0x3000)]
    public void OnlyAKeptMappingLeavesTheFileLonger(bool Kept, long Length)
    {
        using WindowsFileStream Stream = Put("f.bin", "0123456789");
        Assert.Equal(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, 0x3000, out HostFileMapping? Mapping));
        Assert.Equal(0x3000, Stream.Length);
        if (Kept)
            Mapping!.Keep();
        Mapping!.Dispose();
        Assert.Equal(Length, Stream.Length);
    }

    // Both sides start together in each round. A Windows host needs up to 30 ms for one.
    private static void Race(Action<int> Before, Action First, Action Second, Action<int> After)
    {
        int Rounds = OperatingSystem.IsWindows() ? 100 : 1000;
        using Barrier Start = new Barrier(2);
        using Barrier End = new Barrier(2);
        Task Other = Task.Factory.StartNew(() =>
        {
            for (int Round = 0; Round < Rounds; Round++)
            {
                Start.SignalAndWait();
                Thread.SpinWait(Round % 200);
                Second();
                End.SignalAndWait();
            }
        }, TaskCreationOptions.LongRunning);
        for (int Round = 0; Round < Rounds; Round++)
        {
            Before(Round);
            Assert.True(Start.SignalAndWait(10000));
            First();
            Assert.True(End.SignalAndWait(10000));
            After(Round);
        }

        Other.Wait();
    }

    [Fact]
    public void AMappingThatGrowsKeepsWhatAnotherWriterAdds()
    {
        using WindowsFileStream Stream = Put("g.bin", "0123456789");
        using WindowsFileStream Writer = WindowsFileStream.FromGuestPath(GuestFolder + @"\g.bin");
        HostFileMapping? Mapping = null;
        NTSTATUS Status = default;
        int Lost = 0, Refused = 0;
        Race(_ => Stream.SetLength(0x1000),
            () => Status = HostFileMapping.TryCreate(Stream, 0x3000, out Mapping),
            () => Writer.WriteAt(0x4000, new byte[] { 9 }, 0, 1),
            _ =>
            {
                Mapping?.Keep();
                Mapping?.Dispose();
                byte[] Read = new byte[1];
                if (Stream.ReadAt(0x4000, Read, 0, 1) != 1 || Read[0] != 9)
                    Lost++;
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    Refused++;
            });
        Assert.Equal((0, 0), (Lost, Refused));
    }

    [Fact]
    public void AnotherLengthNeverCutsAMappingThatGrows()
    {
        using WindowsFileStream Stream = Put("h.bin", "0123456789");
        using WindowsFileStream Writer = WindowsFileStream.FromGuestPath(GuestFolder + @"\h.bin");
        HostFileMapping? Mapping = null;
        int Short = 0, Refused = 0;
        Race(_ => Stream.SetLength(0x1000),
            () => Refused += HostFileMapping.TryCreate(Stream, 0x8000, out Mapping) == NTSTATUS.STATUS_SUCCESS ? 0 : 1,
            () =>
            {
                try
                {
                    Writer.SetLength(0x2000);
                }
                catch (IOException Error) when (Error.HResult == UserMappedFile)
                {
                }
            },
            _ =>
            {
                Short += Stream.Length < 0x8000 ? 1 : 0;
                Mapping?.Dispose();
            });
        Assert.Equal((0, 0), (Short, Refused));
    }

    [Fact]
    public void APrivateViewFollowsTheFileUntilItIsWritten()
    {
        using WindowsFileStream Stream = Put("c.bin", new string('x', 0x3000));
        Assert.Equal(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, 0x3000, out HostFileMapping? Mapping));
        using (Mapping)
        using (WinImageLayoutCache.View? Private = Mapping!.TryCreatePrivateView(0x1000, 0x2000))
        {
            Marshal.WriteByte(Private!.Pointer, 1);
            Marshal.WriteByte(Mapping.Pointer + 0x1000, 2);
            Marshal.WriteByte(Mapping.Pointer + 0x2000, 3);
            Assert.Equal(1, Marshal.ReadByte(Private.Pointer));
            Assert.Equal(2, Marshal.ReadByte(Mapping.Pointer + 0x1000));
            Assert.Equal(3, Marshal.ReadByte(Private.Pointer + 0x1000));
        }
    }

    [Fact]
    public void AReadOnlyMappingFollowsTheFileAndKeepsWritesFromIt()
    {
        using WindowsFileStream Stream = Put("e.bin", new string('x', 0x2000));
        using HostFileMapping? Mapping = HostFileMapping.TryCreateReadOnly(Stream, 0x2000);
        Assert.NotNull(Mapping);
        Stream.WriteAt(0x1000, new byte[] { 9 }, 0, 1);
        Assert.Equal(9, Marshal.ReadByte(Mapping.Pointer + 0x1000));
        Marshal.WriteByte(Mapping.Pointer, 1);
        byte[] Read = new byte[1];
        Assert.Equal(1, Stream.ReadAt(0, Read, 0, 1));
        Assert.Equal((byte)'x', Read[0]);
        Assert.Equal(UserMappedFile, Assert.ThrowsAny<IOException>(() => Stream.SetLength(5)).HResult);
    }

    [Fact]
    public void AFileOfTheReadLayerIsNotMappedToRead()
    {
        if (!OperatingSystem.IsWindows())
            return;

        using WindowsFileStream Stream = WindowsFileStream.FromGuestPath(@"C:\Windows\System32\ntdll.dll");
        Assert.True(Stream.ExistsAsFile);
        Assert.Null(HostFileMapping.TryCreateReadOnly(Stream, 0x1000));
    }

    [Fact]
    public void AFileOfTheHostGetsACopyAndStaysAsItWas()
    {
        if (!OperatingSystem.IsWindows())
            return;

        string Host = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "win.ini");
        string Store = Path.Combine(GeneralHelper.IO.VirtualFileSystemRoot, "C", "Windows", "win.ini");
        if (!File.Exists(Host) || File.Exists(Store))
            return;

        byte[] Before = File.ReadAllBytes(Host);
        DateTime Written = File.GetLastWriteTimeUtc(Host);
        try
        {
            using (WindowsFileStream Stream = WindowsFileStream.FromGuestPath(@"C:\Windows\win.ini"))
            {
                Assert.Equal(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, (ulong)Before.Length + 100, out HostFileMapping? Mapping));
                using (Mapping)
                    Marshal.WriteByte(Mapping!.Pointer, (byte)(Before[0] + 1));
            }

            // The stream closes its handle on another thread, and ReadAllBytes shares no writing.
            GeneralHelper.IO.FlushPendingCloses();
            Assert.Equal(Before, File.ReadAllBytes(Host));
            Assert.Equal(Written, File.GetLastWriteTimeUtc(Host));
            Assert.Equal((byte)(Before[0] + 1), File.ReadAllBytes(Store)[0]);
        }
        finally
        {
            File.Delete(Store);
            WindowsFileStream.InvalidateGuestPathCache();
        }
    }

    [Fact]
    public void AFileBehindALinkThatLeadsOutIsRefused()
    {
        string Outside = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Name + "-outside")).FullName;
        try
        {
            string Target = Path.Combine(Outside, "d.bin");
            File.WriteAllText(Target, "outside");
            Directory.CreateDirectory(StoreFolder);
            if (!TryLink(Path.Combine(StoreFolder, "out"), Outside))
                return;

            WindowsFileStream.InvalidateGuestPathCache();
            using WindowsFileStream Stream = WindowsFileStream.FromGuestPath(GuestFolder + @"\out\d.bin");
            Assert.NotEqual(NTSTATUS.STATUS_SUCCESS, HostFileMapping.TryCreate(Stream, 0x2000, out HostFileMapping? Mapping));
            Assert.Null(Mapping);
            Assert.Equal("outside", File.ReadAllText(Target));
            Directory.Delete(Path.Combine(StoreFolder, "out"));
        }
        finally
        {
            Directory.Delete(Outside, true);
        }
    }

    // A junction needs no privilege.
    private static bool TryLink(string Link, string Target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(Link, Target);
            return true;
        }

        using System.Diagnostics.Process Tool = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Link}\" \"{Target}\"") { CreateNoWindow = true, UseShellExecute = false })!;
        Tool.WaitForExit();
        return Tool.ExitCode == 0;
    }
}
