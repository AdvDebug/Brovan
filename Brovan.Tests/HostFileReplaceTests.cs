using System;
using System.IO;
using Brovan.Core.Helpers;
using Xunit;

namespace Brovan.Tests;

public sealed class HostFileReplaceTests : IDisposable
{
    // Next to the staging folder, as the store is, because a directory cannot move to another volume.
    private readonly string Folder = Directory.CreateDirectory(
        Path.Combine(GeneralHelper.IO.VirtualFileSystemRoot, "replace-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() => Directory.Delete(Folder, true);

    private string Put(string Name, string Text)
    {
        string Path = System.IO.Path.Combine(Folder, Name);
        File.WriteAllText(Path, Text);
        return Path;
    }

    [Fact]
    public void AnOpenTargetIsReplacedAndItsHandleKeepsTheOldFile()
    {
        string Source = Put("source", "new");
        string Target = Put("target", "old");
        using StreamReader Open = new(new FileStream(Target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

        GeneralHelper.IO.ReplaceHostFile(Source, Target);

        Assert.False(File.Exists(Source));
        Assert.Equal("new", File.ReadAllText(Target));
        Assert.Equal("old", Open.ReadToEnd());
    }

    [Fact]
    public void AFileThatAWriterHasOpenIsRead()
    {
        string Target = Put("target", "text");
        using FileStream Writer = new(Target, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        Assert.True(GeneralHelper.IO.TryReadHostFile(Target, 100, out byte[] Data));
        Assert.Equal("text"u8.ToArray(), Data);
    }

    [Fact]
    public void ACopyThatFailsLeavesTheTargetAsItWas()
    {
        string Target = Put("target", "old");
        string Absent = Path.Combine(Folder, "absent");
        string? Staged = null;
        void Fail(string Path)
        {
            Staged = Path;
            File.WriteAllText(Path, "ha");
            throw new IOException("The disk is full.");
        }

        Assert.Throws<IOException>(() => GeneralHelper.IO.PlaceHostFile(Target, true, Fail));
        Assert.Equal("old", File.ReadAllText(Target));
        Assert.Throws<IOException>(() => GeneralHelper.IO.PlaceHostFile(Absent, false, Fail));
        Assert.False(File.Exists(Absent));
        Assert.False(File.Exists(Staged));
        Assert.Throws<IOException>(() => GeneralHelper.IO.PlaceHostFile(Target, false, static Path => File.WriteAllText(Path, "new")));
        Assert.Equal("old", File.ReadAllText(Target));
    }

    [Fact]
    public void ADirectoryTakesThePlaceOfAFileThatComesBackWhenTheMoveFails()
    {
        string Target = Put("target", "old");
        string Source = Path.Combine(Folder, "source");

        Assert.ThrowsAny<IOException>(() => GeneralHelper.IO.ReplaceWithHostDirectory(Source, Target));
        Assert.Equal("old", File.ReadAllText(Target));

        Directory.CreateDirectory(Source);
        GeneralHelper.IO.ReplaceWithHostDirectory(Source, Target);
        Assert.True(Directory.Exists(Target));
        Assert.False(Directory.Exists(Source));
    }
}
