using System;
using System.Buffers.Binary;
using System.IO;
using Brovan.Core.Helpers;
using Xunit;

namespace Brovan.Tests;

public sealed class HiveCellTests : IDisposable
{
    private readonly string HivePath = Path.Combine(Path.GetTempPath(), "hive-" + Guid.NewGuid().ToString("N"));

    public void Dispose() => File.Delete(HivePath);

    private void Build(Action<Hive> Fill)
    {
        File.WriteAllBytes(HivePath, RegistryManager.BuildAppHive("hive", "\\REGISTRY\\A\\root"));
        using Hive Opened = RegistryManager.OpenOffline(HivePath);
        Fill(Opened);
    }

    private (long End, int Size) LastCell()
    {
        byte[] Bytes = File.ReadAllBytes(HivePath);
        (long End, int Size) Last = default;
        for (int Cell = 0x1020; Cell < Bytes.Length;)
        {
            int Size = BinaryPrimitives.ReadInt32LittleEndian(Bytes.AsSpan(Cell));
            if (Size < 0)
                Last = (Cell - Size, -Size);
            Cell += Math.Abs(Size);
        }

        return Last;
    }

    [Fact]
    public void AKeyWithAShortNameIsReadAtTheEndOfTheHive()
    {
        Build(static Opened =>
        {
            foreach (string Path in new[] { "\\a", "\\b", "\\c", "\\d" })
                Assert.True(Opened.CreateKey(Path, out _));
        });
        (long End, int Size) = LastCell();
        Assert.Equal(0x58, Size);

        using FileStream Stream = File.OpenRead(HivePath);
        RegistryHiveReader Reader = new(Stream.SafeFileHandle, End);
        Assert.True(Reader.TryOpenPath("\\d", out RegistryHiveReader.HiveKey Key));
        Reader.Invalidate(End);
        Assert.True(Reader.IsLive(Key));
        Assert.True(Reader.TryQueryKeyHeader(Key, out _, out _, out string Name));
        Assert.Equal("d", Name);
        RegistryHiveReader.HiveKey Root = Reader.GetRootKey();
        Assert.True(Reader.TryGetSubKeyNameAt(Root, 3, out Name));
        Assert.Equal("d", Name);
        Assert.True(Reader.TryGetSubKeyNames(ref Root, out var Names));
        Assert.Equal(4, Names.Count);
    }

    [Fact]
    public void AValueWithNoNameIsReadAtTheEndOfTheHive()
    {
        byte[] Data = [1, 2, 3, 4];
        Build(Opened =>
        {
            Assert.True(Opened.CreateKey("\\a", out _));
            foreach (string Named in new[] { "first", "second", "third", string.Empty })
                Assert.True(Opened.SetValue("\\a", Named, 4, Data));
        });
        (long End, int Size) = LastCell();
        Assert.Equal(0x18, Size);

        using FileStream Stream = File.OpenRead(HivePath);
        RegistryHiveReader Reader = new(Stream.SafeFileHandle, End);
        Assert.True(Reader.TryOpenPath("\\a", out RegistryHiveReader.HiveKey Key));
        Assert.True(Reader.TryGetValue(Key, string.Empty, out ValueNode Value));
        Assert.Equal(Data, Value.Data);
        Assert.True(Reader.TryGetValue(Key, "third", out Value));
        Assert.Equal(Data, Value.Data);
        Assert.True(Reader.TryEnumerateValueFull(Key, 3, out string Name, out _, out _));
        Assert.Empty(Name);
    }
}
