using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;
using Xunit;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Tests;

public sealed class MasterKeyStoreTests : IDisposable
{
    private readonly string Name = "keys-" + Guid.NewGuid().ToString("N");
    private readonly string Guest;
    private readonly string InStore;
    private readonly string OnHost;

    public MasterKeyStoreTests()
    {
        Guest = @"C:\" + Name;
        InStore = Path.Combine(GeneralHelper.IO.VirtualFileSystemRoot, "C", Name);
        OnHost = Path.Combine(AppContext.BaseDirectory, Name);
    }

    public void Dispose()
    {
        GeneralHelper.IO.RemoveWindowsMountMapping(Guest);
        foreach (string Folder in new[] { InStore, OnHost })
        {
            if (Directory.Exists(Folder))
                Directory.Delete(Folder, true);
        }
    }

    private Guid Preferred(out byte[] Key)
    {
        Key = new byte[MasterKeyStore.KeyBytes];
        Assert.True(MasterKeyStore.TryGetPreferred(Guest, out Guid Id, Key));
        return Id;
    }

    private bool Reads(Guid Id) => MasterKeyStore.Read(Guest, Id, new byte[MasterKeyStore.KeyBytes]) == 0;

    [Fact]
    public void AKeyIsMadeOnceAndReadAgain()
    {
        Guid Id = Preferred(out byte[] Key);
        Assert.Contains(Key, static Byte => Byte != 0);
        Assert.Equal(Id, Preferred(out byte[] Again));
        Assert.Equal(Key, Again);
        Assert.Equal(new[] { "Preferred", Id.ToString() }.Order(), Directory.GetFiles(InStore).Select(Path.GetFileName).Order());
    }

    [Fact]
    public void KeyFilesOfTheHostAreNeverRead()
    {
        Guid HostId = Preferred(out byte[] HostKey);
        Directory.Move(InStore, OnHost);
        Assert.True(GeneralHelper.IO.SetWindowsMountMapping(Guest, OnHost));

        // The guest itself does see the files there.
        Assert.True(File.Exists(GeneralHelper.IO.ResolveHostPath(Guest + @"\Preferred", BinaryFormat.PE, false, false, true, FreezeSystemCopy: true)));

        Assert.False(Reads(HostId));
        Guid Made = Preferred(out byte[] Key);
        Assert.NotEqual(HostId, Made);
        Assert.NotEqual(HostKey, Key);
        Assert.False(Reads(HostId));
        Assert.Equal(2, Directory.GetFiles(OnHost).Length);
    }

    [Fact]
    public void ManyFirstUsersGetOneKey()
    {
        const int Count = 8;
        Guid[] Ids = new Guid[Count];
        using Barrier Start = new(Count);
        Thread[] Threads = Enumerable.Range(0, Count).Select(Index => new Thread(() =>
        {
            Start.SignalAndWait();
            MasterKeyStore.TryGetPreferred(Guest, out Ids[Index], new byte[MasterKeyStore.KeyBytes]);
        })).ToArray();
        foreach (Thread User in Threads)
            User.Start();
        foreach (Thread User in Threads)
            User.Join();

        Assert.NotEqual(Guid.Empty, Ids[0]);
        Assert.Single(Ids.Distinct());
        Assert.Equal(2, Directory.GetFiles(InStore).Length);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(24)]
    public void APreferredThatIsNotWholeGivesANewKeyAndTheOldOneStays(int Length)
    {
        Guid First = Preferred(out _);
        File.WriteAllBytes(Path.Combine(InStore, "Preferred"), new byte[Length]);
        Guid Second = Preferred(out _);
        Assert.NotEqual(First, Second);
        Assert.True(Reads(First));
        Assert.Equal(Second, Preferred(out _));
    }

    [Fact]
    public void AKeyThatNothingCanNameIsNotLeft()
    {
        Directory.CreateDirectory(Path.Combine(InStore, "Preferred"));
        Assert.False(MasterKeyStore.TryGetPreferred(Guest, out _, new byte[MasterKeyStore.KeyBytes]));
        Assert.Empty(Directory.GetFiles(InStore));
    }

    [Fact]
    public void AKeyThatCannotBeReadIsNotAMissingOne()
    {
        Guid Id = Preferred(out _);
        using (new FileStream(Path.Combine(InStore, Id.ToString()), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Assert.Equal(DataProtection.ErrorInternalError, MasterKeyStore.Read(Guest, Id, new byte[MasterKeyStore.KeyBytes]));
        Assert.Equal(DataProtection.BadKeyState, MasterKeyStore.Read(Guest, Guid.NewGuid(), new byte[MasterKeyStore.KeyBytes]));
    }

    [Fact]
    public void AFileThatIsNoKeyIsNotTakenForOne()
    {
        Guid Id = Preferred(out _);
        string Location = Path.Combine(InStore, Id.ToString());
        byte[] Whole = File.ReadAllBytes(Location);

        File.WriteAllBytes(Location, Whole.Concat(new byte[656]).ToArray());
        Assert.False(Reads(Id));
        File.WriteAllBytes(Location, new byte[Whole.Length]);
        Assert.False(Reads(Id));

        Guid Other = Guid.NewGuid();
        File.WriteAllBytes(Path.Combine(InStore, Other.ToString()), Whole);
        Assert.False(Reads(Other));
        File.WriteAllBytes(Location, Whole);
        Assert.True(Reads(Id));
    }
}

public sealed class DataProtectionTests
{
    private const uint InvalidData = DataProtection.ErrorInvalidData;

    private static readonly byte[] Content = Encoding.ASCII.GetBytes("some bytes to keep");
    private static readonly byte[] Description = Encoding.Unicode.GetBytes("a name\0");
    private static readonly byte[] Entropy = { 1, 2, 3 };

    private static byte[] Protect(bool ForMachine = false, User Account = User.Standard)
    {
        Assert.Equal(0u, DataProtection.Protect(Account, ForMachine ? DataProtection.FlagLocalMachine : 0, Content, Description, Entropy, out byte[] Blob));
        return Blob;
    }

    private static uint Open(ReadOnlySpan<byte> Blob, User Account = User.Standard, byte[]? Extra = null)
    {
        uint Error = DataProtection.Unprotect(Account, false, Blob, Extra ?? Entropy, out byte[] Data, out int Length, out ReadOnlySpan<byte> Text);
        if (Error == 0)
        {
            Assert.Equal(Content, Data.AsSpan(0, Length).ToArray());
            Assert.Equal(Description, Text.ToArray());
        }
        else
        {
            Assert.Null(Data);
        }

        return Error;
    }

    [Fact]
    public void ABlobOpensForItsOwnerOnly()
    {
        byte[] Blob = Protect();
        Assert.Equal(0u, Open(Blob));
        Assert.Equal(0u, Open(Blob, User.Admin));
        Assert.Equal(InvalidData, Open(Blob, Extra: new byte[] { 1, 2, 4 }));
        Assert.Equal(DataProtection.BadKeyState, Open(Blob, User.System));
        Assert.Equal(DataProtection.ErrorNotSupported, Open(Blob, User.LocalService));
    }

    [Fact]
    public void ABlobOfTheMachineOpensForEveryAccount()
    {
        byte[] Blob = Protect(ForMachine: true, Account: User.LocalService);
        Assert.Equal(0u, Open(Blob));
        Assert.Equal(0u, Open(Blob, User.System));
        Assert.Equal(DataProtection.ErrorNotSupported, DataProtection.Protect(User.LocalService, 0, Content, Description, Entropy, out _));
    }

    [Fact]
    public void APartOfABlobIsRefused()
    {
        byte[] Blob = Protect();
        for (int Length = 0; Length < Blob.Length; Length++)
            Assert.Equal(InvalidData, Open(Blob.AsSpan(0, Length)));
    }

    [Fact]
    public void AChangedBlobIsRefused()
    {
        const int ProviderOffset = 4;
        const int ProviderEnd = 20;
        byte[] Blob = Protect();
        for (int Offset = 0; Offset < Blob.Length; Offset++)
        {
            for (int Bit = 0; Bit < 8; Bit++)
            {
                byte[] Changed = (byte[])Blob.Clone();
                Changed[Offset] ^= (byte)(1 << Bit);
                Assert.Equal(Offset is < ProviderOffset or >= ProviderEnd, Open(Changed) != 0);
            }
        }
    }
}
