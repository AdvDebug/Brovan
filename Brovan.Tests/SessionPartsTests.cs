using Brovan.Core.Emulation.OS.Windows;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SessionPartsTests : IDisposable
    {
        private const int HeadBytes = 0x1000;
        private const int PartBytes = 0x10000;
        private const int Parts = 200;

        private readonly string _path = Path.Combine(Path.GetTempPath(), "brovan-parts-" + Guid.NewGuid().ToString("N"));
        private readonly Func<SafeFileHandle, long, int, bool> _writeZeros = SessionParts.WriteZeros;

        public void Dispose()
        {
            SessionParts.WriteZeros = _writeZeros;
            File.Delete(_path);
        }

        private SessionParts Open() => SessionParts.Open(_path, HeadBytes, PartBytes, Parts);

        private static Span<byte> Part(SessionParts Of, int Index) => new(Of.Mapping.Base + HeadBytes + (long)Index * PartBytes, PartBytes);

        [Fact]
        public void ANewFileHasItsWholeLengthAndNoPart()
        {
            SessionParts Made = Open();
            try
            {
                Assert.Equal(HeadBytes + (long)Parts * PartBytes, new FileInfo(_path).Length);
                for (int Index = 0; Index < Parts; Index++)
                    Assert.False(Made.IsPlaced(Index));
                Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(_path), Path.GetFileName(_path) + ".*.tmp"));
            }
            finally
            {
                Made.Mapping.Dispose();
            }
        }

        [Fact]
        public void APartThatTheDiskRefusesStaysUntouchedAndIsTriedAgain()
        {
            SessionParts Made = Open();
            try
            {
                int Asked = 0;
                SessionParts.WriteZeros = (_, Offset, Length) =>
                {
                    Assert.Equal(HeadBytes + 7L * PartBytes, Offset);
                    Assert.Equal(PartBytes, Length);
                    Asked++;
                    return false;
                };

                Assert.False(Made.TryPlace(7));
                Assert.False(Made.TryPlace(7));
                Assert.Equal(2, Asked);
                Assert.False(Made.IsPlaced(7));
                Assert.False(Part(Made, 7).ContainsAnyExcept((byte)0));

                SessionParts.WriteZeros = _writeZeros;
                Assert.True(Made.TryPlace(7));
                Assert.True(Made.IsPlaced(7));
                Assert.False(Made.IsPlaced(6));
                Assert.False(Made.IsPlaced(8));
            }
            finally
            {
                Made.Mapping.Dispose();
            }
        }

        [Fact]
        public void APlacedPartIsWrittenOnceAndSeenByTheNextProcess()
        {
            SessionParts First = Open();
            SessionParts Second = Open();
            try
            {
                Assert.True(First.TryPlace(Parts - 1));
                Assert.True(Second.IsPlaced(Parts - 1));
                Part(First, Parts - 1)[PartBytes - 1] = 0x5A;
                Assert.Equal(0x5A, Part(Second, Parts - 1)[PartBytes - 1]);

                SessionParts.WriteZeros = (_, _, _) => throw new InvalidOperationException("The part has its place.");
                Assert.True(Second.TryPlace(Parts - 1));
                Assert.Equal(0x5A, Part(First, Parts - 1)[PartBytes - 1]);
            }
            finally
            {
                Second.Mapping.Dispose();
                First.Mapping.Dispose();
            }
        }
    }
}
