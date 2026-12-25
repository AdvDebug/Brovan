using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SessionMappingTests : IDisposable
    {
        private const int PageBytes = 0x1000;

        private readonly string _path = Path.Combine(Path.GetTempPath(), "brovan-mapping-" + Guid.NewGuid().ToString("N"));

        public void Dispose() => File.Delete(_path);

        [Fact]
        public void AWriteThroughThePrivateViewReachesNobodyElse()
        {
            using SessionMapping First = SessionMapping.OpenFile(_path, FileMode.OpenOrCreate, 3 * PageBytes);
            using SessionMapping Second = SessionMapping.OpenFile(_path, FileMode.OpenOrCreate, 3 * PageBytes);
            byte* Shown = (byte*)First.TryAddPrivateView(2 * PageBytes);
            Assert.True(Shown != null);

            Second.WriteUInt64(0, 5);
            Second.WriteUInt64(PageBytes, 6);
            Assert.Equal(5UL, *(ulong*)Shown);
            Assert.Equal(6UL, *(ulong*)(Shown + PageBytes));

            *(ulong*)Shown = 9;
            Assert.Equal(5UL, First.ReadUInt64(0));
            Assert.Equal(5UL, Second.ReadUInt64(0));

            // The other page still follows the file, whichever process writes to it.
            First.WriteUInt64(PageBytes, 7);
            Assert.Equal(7UL, *(ulong*)(Shown + PageBytes));
            Second.WriteUInt64(PageBytes, 8);
            Assert.Equal(8UL, *(ulong*)(Shown + PageBytes));
        }
    }
}
