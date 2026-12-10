using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class GuestMemoryTests
    {
        [Fact]
        public void FexRefusesTheWindowWhileAnotherBackendHoldsIt()
        {
            Assert.True(GuestMemory.TryClaimWindow());
            try
            {
                FexException Refused = Assert.Throws<FexException>(() => new Fex(Arch.X86, Mode.MODE_64, 1, true, 1_000_000_000));
                Assert.Equal(Fex.WindowClaimedReason, Refused.Message);
            }
            finally
            {
                GuestMemory.ReleaseWindow();
            }
        }

        [Fact]
        public void FailedFexReleasesTheWindow()
        {
            if (Fex.HostRunsFex)
                return;

            Assert.Throws<FexException>(() => new Fex(Arch.X86, Mode.MODE_64, 1, true, 1_000_000_000));
            Assert.True(GuestMemory.TryClaimWindow());
            GuestMemory.ReleaseWindow();
        }

        [Fact]
        public void WindowStateAnswersWithoutTheLibrary()
        {
            if (NativeLibrary.TryLoad("libbrovanmem.so", typeof(GuestMemory).Assembly, null, out _))
                return;

            Assert.Equal(IntPtr.Zero, GuestMemory.WindowBase);
            Assert.Contains("libbrovanmem", GuestMemory.CloseReason);
        }
    }
}
