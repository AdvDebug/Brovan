using Brovan.Core.Helpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class DiagnosticPeakTests
    {
        [Fact]
        public void ALowerValueDoesNotReplaceAPeak()
        {
            string Key = "peak-" + Guid.NewGuid().ToString("N");

            Assert.True(DiagnosticLog.TryRaisePeak(Key, 5));
            Assert.False(DiagnosticLog.TryRaisePeak(Key, 4));
            Assert.False(DiagnosticLog.TryRaisePeak(Key, 5));
            Assert.True(DiagnosticLog.TryRaisePeak(Key, 6));
        }
    }
}
