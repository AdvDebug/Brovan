using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SpirvMinLodTests
    {
        // An array sample with a bias, an array sample with gradients and an offset, and a cube sample with gradients. Each has a level clamp.
        private const string ClampedFragment = "AwIjBwADAQALAAgAOAAAAAAAAAARAAIAAQAAABEAAgAqAAAACwAGAAEAAABHTFNMLnN0ZC40NTAAAAAADgADAAAAAAABAAAADwAIAAQAAAAEAAAAbWFpbgAAAAAJAAAAEQAAABQAAAAQAAMABAAAAAcAAABHAAQACQAAAB4AAAAAAAAARwAEAA0AAAAhAAAAAAAAAEcABAANAAAAIgAAAAAAAABHAAQAEQAAAB4AAAAAAAAARwADABQAAAAOAAAARwAEABQAAAAeAAAAAQAAAEcABAAtAAAAIQAAAAEAAABHAAQALQAAACIAAAAAAAAAEwACAAIAAAAhAAMAAwAAAAIAAAAWAAMABgAAACAAAAAXAAQABwAAAAYAAAAEAAAAIAAEAAgAAAADAAAABwAAADsABAAIAAAACQAAAAMAAAAZAAkACgAAAAYAAAABAAAAAAAAAAEAAAAAAAAAAQAAAAAAAAAbAAMACwAAAAoAAAAgAAQADAAAAAAAAAALAAAAOwAEAAwAAAANAAAAAAAAABcABAAPAAAABgAAAAMAAAAgAAQAEAAAAAEAAAAPAAAAOwAEABAAAAARAAAAAQAAACAABAATAAAAAQAAAAYAAAA7AAQAEwAAABQAAAABAAAAKwAEAAYAAAAWAAAAAAAAPxcABAAaAAAABgAAAAIAAAAVAAQAIQAAACAAAAABAAAAFwAEACIAAAAhAAAAAgAAACsABAAhAAAAIwAAAAEAAAArAAQAIQAAACQAAAACAAAALAAFACIAAAAlAAAAIwAAACQAAAAZAAkAKgAAAAYAAAADAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAbAAMAKwAAACoAAAAgAAQALAAAAAAAAAArAAAAOwAEACwAAAAtAAAAAAAAADYABQACAAAABAAAAAAAAAADAAAA+AACAAUAAAA9AAQACwAAAA4AAAANAAAAPQAEAA8AAAASAAAAEQAAAD0ABAAGAAAAFQAAABQAAABXAAgABwAAABcAAAAOAAAAEgAAAIEAAAAWAAAAFQAAAD4AAwAJAAAAFwAAAD0ABAALAAAAGAAAAA0AAAA9AAQADwAAABkAAAARAAAAPQAEAA8AAAAbAAAAEQAAAE8ABwAaAAAAHAAAABsAAAAbAAAAAAAAAAEAAADPAAQAGgAAAB0AAAAcAAAAPQAEAA8AAAAeAAAAEQAAAE8ABwAaAAAAHwAAAB4AAAAeAAAAAAAAAAEAAADQAAQAGgAAACAAAAAfAAAAPQAEAAYAAAAmAAAAFAAAAFgACgAHAAAAJwAAABgAAAAZAAAAjAAAAB0AAAAgAAAAJQAAACYAAAA9AAQABwAAACgAAAAJAAAAgQAFAAcAAAApAAAAKAAAACcAAAA+AAMACQAAACkAAAA9AAQAKwAAAC4AAAAtAAAAPQAEAA8AAAAvAAAAEQAAAD0ABAAPAAAAMAAAABEAAADPAAQADwAAADEAAAAwAAAAPQAEAA8AAAAyAAAAEQAAANAABAAPAAAAMwAAADIAAAA9AAQABgAAADQAAAAUAAAAWAAJAAcAAAA1AAAALgAAAC8AAACEAAAAMQAAADMAAAA0AAAAPQAEAAcAAAA2AAAACQAAAIEABQAHAAAANwAAADYAAAA1AAAAPgADAAkAAAA3AAAA/QABADgAAQA=";
        private const uint MinLodAndBias = 0x81;

        private static uint[] Words(string base64)
        {
            byte[] bytes = Convert.FromBase64String(base64);
            uint[] result = new uint[bytes.Length / 4];
            Buffer.BlockCopy(bytes, 0, result, 0, bytes.Length);
            return result;
        }

        [Fact]
        public void EveryClampedSampleBecomesOneWithGradients()
        {
            uint[] code = Words(ClampedFragment);
            Assert.True(SpirvMinLod.Uses(code));
            uint[]? words = SpirvMinLod.Rewrite(code);

            Assert.NotNull(words);
            Assert.False(SpirvMinLod.Uses(words));
            int samples = 0;
            HashSet<uint> made = new();
            for (int i = 5; i < words!.Length; i += (int)(words[i] >> 16))
            {
                int length = (int)(words[i] >> 16), op = (int)(words[i] & 0xFFFF);
                Assert.True(length > 0 && i + length <= words.Length, "malformed instruction");
                Assert.NotEqual(Spirv.OpImageSampleImplicitLod, op);
                if (op == Spirv.OpImageSampleExplicitLod)
                {
                    samples++;
                    Assert.Equal(0u, words[i + 5] & MinLodAndBias);
                }
                if (op is Spirv.OpExtInst or Spirv.OpFAdd or Spirv.OpFMul or Spirv.OpFDiv or Spirv.OpDPdx or Spirv.OpDPdy or Spirv.OpImageQueryLod)
                {
                    Assert.True(words[i + 2] < words[3], "id past the bound");
                    Assert.True(made.Add(words[i + 2]), "id made twice");
                }
            }
            Assert.Equal(3, samples);
        }
    }
}
