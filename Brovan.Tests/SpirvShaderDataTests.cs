using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SpirvShaderDataTests
    {
        private const string InstanceVertex = "AwIjBwAAAQAAAAcADwAAAAAAAAARAAIAAQAAAA4AAwAAAAAAAQAAAA8ABwAAAAAAAQAAAG1haW4AAAAAAgAAAAMAAABHAAQAAgAAAAsAAAArAAAARwAEAAMAAAALAAAAAAAAABMAAgAEAAAAIQADAAUAAAAEAAAAFQAEAAYAAAAgAAAAAQAAABYAAwAHAAAAIAAAABcABAAIAAAABwAAAAQAAAAgAAQACQAAAAEAAAAGAAAAIAAEAAoAAAADAAAACAAAADsABAAJAAAAAgAAAAEAAAA7AAQACgAAAAMAAAADAAAANgAFAAQAAAABAAAAAAAAAAUAAAD4AAIACwAAAD0ABAAGAAAADAAAAAIAAABvAAQABwAAAA0AAAAMAAAAUAAHAAgAAAAOAAAADQAAAA0AAAANAAAADQAAAD4AAwADAAAADgAAAP0AAQA4AAEA";
        private const string TexelCompute = "AwIjBwAFAQAAAAcADwAAAAAAAAARAAIAAQAAABEAAgAvAAAAEQACADIAAAAOAAMAAAAAAAEAAAAPAAYABQAAAAEAAABtYWluAAAAAAIAAAAQAAYAAQAAABEAAAABAAAAAQAAAAEAAABHAAQAAgAAACIAAAAAAAAARwAEAAIAAAAhAAAAAQAAABMAAgADAAAAIQADAAQAAAADAAAAFQAEAAUAAAAgAAAAAAAAABUABAAGAAAAIAAAAAEAAAAXAAQABwAAAAUAAAAEAAAAGQAJAAgAAAAFAAAABQAAAAAAAAAAAAAAAAAAAAIAAAAhAAAAIAAEAAkAAAAAAAAACAAAADsABAAJAAAAAgAAAAAAAAArAAQABgAAAAoAAAADAAAANgAFAAMAAAABAAAAAAAAAAQAAAD4AAIACwAAAD0ABAAIAAAADAAAAAIAAABiAAUABwAAAA0AAAAMAAAACgAAAGgABAAGAAAADgAAAAwAAABjAAQADAAAAA4AAAANAAAA/QABADgAAQA=";
        private const uint Slot = 7;

        private static uint[] Words(string base64)
        {
            byte[] bytes = Convert.FromBase64String(base64);
            uint[] result = new uint[bytes.Length / 4];
            Buffer.BlockCopy(bytes, 0, result, 0, result.Length * 4);
            return result;
        }

        private static List<uint[]> Instructions(uint[] code, int op)
        {
            List<uint[]> found = new();
            for (int i = 5; i < code.Length;)
            {
                int length = (int)(code[i] >> 16);
                Assert.True(length > 0 && i + length <= code.Length, "malformed instruction");
                if ((int)(code[i] & 0xFFFF) == op)
                    found.Add(code.AsSpan(i, length).ToArray());
                i += length;
            }
            return found;
        }

        private static bool Decorated(uint[] code, uint target, uint decoration, uint value) =>
            Instructions(code, Spirv.OpDecorate).Exists(d => d.Length == 4 && d[1] == target && d[2] == decoration && d[3] == value);

        [Fact]
        public void InstanceIndexAddsTheBaseFromThePrivateSet()
        {
            using GenState st = new();
            uint[] code = Words(InstanceVertex);
            uint tables = 0;
            bool usesBase = false;
            uint[]? words = SpirvShaderData.Rewrite(code, st, IntPtr.Zero, Slot, true, false, ref tables, ref usesBase);

            Assert.NotNull(words);
            Assert.True(usesBase);
            Assert.Equal(0u, tables);
            Assert.True(words![3] > code[3]);
            uint[] add = Assert.Single(Instructions(words, Spirv.OpIAdd));
            Assert.Equal(12u, add[2]);
            uint table = Assert.Single(Instructions(words, Spirv.OpVariable), v => v[3] == Spirv.StorageUniform)[2];
            Assert.True(Decorated(words, table, Spirv.DecorationDescriptorSet, Slot));
            Assert.True(Decorated(words, table, Spirv.DecorationBinding, Slot));
        }

        [Fact]
        public void TexelAccessesAddThePrefixAndSizeSubtractsIt()
        {
            using GenState st = new();
            IntPtr setLayout = (IntPtr)0x100, layout = (IntPtr)0x200;
            st.SetSetLayout(setLayout, new GenState.SetLayoutShape
            {
                Bindings =
                [
                    new(0, 2, (uint)BrovVulkConstants.VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, uint.MaxValue),
                    new(1, 1, (uint)BrovVulkConstants.VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER, uint.MaxValue),
                ],
                First = [0, 2],
                Total = 3,
                Texels = true,
            });
            byte* info = stackalloc byte[BrovVulkLayout.StructSize["VkPipelineLayoutCreateInfo"]];
            new Span<byte>(info, BrovVulkLayout.StructSize["VkPipelineLayoutCreateInfo"]).Clear();
            *(uint*)(info + BrovVulkLayout.MemberOffset["VkPipelineLayoutCreateInfo.setLayoutCount"]) = 1;
            *(IntPtr**)(info + BrovVulkLayout.MemberOffset["VkPipelineLayoutCreateInfo.pSetLayouts"]) = &setLayout;
            st.SetPipelineLayoutSets(layout, (IntPtr)info);

            uint[] code = Words(TexelCompute);
            uint tables = 0;
            bool usesBase = false;
            uint[]? words = SpirvShaderData.Rewrite(code, st, layout, Slot, false, true, ref tables, ref usesBase);

            Assert.NotNull(words);
            Assert.False(usesBase);
            Assert.Equal(1u, tables);
            uint table = Assert.Single(Instructions(words!, Spirv.OpVariable), v => v[3] == Spirv.StorageStorageBuffer)[2];
            Assert.True(Decorated(words!, table, Spirv.DecorationDescriptorSet, Slot));
            Assert.True(Decorated(words!, table, Spirv.DecorationBinding, 0));
            Assert.Contains(table, Assert.Single(Instructions(words!, Spirv.OpEntryPoint)));
            Assert.Contains(Instructions(words!, Spirv.OpConstant), c => c[3] == 2);
            Assert.NotEqual(10u, Assert.Single(Instructions(words!, Spirv.OpImageRead))[4]);
            Assert.NotEqual(14u, Assert.Single(Instructions(words!, Spirv.OpImageWrite))[2]);
            Assert.Equal(14u, Assert.Single(Instructions(words!, Spirv.OpISub))[2]);
        }

        [Fact]
        public void ShaderWithoutTexelsOrBaseIsLeftAlone()
        {
            using GenState st = new();
            uint tables = 0;
            bool usesBase = false;
            Assert.Null(SpirvShaderData.Rewrite(Words(InstanceVertex), st, IntPtr.Zero, Slot, false, true, ref tables, ref usesBase));
            Assert.Null(SpirvShaderData.Rewrite(Words(TexelCompute), st, IntPtr.Zero, Slot, true, false, ref tables, ref usesBase));
        }
    }
}
