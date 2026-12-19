using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class SpirvRelocationTests
    {
        // glslc output of a vertex shader that writes gl_ClipDistance[6] through an output gl_PerVertex block in a
        // loop and declares gl_CullDistance[1] without using it.
        private const string BlockClipShader =
            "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";

        // spirv-as output of small vertex shaders: a gl_PerVertex style block with Position and ClipDistance[2],
        // and one variant per case the split must handle or refuse. Overlap is a standalone clip output beside a
        // vec4[2] output at location 22.
        private const string Base = "AwIjBwADAQAAAAcAFgAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEcAAwADAAAAAgAAABMAAgAEAAAAIQADAAUAAAAEAAAAFgADAAYAAAAgAAAAFwAEAAcAAAAGAAAABAAAABUABAAIAAAAIAAAAAAAAAAVAAQACQAAACAAAAABAAAAKwAEAAgAAAAKAAAAAgAAABwABAALAAAABgAAAAoAAAAeAAQAAwAAAAcAAAALAAAAIAAEAAwAAAADAAAAAwAAADsABAAMAAAAAgAAAAMAAAArAAQACQAAAA0AAAAAAAAAKwAEAAkAAAAOAAAAAQAAACsABAAGAAAADwAAAAAAgD8gAAQAEAAAAAMAAAAGAAAAIAAEABEAAAADAAAABwAAACwABwAHAAAAEgAAAA8AAAAPAAAADwAAAA8AAAA2AAUABAAAAAEAAAAAAAAABQAAAPgAAgATAAAAQQAFABEAAAAUAAAAAgAAAA0AAAA+AAMAFAAAABIAAABBAAYAEAAAABUAAAACAAAADgAAAA0AAAA+AAMAFQAAAA8AAAD9AAEAOAABAA==";
        private const string Unwritten = "AwIjBwADAQAAAAcAFwAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEgABQADAAAAAgAAAAsAAAAEAAAARwADAAMAAAACAAAAEwACAAQAAAAhAAMABQAAAAQAAAAWAAMABgAAACAAAAAXAAQABwAAAAYAAAAEAAAAFQAEAAgAAAAgAAAAAAAAABUABAAJAAAAIAAAAAEAAAArAAQACAAAAAoAAAACAAAAHAAEAAsAAAAGAAAACgAAACsABAAIAAAADAAAAAEAAAAcAAQADQAAAAYAAAAMAAAAHgAFAAMAAAAHAAAACwAAAA0AAAAgAAQADgAAAAMAAAADAAAAOwAEAA4AAAACAAAAAwAAACsABAAJAAAADwAAAAAAAAArAAQACQAAABAAAAABAAAAKwAEAAYAAAARAAAAAACAPyAABAASAAAAAwAAAAYAAAAgAAQAEwAAAAMAAAAHAAAALAAHAAcAAAAUAAAAEQAAABEAAAARAAAAEQAAADYABQAEAAAAAQAAAAAAAAAFAAAA+AACABUAAABBAAUAEwAAABYAAAACAAAADwAAAD4AAwAWAAAAFAAAAP0AAQA4AAEA";
        private const string Invariant = "AwIjBwADAQAAAAcAFgAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEgABAADAAAAAQAAABIAAABHAAMAAwAAAAIAAAATAAIABAAAACEAAwAFAAAABAAAABYAAwAGAAAAIAAAABcABAAHAAAABgAAAAQAAAAVAAQACAAAACAAAAAAAAAAFQAEAAkAAAAgAAAAAQAAACsABAAIAAAACgAAAAIAAAAcAAQACwAAAAYAAAAKAAAAHgAEAAMAAAAHAAAACwAAACAABAAMAAAAAwAAAAMAAAA7AAQADAAAAAIAAAADAAAAKwAEAAkAAAANAAAAAAAAACsABAAJAAAADgAAAAEAAAArAAQABgAAAA8AAAAAAIA/IAAEABAAAAADAAAABgAAACAABAARAAAAAwAAAAcAAAAsAAcABwAAABIAAAAPAAAADwAAAA8AAAAPAAAANgAFAAQAAAABAAAAAAAAAAUAAAD4AAIAEwAAAEEABQARAAAAFAAAAAIAAAANAAAAPgADABQAAAASAAAAQQAGABAAAAAVAAAAAgAAAA4AAAANAAAAPgADABUAAAAPAAAA/QABADgAAQA=";
        private const string Offset = "AwIjBwADAQAAAAcAFgAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEgABQADAAAAAQAAACMAAAAQAAAARwADAAMAAAACAAAAEwACAAQAAAAhAAMABQAAAAQAAAAWAAMABgAAACAAAAAXAAQABwAAAAYAAAAEAAAAFQAEAAgAAAAgAAAAAAAAABUABAAJAAAAIAAAAAEAAAArAAQACAAAAAoAAAACAAAAHAAEAAsAAAAGAAAACgAAAB4ABAADAAAABwAAAAsAAAAgAAQADAAAAAMAAAADAAAAOwAEAAwAAAACAAAAAwAAACsABAAJAAAADQAAAAAAAAArAAQACQAAAA4AAAABAAAAKwAEAAYAAAAPAAAAAACAPyAABAAQAAAAAwAAAAYAAAAgAAQAEQAAAAMAAAAHAAAALAAHAAcAAAASAAAADwAAAA8AAAAPAAAADwAAADYABQAEAAAAAQAAAAAAAAAFAAAA+AACABMAAABBAAUAEQAAABQAAAACAAAADQAAAD4AAwAUAAAAEgAAAEEABgAQAAAAFQAAAAIAAAAOAAAADQAAAD4AAwAVAAAADwAAAP0AAQA4AAEA";
        private const string Initialized = "AwIjBwADAQAAAAcAFwAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEcAAwADAAAAAgAAABMAAgAEAAAAIQADAAUAAAAEAAAAFgADAAYAAAAgAAAAFwAEAAcAAAAGAAAABAAAABUABAAIAAAAIAAAAAAAAAAVAAQACQAAACAAAAABAAAAKwAEAAgAAAAKAAAAAgAAABwABAALAAAABgAAAAoAAAAeAAQAAwAAAAcAAAALAAAAIAAEAAwAAAADAAAAAwAAAC4AAwADAAAADQAAADsABQAMAAAAAgAAAAMAAAANAAAAKwAEAAkAAAAOAAAAAAAAACsABAAJAAAADwAAAAEAAAArAAQABgAAABAAAAAAAIA/IAAEABEAAAADAAAABgAAACAABAASAAAAAwAAAAcAAAAsAAcABwAAABMAAAAQAAAAEAAAABAAAAAQAAAANgAFAAQAAAABAAAAAAAAAAUAAAD4AAIAFAAAAEEABQASAAAAFQAAAAIAAAAOAAAAPgADABUAAAATAAAAQQAGABEAAAAWAAAAAgAAAA8AAAAOAAAAPgADABYAAAAQAAAA/QABADgAAQA=";
        private const string FloatIndex = "AwIjBwADAQAAAAcAFwAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEcAAwADAAAAAgAAABMAAgAEAAAAIQADAAUAAAAEAAAAFgADAAYAAAAgAAAAFwAEAAcAAAAGAAAABAAAABUABAAIAAAAIAAAAAAAAAAVAAQACQAAACAAAAABAAAAKwAEAAgAAAAKAAAAAgAAABwABAALAAAABgAAAAoAAAAeAAQAAwAAAAcAAAALAAAAIAAEAAwAAAADAAAAAwAAADsABAAMAAAAAgAAAAMAAAArAAQACQAAAA0AAAAAAAAAKwAEAAkAAAAOAAAAAQAAACsABAAGAAAADwAAAAAAgD8gAAQAEAAAAAMAAAAGAAAAIAAEABEAAAADAAAABwAAACwABwAHAAAAEgAAAA8AAAAPAAAADwAAAA8AAAArAAQABgAAABMAAAAAAIA/NgAFAAQAAAABAAAAAAAAAAUAAAD4AAIAFAAAAEEABQARAAAAFQAAAAIAAAANAAAAPgADABUAAAASAAAAQQAGABAAAAAWAAAAAgAAABMAAAANAAAAPgADABYAAAAPAAAA/QABADgAAQA=";
        private const string TwoEntries = "AwIjBwADAQAAAAcAGQAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAADwAGAAAAAAADAAAAc2Vjb25kAAACAAAASAAFAAQAAAAAAAAACwAAAAAAAABIAAUABAAAAAEAAAALAAAAAwAAAEcAAwAEAAAAAgAAABMAAgAFAAAAIQADAAYAAAAFAAAAFgADAAcAAAAgAAAAFwAEAAgAAAAHAAAABAAAABUABAAJAAAAIAAAAAAAAAAVAAQACgAAACAAAAABAAAAKwAEAAkAAAALAAAAAgAAABwABAAMAAAABwAAAAsAAAAeAAQABAAAAAgAAAAMAAAAIAAEAA0AAAADAAAABAAAADsABAANAAAAAgAAAAMAAAArAAQACgAAAA4AAAAAAAAAKwAEAAoAAAAPAAAAAQAAACsABAAHAAAAEAAAAAAAgD8gAAQAEQAAAAMAAAAHAAAAIAAEABIAAAADAAAACAAAACwABwAIAAAAEwAAABAAAAAQAAAAEAAAABAAAAA2AAUABQAAAAEAAAAAAAAABgAAAPgAAgAUAAAAQQAFABIAAAAVAAAAAgAAAA4AAAA+AAMAFQAAABMAAABBAAYAEQAAABYAAAACAAAADwAAAA4AAAA+AAMAFgAAABAAAAD9AAEAOAABADYABQAFAAAAAwAAAAAAAAAGAAAA+AACABcAAABBAAUAEgAAABgAAAACAAAADgAAAD4AAwAYAAAAEwAAAP0AAQA4AAEA";
        private const string TrailingCull = "AwIjBwADAQAAAAcAGAAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAGAAAAAAABAAAAbWFpbgAAAAACAAAASAAFAAMAAAAAAAAACwAAAAAAAABIAAUAAwAAAAEAAAALAAAAAwAAAEgABQADAAAAAgAAAAsAAAAEAAAARwADAAMAAAACAAAAEwACAAQAAAAhAAMABQAAAAQAAAAWAAMABgAAACAAAAAXAAQABwAAAAYAAAAEAAAAFQAEAAgAAAAgAAAAAAAAABUABAAJAAAAIAAAAAEAAAArAAQACAAAAAoAAAACAAAAHAAEAAsAAAAGAAAACgAAACsABAAIAAAADAAAAAEAAAAcAAQADQAAAAYAAAAMAAAAHgAFAAMAAAAHAAAACwAAAA0AAAAgAAQADgAAAAMAAAADAAAAOwAEAA4AAAACAAAAAwAAACsABAAJAAAADwAAAAAAAAArAAQACQAAABAAAAABAAAAKwAEAAYAAAARAAAAAACAPyAABAASAAAAAwAAAAYAAAAgAAQAEwAAAAMAAAAHAAAALAAHAAcAAAAUAAAAEQAAABEAAAARAAAAEQAAADYABQAEAAAAAQAAAAAAAAAFAAAA+AACABUAAABBAAUAEwAAABYAAAACAAAADwAAAD4AAwAWAAAAFAAAAEEABgASAAAAFwAAAAIAAAAQAAAADwAAAD4AAwAXAAAAEQAAAP0AAQA4AAEA";
        private const string Overlap = "AwIjBwADAQAAAAcADwAAAAAAAAARAAIAAQAAABEAAgAgAAAADgADAAAAAAABAAAADwAHAAAAAAABAAAAbWFpbgAAAAACAAAAAwAAAEcABAACAAAACwAAAAMAAABHAAQAAwAAAB4AAAAWAAAAEwACAAQAAAAhAAMABQAAAAQAAAAWAAMABgAAACAAAAAXAAQABwAAAAYAAAAEAAAAFQAEAAgAAAAgAAAAAAAAACsABAAIAAAACQAAAAIAAAAcAAQACgAAAAYAAAAJAAAAHAAEAAsAAAAHAAAACQAAACAABAAMAAAAAwAAAAoAAAAgAAQADQAAAAMAAAALAAAAOwAEAAwAAAACAAAAAwAAADsABAANAAAAAwAAAAMAAAA2AAUABAAAAAEAAAAAAAAABQAAAPgAAgAOAAAA/QABADgAAQA=";

        private static readonly SpirvRelocation Where = new SpirvRelocation(31, 23, 15);

        private static uint[] Words(string Base64)
        {
            byte[] Bytes = Convert.FromBase64String(Base64);
            uint[] Result = new uint[Bytes.Length / 4];
            Buffer.BlockCopy(Bytes, 0, Result, 0, Result.Length * 4);
            return Result;
        }

        private static List<uint[]> Instructions(uint[] Code, int Op)
        {
            List<uint[]> Found = new List<uint[]>();
            for (int i = 5; i < Code.Length;)
            {
                int Len = (int)(Code[i] >> 16);
                Assert.True(Len > 0 && i + Len <= Code.Length, "malformed instruction");
                if ((int)(Code[i] & 0xFFFF) == Op)
                    Found.Add(Code.AsSpan(i, Len).ToArray());
                i += Len;
            }
            return Found;
        }

        private static uint[]? Split(string Base64, SpirvRelocation Relocation)
        {
            uint[] Code = Words(Base64);
            fixed (uint* P = Code)
                return Spirv.SplitBlockBuiltIns(P, Code.Length, Relocation);
        }

        [Fact]
        public void BlockMemberClipDistanceIsLeftWithoutSplit()
        {
            uint[] Code = Words(BlockClipShader);
            fixed (uint* P = Code)
                Spirv.Relocate(P, Code.Length, Where, out SpirvModuleInfo Info);
            Assert.Contains(Instructions(Code, Spirv.OpCapability), c => c[1] == Spirv.CapabilityClipDistance);
        }

        [Fact]
        public void SplitMovesClipDistanceOffTheBlock()
        {
            uint[] Code = Words(BlockClipShader);
            uint[]? Split;
            fixed (uint* P = Code)
                Split = Spirv.SplitBlockBuiltIns(P, Code.Length, Where);
            Assert.NotNull(Split);

            Assert.DoesNotContain(Instructions(Split, Spirv.OpMemberDecorate),
                d => d[3] == Spirv.DecorationBuiltIn && (d[4] == Spirv.BuiltInClipDistance || d[4] == Spirv.BuiltInCullDistance));
            List<uint[]> BuiltIns = Instructions(Split, Spirv.OpDecorate).FindAll(d => d[2] == Spirv.DecorationBuiltIn);
            Assert.Single(BuiltIns, d => d[3] == Spirv.BuiltInClipDistance);
            Assert.DoesNotContain(BuiltIns, d => d[3] == Spirv.BuiltInCullDistance);
            Assert.True(Split[3] > Code[3]);

            fixed (uint* P = Split)
            {
                Spirv.Relocate(P, Split.Length, Where, out SpirvModuleInfo Info);
                Assert.False(Info.Left);
                Assert.True(Info.Relocated);
                Assert.Equal(6, Info.ClipOutputs);
            }
            Assert.DoesNotContain(Instructions(Split, Spirv.OpCapability), c => c[1] == Spirv.CapabilityClipDistance);
            Assert.Contains(Instructions(Split, Spirv.OpDecorate), d => d[2] == Spirv.DecorationLocation && d[3] == 23);
        }

        [Fact]
        public void SplitRefusesAClipMemberBeforeAnotherMember()
        {
            uint[] Code = Words(BlockClipShader);
            for (int i = 5; i < Code.Length;)
            {
                int Len = (int)(Code[i] >> 16);
                if ((int)(Code[i] & 0xFFFF) == Spirv.OpMemberDecorate && Code[i + 3] == Spirv.DecorationBuiltIn && Code[i + 4] == Spirv.BuiltInCullDistance)
                    Code[i + 4] = Spirv.BuiltInPointSize;
                i += Len;
            }

            fixed (uint* P = Code)
                Assert.Null(Spirv.SplitBlockBuiltIns(P, Code.Length, Where));
        }

        [Fact]
        public void SplitRewritesTheBlockItsVariableAndItsAccessChains()
        {
            uint[] Code = Words(Base);
            uint[]? Result = Split(Base, Where);
            Assert.NotNull(Result);

            uint[] Block = Instructions(Code, Spirv.OpTypeStruct)[0];
            uint[] Shrunk = Instructions(Result, Spirv.OpTypeStruct).Find(t => t[1] == Block[1])!;
            Assert.Equal(3, Shrunk.Length);
            Assert.Equal(Block[2], Shrunk[2]);

            uint[] Clip = Instructions(Result, Spirv.OpDecorate).Find(d => d[2] == Spirv.DecorationBuiltIn && d[3] == Spirv.BuiltInClipDistance)!;
            uint ClipVariable = Clip[1];
            Assert.True(ClipVariable >= Code[3] && ClipVariable < Result[3]);
            Assert.Contains(ClipVariable, Instructions(Result, Spirv.OpEntryPoint)[0]);
            uint[] Variable = Instructions(Result, Spirv.OpVariable).Find(v => v[2] == ClipVariable)!;
            Assert.Equal(Spirv.StorageOutput, Variable[3]);
            uint[] Pointer = Instructions(Result, Spirv.OpTypePointer).Find(p => p[1] == Variable[1])!;
            Assert.Equal(Block[3], Pointer[3]);

            List<uint[]> Chains = Instructions(Result, Spirv.OpAccessChain);
            Assert.Single(Chains, c => c[3] == ClipVariable && c.Length == 5);
            Assert.DoesNotContain(Chains, c => c[3] != ClipVariable && c.Length > 5);
        }

        [Fact]
        public void SplitMovesInvariantWithTheMember()
        {
            uint[]? Result = Split(Invariant, Where);
            Assert.NotNull(Result);
            uint ClipVariable = Instructions(Result, Spirv.OpDecorate).Find(d => d[2] == Spirv.DecorationBuiltIn && d[3] == Spirv.BuiltInClipDistance)![1];
            Assert.Contains(Instructions(Result, Spirv.OpDecorate), d => d[1] == ClipVariable && d[2] == Spirv.DecorationInvariant);
            Assert.DoesNotContain(Instructions(Result, Spirv.OpMemberDecorate), d => d[2] == 1);
        }

        [Fact]
        public void SplitDropsDistanceMembersNothingWrites()
        {
            uint[]? Result = Split(Unwritten, Where);
            Assert.NotNull(Result);
            Assert.DoesNotContain(Instructions(Result, Spirv.OpMemberDecorate), d => d[2] >= 1);
            Assert.DoesNotContain(Instructions(Result, Spirv.OpDecorate),
                d => d[2] == Spirv.DecorationBuiltIn && (d[3] == Spirv.BuiltInClipDistance || d[3] == Spirv.BuiltInCullDistance));
            fixed (uint* P = Result)
            {
                Spirv.Relocate(P, Result.Length, Where, out SpirvModuleInfo Info);
                Assert.False(Info.Left);
            }
        }

        [Fact]
        public void SplitMovesClipWhenOnlyClipNeedsALocation()
        {
            Assert.NotNull(Split(TrailingCull, new SpirvRelocation(-1, 23, -1)));
        }

        [Theory]
        [InlineData(nameof(Offset))]
        [InlineData(nameof(Initialized))]
        [InlineData(nameof(FloatIndex))]
        [InlineData(nameof(TwoEntries))]
        public void SplitRefusesWhatItCannotRewrite(string Case)
        {
            string Fixture = Case switch
            {
                nameof(Offset) => Offset,
                nameof(Initialized) => Initialized,
                nameof(FloatIndex) => FloatIndex,
                _ => TwoEntries,
            };
            Assert.Null(Split(Fixture, Where));
        }

        [Fact]
        public void SplitRefusesADuplicateBlockDefinition()
        {
            uint[] Code = Words(Base);
            int At = 5;
            while ((int)(Code[At] & 0xFFFF) != Spirv.OpTypeStruct)
                At += (int)(Code[At] >> 16);
            int Len = (int)(Code[At] >> 16);
            uint[] Doubled = new uint[Code.Length + Len];
            Array.Copy(Code, Doubled, At + Len);
            Array.Copy(Code, At, Doubled, At + Len, Len);
            Array.Copy(Code, At + Len, Doubled, At + 2 * Len, Code.Length - At - Len);
            fixed (uint* P = Doubled)
                Assert.Null(Spirv.SplitBlockBuiltIns(P, Doubled.Length, Where));
        }

        [Fact]
        public void SplitRefusesAnIdBoundTheModuleExceeds()
        {
            uint[] Code = Words(Base);
            Code[3] = 4;
            fixed (uint* P = Code)
                Assert.Null(Spirv.SplitBlockBuiltIns(P, Code.Length, Where));
        }

        [Fact]
        public void RelocationLeavesClipWhenAnOutputArrayCoversItsLocation()
        {
            uint[] Code = Words(Overlap);
            fixed (uint* P = Code)
            {
                Spirv.Relocate(P, Code.Length, Where, out SpirvModuleInfo Info);
                Assert.True(Info.Left);
            }
            Assert.Contains(Instructions(Code, Spirv.OpCapability), c => c[1] == Spirv.CapabilityClipDistance);
        }
    }
}
