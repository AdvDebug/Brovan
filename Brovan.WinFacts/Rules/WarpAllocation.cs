using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.WinFacts.Readers;
using Iced.Intel;

namespace Brovan.WinFacts.Rules
{
    // UMResource::InitResource opens a shared resource from WARP's allocation private data. A version holds when it refuses any
    // other count or size, reads only the fields WarpAllocationLayout lists, and tests only the flag bits it lists.
    internal sealed class WarpAllocationGroup : FactGroup
    {
        private const string Holds = "holds";
        private const string InitResource = "?InitResource@UMResource@@";
        private const string OpenArgument = "D3D10DDIARG_OPENRESOURCE";
        private const int MaxFlagSteps = 8;

        internal override string Name => "warp-allocation";

        internal override string KeyFile => "d3d10warp.dll";

        internal override PeMachine[] Machines { get; } = { PeMachine.x86, PeMachine.x64 };

        internal override string OutputPath => "Brovan/Core/Emulation/OS/Windows/Win32k/WarpAllocationLayout.Generated.cs";

        protected override string Namespace => "Brovan.Core.Emulation.OS.Windows.Win32k";

        protected override string SetClass => "WarpAllocationLayoutSet";

        protected override string UnknownVersion => "null";

        protected override (PeMachine Machine, ushort Build, ushort Revision)[] RunVersions { get; } = { };

        internal override string Extract(VersionInputs Inputs)
        {
            PeImage Image = Inputs.Image;
            uint[] Candidates = Inputs.Publics.NamesStartingWith(InitResource).Where(Symbol => Symbol.Name.Contains(OpenArgument, StringComparison.Ordinal))
                .Select(Symbol => Symbol.Rva).Distinct().ToArray();
            if (Candidates.Length != 1)
                throw new FactException($"{Candidates.Length} {InitResource} functions take {OpenArgument}");

            Function Open = Function.Decode(Image, Inputs.Publics, Candidates[0]);
            int Pointer = Image.Is64 ? 8 : 4;
            Instruction Count = Open.Instructions.FirstOrDefault(Instruction => IsMemoryCompare(Instruction, 0, 1));
            if (Count.Mnemonic != Mnemonic.Cmp)
                throw new FactException($"{Open.Name}: no check that one allocation is opened");

            Instruction Infos = FirstLoad(Open, Count.IP, Count.MemoryBase, Pointer);
            Instruction Size = Open.Instructions.FirstOrDefault(Instruction => Instruction.IP > Infos.IP && Instruction.Mnemonic == Mnemonic.Cmp &&
                Instruction.Op0Kind == OpKind.Memory && Instruction.MemoryBase == Infos.Op0Register && Instruction.MemoryDisplacement64 == (ulong)(2 * Pointer));
            if (Size.Mnemonic != Mnemonic.Cmp || !Size.Op1Kind.IsImmediate() || Size.GetImmediate(1) != WarpAllocationLayout.Size)
                throw new FactException($"{Open.Name}: the private data size check is not {WarpAllocationLayout.Size}");

            Instruction Blob = FirstLoad(Open, Size.IP, Infos.Op0Register, Pointer);
            List<(ulong Ip, int Offset, int Bytes)> Reads = Open.ReadsThrough(Blob.NextIP, Blob.Op0Register, Image.Is64);
            HashSet<ulong> Unreached = UnreachedByBrovan(Open, Reads);
            foreach ((ulong Ip, int Offset, int Bytes) in Reads)
            {
                if (!WarpAllocationLayout.Fields.Any(Field => Offset >= Field.Offset && Offset + Bytes <= Field.Offset + Field.Bytes) && !Unreached.Contains(Ip))
                    throw new FactException($"{Open.Name}: reads +0x{Offset:X}:{Bytes} at 0x{Ip - Image.ImageBase:X}, which the layout does not list");

                if (Offset >= WarpAllocationLayout.OffsetFlags && Offset < WarpAllocationLayout.OffsetFlags + 4 && FlagMask(Open, Ip, Offset) is uint Mask &&
                    !WarpAllocationLayout.TestedFlags.Any(Known => (Mask & ~Known) == 0))
                    throw new FactException($"{Open.Name}: tests flag bits 0x{Mask:X} at 0x{Ip - Image.ImageBase:X}, which the layout does not list");
            }

            return Holds;
        }

        private static HashSet<ulong> UnreachedByBrovan(Function Open, List<(ulong Ip, int Offset, int Bytes)> Reads)
        {
            HashSet<ulong> Unreached = new();
            foreach ((ulong Ip, int Offset, _) in Reads)
            {
                if (Offset != WarpAllocationLayout.OffsetFlags || !Open.TryGet(Ip, out Instruction Test) || Test.Mnemonic != Mnemonic.Test ||
                    !Test.Op1Kind.IsImmediate() || (Test.GetImmediate(1) & WarpAllocationLayout.SurfaceFlags) != 0 ||
                    !Open.TryGet(Test.NextIP, out Instruction Branch) || Branch.FlowControl != FlowControl.ConditionalBranch)
                    continue;

                ulong Set = Branch.ConditionCode switch
                {
                    ConditionCode.e => Branch.NextIP,
                    ConditionCode.ne => Branch.NearBranchTarget,
                    _ => 0,
                };
                if (Set != 0)
                    Unreached.UnionWith(Open.Dominated(Set));
            }

            return Unreached;
        }

        // The mask a read of the flags is tested with, or null when the value is passed on untested.
        private static uint? FlagMask(Function Open, ulong Ip, int Offset)
        {
            Open.TryGet(Ip, out Instruction Read);
            int Shift = (Offset - WarpAllocationLayout.OffsetFlags) * 8;
            if (Read.Mnemonic == Mnemonic.Test && Read.Op1Kind.IsImmediate())
                return (uint)(Read.GetImmediate(1) << Shift);

            if (Read.Mnemonic != Mnemonic.Mov || Read.Op0Kind != OpKind.Register)
                return null;

            Register Value = Read.Op0Register.GetFullRegister();
            ulong Next = Read.NextIP;
            for (int Step = 0; Step < MaxFlagSteps && Open.TryGet(Next, out Instruction Instruction); Step++)
            {
                bool OnValue = Instruction.Op0Kind == OpKind.Register && Instruction.Op0Register.GetFullRegister() == Value;
                if (OnValue && Instruction.Mnemonic == Mnemonic.Shr && Instruction.Op1Kind.IsImmediate())
                    Shift += (int)Instruction.GetImmediate(1);
                else if (OnValue && Instruction.Mnemonic is Mnemonic.And or Mnemonic.Test && Instruction.Op1Kind.IsImmediate())
                    return (uint)(Instruction.GetImmediate(1) << Shift);
                else if (OnValue || Open.Successors(Instruction.IP).Count != 1)
                    return null;

                Next = Instruction.NextIP;
            }

            return null;
        }

        private static Instruction FirstLoad(Function Open, ulong After, Register Base, int Displacement)
        {
            Instruction Load = Open.Instructions.FirstOrDefault(Instruction => Instruction.IP > After && Instruction.Mnemonic == Mnemonic.Mov &&
                Instruction.Op0Kind == OpKind.Register && Instruction.Op1Kind == OpKind.Memory && Instruction.MemoryBase == Base &&
                Instruction.MemoryIndex == Register.None && Instruction.MemoryDisplacement64 == (ulong)Displacement);
            if (Load.Mnemonic != Mnemonic.Mov)
                throw new FactException($"{Open.Name}: no load of +{Displacement} through {Base} after 0x{After:X}");

            return Load;
        }

        private static bool IsMemoryCompare(in Instruction Instruction, int Displacement, ulong Value)
            => Instruction.Mnemonic == Mnemonic.Cmp && Instruction.Op0Kind == OpKind.Memory && Instruction.MemoryIndex == Register.None &&
               Instruction.MemoryBase is not (Register.RSP or Register.RBP or Register.ESP or Register.EBP) &&
               Instruction.MemoryDisplacement64 == (ulong)Displacement && Instruction.Op1Kind.IsImmediate() && Instruction.GetImmediate(1) == Value;

        protected override void WriteTypes(SourceWriter Code)
        {
        }

        protected override void WriteMembers(SourceWriter Code)
        {
            Code.Line($"        private {SetClass}()");
            Code.Line("        {");
            Code.Line("        }");
        }

        protected override void WriteSet(SourceWriter Code, string Facts)
        {
            if (Facts != Holds)
                throw new InvalidDataException($"unknown facts {Facts}");

            Code.Line("            );");
        }
    }
}
