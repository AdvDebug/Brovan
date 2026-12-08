using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.WinFacts.Readers;
using Iced.Intel;

namespace Brovan.WinFacts.Rules
{
    // d3d11 opens a shared resource from its runtime data. A version holds when the open keeps a runtime blob of the layout's
    // size, tells version 4 by the dword at its offset, and sends dimension 3 with the description at its offset to the
    // Texture2D worker.
    internal sealed class D3D11SharedResourceGroup : FactGroup
    {
        private const string Holds = "holds";
        private const string QueryAndOpen = "?QueryAndOpenSharedResource@CDevice@@";
        private const string OpenInternal = "?OpenSharedResourceInternalImpl@CDevice@@";
        private const string Texture2DWorker = "?CreateTexture2D_Worker@CDevice@@";
        private const int MaxDispatchSteps = 4;

        internal override string Name => "d3d11-shared-resource";

        internal override string KeyFile => "d3d11.dll";

        internal override PeMachine[] Machines { get; } = { PeMachine.x86, PeMachine.x64 };

        internal override string OutputPath => "Brovan/Core/Emulation/OS/Windows/Win32k/D3D11SharedResourceLayout.Generated.cs";

        protected override string Namespace => "Brovan.Core.Emulation.OS.Windows.Win32k";

        protected override string SetClass => "D3D11SharedResourceLayoutSet";

        protected override string UnknownVersion => "null";

        protected override (PeMachine Machine, ushort Build, ushort Revision)[] RunVersions { get; } = { };

        internal override string Extract(VersionInputs Inputs)
        {
            PeImage Image = Inputs.Image;
            Function Query = Function.Decode(Image, Inputs.Publics, Inputs.Publics.Find(QueryAndOpen));
            if (!Query.Instructions.Any(Instruction => Instruction.Mnemonic == Mnemonic.Cmp && Instruction.Op0Kind == OpKind.Memory &&
                    Instruction.Op1Kind.IsImmediate() && Instruction.GetImmediate(1) == D3D11SharedResourceLayout.Size))
                throw new FactException($"{Query.Name}: no runtime data size check against 0x{D3D11SharedResourceLayout.Size:X}");

            Function Open = Function.Decode(Image, Inputs.Publics, Inputs.Publics.Find(OpenInternal));
            Instruction[] Versions = Open.Instructions.Where(Instruction => Instruction.Mnemonic == Mnemonic.Cmp && Instruction.Op0Kind == OpKind.Memory &&
                Instruction.MemoryIndex == Register.None && Instruction.MemoryDisplacement64 == D3D11SharedResourceLayout.OffsetVersion &&
                Instruction.Op1Kind.IsImmediate() && Instruction.GetImmediate(1) == D3D11SharedResourceLayout.Version).ToArray();
            if (Versions.Length != 1 || !Open.TryGet(Versions[0].NextIP, out Instruction Branch) || Branch.ConditionCode is not (ConditionCode.e or ConditionCode.ne))
                throw new FactException($"{Open.Name}: {Versions.Length} version {D3D11SharedResourceLayout.Version} checks at +{D3D11SharedResourceLayout.OffsetVersion}");

            ulong Equal = Branch.ConditionCode == ConditionCode.ne ? Branch.NextIP : Branch.NearBranchTarget;
            HashSet<ulong> OnVersion = Open.Reachable(Equal);
            Dictionary<ulong, HashSet<Register>> Holding = Open.Aliases(BlobOrigin(Open, Versions[0]), Versions[0].MemoryBase, Image.Is64);
            Instruction Dimension = Open.Instructions.FirstOrDefault(Instruction => OnVersion.Contains(Instruction.IP) && Instruction.Mnemonic == Mnemonic.Mov &&
                Instruction.Op0Kind == OpKind.Register && Instruction.Op1Kind == OpKind.Memory && ReadsThrough(Holding, Instruction, D3D11SharedResourceLayout.OffsetDimension));
            if (Dimension.Mnemonic != Mnemonic.Mov)
                throw new FactException($"{Open.Name}: no load of the dimension at +0x{D3D11SharedResourceLayout.OffsetDimension:X}");

            // The description pointer is formed where the dispatch on the dimension starts.
            Dictionary<ulong, HashSet<Register>> Selectors = Open.Aliases(Dimension.NextIP, Dimension.Op0Register, Image.Is64);
            Instruction Description = Open.Instructions.FirstOrDefault(Instruction => Selectors.ContainsKey(Instruction.IP) && Instruction.Mnemonic == Mnemonic.Lea &&
                ReadsThrough(Holding, Instruction, D3D11SharedResourceLayout.OffsetDescription));
            if (Description.Mnemonic != Mnemonic.Lea || DispatchSelector(Open, Description, Selectors) is not Register Selector)
                throw new FactException($"{Open.Name}: no description pointer at +0x{D3D11SharedResourceLayout.OffsetDescription:X} where the dimension dispatch starts");

            Switch Dispatch = Switch.Read(Open, Description.IP, Selector);
            if (Dispatch.Cases.Count <= D3D11SharedResourceLayout.DimensionTexture2D)
                throw new FactException($"{Open.Name}: the dimension dispatch has no case {D3D11SharedResourceLayout.DimensionTexture2D}");

            ulong Case = Dispatch.Cases[(int)D3D11SharedResourceLayout.DimensionTexture2D];
            HashSet<ulong> FromCase = Open.Reachable(Case);
            if (!Open.Instructions.Any(Instruction => Instruction.FlowControl == FlowControl.Call && CalleeIs(Inputs, Instruction, Texture2DWorker) &&
                    FromCase.Contains(Instruction.IP)))
                throw new FactException($"{Open.Name}: dimension {D3D11SharedResourceLayout.DimensionTexture2D} does not reach {Texture2DWorker}");

            return Holds;
        }

        // The dimension register the first compare after the description pointer tests, on the straight line that follows it.
        private static Register? DispatchSelector(Function Open, in Instruction Description, Dictionary<ulong, HashSet<Register>> Selectors)
        {
            ulong Ip = Description.NextIP;
            for (int Step = 0; Step < MaxDispatchSteps && Open.TryGet(Ip, out Instruction Instruction) && Selectors.TryGetValue(Ip, out HashSet<Register> Here); Step++)
            {
                if (Instruction.Mnemonic is Mnemonic.Cmp or Mnemonic.Sub or Mnemonic.Dec && Instruction.Op0Kind == OpKind.Register &&
                    Here.Contains(Instruction.Op0Register.GetFullRegister()))
                    return Instruction.Op0Register;

                if (Open.Successors(Ip).Count != 1)
                    return null;

                Ip = Instruction.NextIP;
            }

            return null;
        }

        // The blob register's value is followed from its last write before the version check, or from the entry.
        private static ulong BlobOrigin(Function Open, in Instruction Version)
        {
            InstructionInfoFactory Info = new();
            Register Blob = Version.MemoryBase.GetFullRegister();
            ulong Origin = Open.Address;
            foreach (Instruction Instruction in Open.Instructions)
            {
                if (Instruction.IP >= Version.IP)
                    break;

                if (Info.GetInfo(Instruction).GetUsedRegisters().Any(Used => Used.Register.GetFullRegister() == Blob &&
                        Used.Access is OpAccess.Write or OpAccess.ReadWrite or OpAccess.CondWrite or OpAccess.ReadCondWrite))
                    Origin = Instruction.NextIP;
            }

            return Origin;
        }

        private static bool ReadsThrough(Dictionary<ulong, HashSet<Register>> Holding, in Instruction Instruction, int Offset)
            => Holding.TryGetValue(Instruction.IP, out HashSet<Register> Here) && Instruction.MemoryIndex == Register.None &&
               Instruction.MemoryDisplacement64 == (ulong)Offset && Here.Contains(Instruction.MemoryBase.GetFullRegister());

        private static bool CalleeIs(VersionInputs Inputs, in Instruction Call, string Prefix)
        {
            ulong Base = Inputs.Image.ImageBase;
            ulong Target = Call.NearBranchTarget;
            return Call.Op0Kind is OpKind.NearBranch32 or OpKind.NearBranch64 && Target >= Base && Target - Base < Inputs.Image.SizeOfImage &&
                   Inputs.Publics.NameAt((uint)(Target - Base)) is string Name && Name.StartsWith(Prefix, StringComparison.Ordinal);
        }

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
