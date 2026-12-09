using Brovan.WinFacts.Readers;

namespace Brovan.WinFacts.Rules
{
    internal sealed record VersionInputs(ushort Build, ushort Revision, PeImage Image, PdbPublics Publics);

    // Fact groups use Windows binaries and PDBs from the symbol server.
    internal abstract class FactGroup : GeneratedTable
    {
        internal static readonly FactGroup[] All = { new CompositionGroup(), new CompositionNamesGroup(), new D3D11SharedResourceGroup(), new WarpAllocationGroup() };

        internal abstract string Name { get; }

        internal abstract string Extract(VersionInputs Inputs);
    }
}
