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

        // Microsoft stamps a build again, and the symbol server gives the newest stamp under the key of the old one. The revisions of
        // a row are one build, so the one that was read gives its facts to the others.
        protected virtual (ushort Build, ushort[] Revisions)[] Stamps { get; } = { };

        internal List<VersionResult> WithStamps(IReadOnlyList<VersionResult> Results)
        {
            List<VersionResult> All = new(Results);
            foreach ((ushort Build, ushort[] Revisions) in Stamps)
            {
                foreach (PeMachine Machine in Machines)
                {
                    List<VersionResult> Read = Results.Where(Result => Result.Machine == Machine && Result.Build == Build && Revisions.Contains(Result.Revision)).ToList();
                    if (Read.Count == 0)
                        continue;

                    if (Read.Any(Result => Result.Facts != Read[0].Facts))
                        throw new FactException($"{Name}: stamps of one build of {Build} have different facts");

                    All.AddRange(Revisions.Except(Read.Select(Result => Result.Revision)).Select(Revision => Read[0] with { Revision = Revision }));
                }
            }

            return All;
        }

        protected override void WriteSourceNotes(SourceWriter Code)
        {
            if (Stamps.Length == 0)
                return;

            Code.Line("//");
            foreach ((ushort Build, ushort[] Revisions) in Stamps)
                Code.Line($"// One build with several stamps, not each of them read: {string.Join(", ", Revisions.Select(Revision => $"{Build}.{Revision}"))}");
        }
    }
}
