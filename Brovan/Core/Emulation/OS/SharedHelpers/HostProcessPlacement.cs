using System;
using Brovan.Android;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class HostProcessPlacement
    {
        private static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_BACKGROUND_CORES") == "1";

        private bool PlacedOnSmallCores;

        internal static HostProcessPlacement CreateForHost() =>
            !Disabled && AndroidHost.IsActive && AndroidHost.HasTwoCoreGroups ? new HostProcessPlacement() : null;

        // The caller asks again and again, because the host can undo the placement.
        internal void Update(bool Background) => AndroidHost.PlaceProcess(Background, ref PlacedOnSmallCores);
    }
}
