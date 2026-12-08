namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // WARP's allocation private data. Brovan.WinFacts checks UMResource::InitResource against it per Windows version.
    internal static class WarpAllocationLayout
    {
        internal const int Size = 96;
        internal const int OffsetKind = 0;
        internal const int OffsetWidth = 4;
        internal const int OffsetHeight = 8;
        internal const int OffsetDepth = 12;
        internal const int OffsetFormat = 16;
        internal const int OffsetPitch = 20;
        internal const int OffsetBytes = 24;
        internal const int OffsetArraySize = 28;
        internal const int OffsetMipLevels = 32;
        internal const int OffsetCpuAccess = 36;
        internal const int OffsetBind = 40;
        internal const int OffsetSampleDesc = 44;
        internal const int OffsetFlags = 88;
        internal const uint KindBuffer = 1;
        internal const uint KindTexture2D = 3;
        internal const uint FlagsSingleRow = 0x410000;
        internal const uint FlagsPresentEvents = 0x11;

        // The flags d3d10warp writes for a shared render target texture.
        internal const uint SurfaceFlags = 0x00280080;

        internal static readonly (int Offset, int Bytes)[] Fields =
        {
            (OffsetKind, 4), (OffsetWidth, 4), (OffsetHeight, 4), (OffsetDepth, 4), (OffsetFormat, 4), (OffsetPitch, 4),
            (OffsetBytes, 4), (OffsetArraySize, 4), (OffsetMipLevels, 4), (OffsetCpuAccess, 4), (OffsetBind, 4),
            (OffsetSampleDesc, 8), (OffsetFlags, 4),
        };

        // The flag bits UMResource::InitResource tests.
        internal static readonly uint[] TestedFlags = { 0x200000, 0x200, 0x7000, FlagsPresentEvents };
    }

    // D3D11_DXGI_SHARED_RESOURCE version 4, a shared resource's runtime data. Brovan.WinFacts checks d3d11's open against it.
    internal static class D3D11SharedResourceLayout
    {
        internal const int Size = 0x68;
        internal const int OffsetVersion = 4;
        internal const uint Version = 4;
        internal const int OffsetDimension = 0x38;
        internal const uint DimensionTexture2D = 3;
        internal const int OffsetDescription = 0x3C;
    }
}
