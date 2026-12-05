using System;
using System.Buffers.Binary;
using System.Text;

namespace Brovan.Core.Helpers
{
    public readonly record struct ShellLink(string TargetPath, string Arguments, string WorkingDirectory,
        string IconLocation, bool DarwinUnresolved)
    {
        public const int MaxBytes = 64 * 1024;
        private const int HeaderSize = 0x4C;
        private const int MaxPathCharacters = 260;
        private const int MaxArgumentCharacters = 32767;
        private const uint HasTargetIdList = 1;
        private const uint HasLinkInfo = 2;
        private const uint IsUnicode = 0x80;
        private const uint ForceNoLinkInfo = 0x100;
        private const uint HasDarwinId = 0x1000;
        private const uint DarwinSignature = 0xA0000006;
        private static readonly byte[] ClassId = new Guid("00021401-0000-0000-C000-000000000046").ToByteArray();
        private static readonly Encoding Ansi = CodePagesEncodingProvider.Instance.GetEncoding(1252);

        public static bool TryRead(ReadOnlySpan<byte> Data, out ShellLink Link)
        {
            Link = default;
            if (Data.Length < HeaderSize || Data.Length > MaxBytes || U32(Data) != HeaderSize ||
                !Data.Slice(4, 16).SequenceEqual(ClassId))
                return false;

            uint Flags = U32(Data[0x14..]);
            Data = Data[HeaderSize..];
            if ((Flags & HasTargetIdList) != 0)
            {
                if (Data.Length < 2)
                    return false;
                int Size = BinaryPrimitives.ReadUInt16LittleEndian(Data);
                if (Size < 2 || Size > Data.Length - 2 || BinaryPrimitives.ReadUInt16LittleEndian(Data[Size..]) != 0)
                    return false;
                Data = Data[(2 + Size)..];
            }

            string Target = string.Empty;
            if ((Flags & HasLinkInfo) != 0)
            {
                if (!TrySizedBlock(Data, 0, 0, 0x1C, out ReadOnlySpan<byte> Info) || !TryLinkInfo(Info, out Target))
                    return false;

                Data = Data[Info.Length..];
                if ((Flags & ForceNoLinkInfo) != 0)
                    Target = string.Empty;
            }

            bool Wide = (Flags & IsUnicode) != 0;
            if (!TryStringData(ref Data, Flags, 0x04, Wide, MaxPathCharacters, out _) ||
                !TryStringData(ref Data, Flags, 0x08, Wide, MaxPathCharacters, out string RelativePath) ||
                !TryStringData(ref Data, Flags, 0x10, Wide, MaxPathCharacters, out string WorkingDirectory) ||
                !TryStringData(ref Data, Flags, 0x20, Wide, MaxArgumentCharacters, out string Arguments) ||
                !TryStringData(ref Data, Flags, 0x40, Wide, MaxPathCharacters, out string IconLocation))
                return false;

            bool Darwin = false;
            while (Data.Length != 0)
            {
                if (Data.Length < 4)
                    return false;
                if (U32(Data) < 4)
                {
                    if (Data.Length != 4)
                        return false;
                    break;
                }

                if (!TrySizedBlock(Data, 0, 0, 8, out ReadOnlySpan<byte> Block))
                    return false;
                if (U32(Block[4..]) == DarwinSignature)
                {
                    if (Darwin || Block.Length != 0x314 ||
                        !TryTerminated(Block[..0x10C], 8, 8, false, out _) ||
                        !TryTerminated(Block, 0x10C, 0x10C, true, out _))
                        return false;
                    Darwin = true;
                }

                Data = Data[Block.Length..];
                if (Data.Length == 0)
                    return false;
            }

            if ((Flags & HasDarwinId) != 0 && !Darwin)
                return false;

            Link = new ShellLink(Darwin ? string.Empty : Target.Length == 0 ? RelativePath : Target,
                Arguments, WorkingDirectory, IconLocation, Darwin);
            return true;
        }

        private static bool TryLinkInfo(ReadOnlySpan<byte> Info, out string Target)
        {
            Target = string.Empty;
            uint Header = U32(Info[4..]);
            if (Header > Info.Length || (Header != 0x1C && Header < 0x24))
                return false;

            uint Flags = U32(Info[8..]);
            uint VolumeOffset = U32(Info[0xC..]);
            uint LocalOffset = U32(Info[0x10..]);
            uint NetworkOffset = U32(Info[0x14..]);
            uint LocalWide = Header >= 0x24 ? U32(Info[0x1C..]) : 0;
            uint SuffixWide = Header >= 0x24 ? U32(Info[0x20..]) : 0;
            if (!TryTerminated(Info, U32(Info[0x18..]), Header, false, out string Suffix) ||
                (SuffixWide != 0 && !TryTerminated(Info, SuffixWide, Header, true, out Suffix)))
                return false;

            if ((Flags & 2) != 0 ? !ValidNetwork(Info, NetworkOffset, Header) : NetworkOffset != 0)
                return false;
            if ((Flags & 1) == 0)
                return VolumeOffset == 0 && LocalOffset == 0 && LocalWide == 0;

            if (!TrySizedBlock(Info, VolumeOffset, Header, 0x10, out ReadOnlySpan<byte> Volume) ||
                !ValidVolumeLabel(Volume) || !TryTerminated(Info, LocalOffset, Header, false, out string Local) ||
                (LocalWide != 0 && !TryTerminated(Info, LocalWide, Header, true, out Local)))
                return false;

            Target = Local + Suffix;
            return true;
        }

        private static bool ValidVolumeLabel(ReadOnlySpan<byte> Volume)
        {
            uint Label = U32(Volume[0xC..]);
            if (Label == 0x14)
                return Volume.Length >= 0x14 && TryTerminated(Volume, U32(Volume[0x10..]), 0x14, true, out _);

            return TryTerminated(Volume, Label, 0x10, false, out _);
        }

        private static bool ValidNetwork(ReadOnlySpan<byte> Info, uint Offset, uint Header)
        {
            if (!TrySizedBlock(Info, Offset, Header, 0x14, out ReadOnlySpan<byte> Network))
                return false;

            uint Name = U32(Network[8..]);
            uint Device = U32(Network[0xC..]);
            uint NetworkHeader = Name > 0x14 ? 0x1Cu : 0x14u;
            if (Network.Length < NetworkHeader || !TryTerminated(Network, Name, NetworkHeader, false, out _) ||
                (Device != 0 && !TryTerminated(Network, Device, NetworkHeader, false, out _)))
                return false;

            if (NetworkHeader == 0x14)
                return true;

            uint DeviceWide = U32(Network[0x18..]);
            return TryTerminated(Network, U32(Network[0x14..]), NetworkHeader, true, out _) &&
                (DeviceWide == 0 || TryTerminated(Network, DeviceWide, NetworkHeader, true, out _));
        }

        private static bool TrySizedBlock(ReadOnlySpan<byte> Data, uint Offset, uint MinimumOffset, int MinimumSize,
            out ReadOnlySpan<byte> Block)
        {
            Block = default;
            if (Data.Length < 4 || Offset < MinimumOffset || Offset > Data.Length - 4)
                return false;
            Data = Data[(int)Offset..];
            uint Size = U32(Data);
            if (Size < MinimumSize || Size > Data.Length)
                return false;

            Block = Data[..(int)Size];
            return true;
        }

        private static bool TryStringData(ref ReadOnlySpan<byte> Data, uint Flags, uint Mask, bool Wide, int Limit, out string Value)
        {
            Value = string.Empty;
            if ((Flags & Mask) == 0)
                return true;
            if (Data.Length < 2)
                return false;

            int Count = BinaryPrimitives.ReadUInt16LittleEndian(Data);
            int Width = Wide ? 2 : 1;
            if (Count > Limit || Count > (Data.Length - 2) / Width)
                return false;

            int Bytes = Count * Width;
            if (!TryDecode(Data.Slice(2, Bytes), Wide, out Value))
                return false;
            Data = Data[(2 + Bytes)..];
            return true;
        }

        private static bool TryTerminated(ReadOnlySpan<byte> Data, uint Offset, uint Header, bool Wide, out string Value)
        {
            Value = string.Empty;
            if (Offset < Header || Offset >= Data.Length)
                return false;

            int Width = Wide ? 2 : 1;
            Data = Data[(int)Offset..];
            int Count = Math.Min(Data.Length / Width, MaxPathCharacters + 1);
            for (int Index = 0; Index < Count; Index++)
            {
                int At = Index * Width;
                if (Data[At] == 0 && (!Wide || Data[At + 1] == 0))
                {
                    return TryDecode(Data[..At], Wide, out Value);
                }
            }

            return false;
        }

        private static bool TryDecode(ReadOnlySpan<byte> Data, bool Wide, out string Value)
        {
            Value = string.Empty;
            if (Wide)
            {
                for (int At = 0; At < Data.Length; At += 2)
                {
                    char Character = (char)BinaryPrimitives.ReadUInt16LittleEndian(Data[At..]);
                    if (!char.IsSurrogate(Character))
                        continue;
                    if (!char.IsHighSurrogate(Character) || Data.Length - At < 4 ||
                        !char.IsLowSurrogate((char)BinaryPrimitives.ReadUInt16LittleEndian(Data[(At + 2)..])))
                        return false;
                    At += 2;
                }
            }
            Value = (Wide ? Encoding.Unicode : Ansi).GetString(Data);
            return !Value.Contains('\0');
        }

        private static uint U32(ReadOnlySpan<byte> Data) => BinaryPrimitives.ReadUInt32LittleEndian(Data);
    }
}
