using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Fuzz;

internal static class ShellLinkTarget
{
    public static void Run(ReadOnlySpan<byte> Data) => ShellLink.TryRead(Data, out _);

    public static IEnumerable<byte[]> Seeds()
    {
        byte[] Header = new byte[0x4C];
        Header[0] = 0x4C;
        new Guid("00021401-0000-0000-C000-000000000046").TryWriteBytes(Header.AsSpan(4, 16));
        yield return Header.ToArray();

        string Target = @"C:\Programs\sample.exe";
        byte[] Local = Encoding.ASCII.GetBytes(Target + "\0");
        byte[] Info = new byte[0x1C + 0x11 + Local.Length + 1];
        BinaryPrimitives.WriteInt32LittleEndian(Info, Info.Length);
        Info[4] = 0x1C;
        Info[8] = 1;
        Info[0xC] = 0x1C;
        Info[0x10] = 0x2D;
        Info[0x18] = (byte)(Info.Length - 1);
        Info[0x1C] = 0x11;
        Info[0x28] = 0x10;
        Local.CopyTo(Info, 0x2D);
        Header[0x14] = 2;
        yield return [.. Header, .. Info, 0, 0, 0, 0];

        byte[] Wide = Encoding.Unicode.GetBytes(Target + "\0");
        byte[] WideInfo = new byte[0x24 + 0x11 + Local.Length + 1 + Wide.Length + 2];
        BinaryPrimitives.WriteInt32LittleEndian(WideInfo, WideInfo.Length);
        WideInfo[4] = 0x24;
        WideInfo[8] = 1;
        WideInfo[0xC] = 0x24;
        WideInfo[0x10] = 0x35;
        WideInfo[0x18] = (byte)(0x35 + Local.Length);
        WideInfo[0x1C] = (byte)(0x36 + Local.Length);
        WideInfo[0x20] = (byte)(WideInfo.Length - 2);
        WideInfo[0x24] = 0x11;
        WideInfo[0x30] = 0x10;
        Local.CopyTo(WideInfo, 0x35);
        Wide.CopyTo(WideInfo, 0x36 + Local.Length);
        yield return [.. Header, .. WideInfo, 0, 0, 0, 0];

        Header[0x14] = 0xA8;
        byte[] Relative = Encoding.Unicode.GetBytes(@"..\sample.exe");
        byte[] Arguments = Encoding.Unicode.GetBytes("/start");
        yield return [.. Header, (byte)(Relative.Length / 2), 0, .. Relative,
            (byte)(Arguments.Length / 2), 0, .. Arguments, 0, 0, 0, 0];

        Header[0x14] = 0;
        Header[0x15] = 0x10;
        byte[] Darwin = new byte[0x314];
        BinaryPrimitives.WriteInt32LittleEndian(Darwin, Darwin.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(Darwin.AsSpan(4), 0xA0000006);
        yield return [.. Header, .. Darwin, 0, 0, 0, 0];
    }

    public static string Dictionary() =>
        """
        "\x4c\x00\x00\x00\x01\x14\x02\x00"
        "\x1c\x00\x00\x00"
        "\x24\x00\x00\x00"
        "\x14\x03\x00\x00\x06\x00\x00\xa0"
        ".exe"
        """;
}
