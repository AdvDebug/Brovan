using System;
using System.Buffers.Binary;
using System.Text;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class GuestMediaTransforms
    {
        private static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_GUEST_MFT") == "1";

        private const string ClassesKey = @"\Registry\Machine\SOFTWARE\Classes";
        private const string TransformsKey = ClassesKey + @"\MediaFoundation\Transforms";
        private const string HardwareMftKey = @"\Registry\Machine\SOFTWARE\Microsoft\Windows Media Foundation\HardwareMFT";
        private const string EnableDecodersValue = "EnableDecoders";

        private static readonly Guid VideoDecoderCategory = new Guid("d6c02d4b-6833-45b4-971a-05a4b04bab91");
        private static readonly Guid MediaTypeVideo = new Guid("73646976-0000-0010-8000-00aa00389b71");
        private static readonly Guid SubtypeH264 = new Guid("34363248-0000-0010-8000-00aa00389b71");
        private static readonly Guid SubtypeH264Es = new Guid("3f40f4f0-5622-4ff8-b6d8-a17a584bee5e");
        private static readonly Guid SubtypeNv12 = new Guid("3231564e-0000-0010-8000-00aa00389b71");

        private static readonly Guid HardwareUrlAttribute = new Guid("2fb866ac-b078-4942-ab6c-003d05cda674");
        private static readonly Guid HardwareVendorAttribute = new Guid("3aecb0cc-035b-4bcc-8185-2b8d551ef3af");
        private static readonly Guid DynamicFormatChangeAttribute = new Guid("53476a11-3f13-49fb-ac42-ee2733c96741");
        private static readonly Guid MeritAttribute = new Guid("88a7cb15-7b07-4a34-9128-e64c6703c4d3");
        private static readonly Guid AsyncAttribute = new Guid("f81a699a-649a-497d-8c73-29f8fed6ad7a");

        // brovmf.cpp: CLSID_BrovanH264DecoderMft and its HardwareUrl, InputSubtypes.
        private static readonly Guid H264DecoderClsid = new Guid("58c48fcc-a7e5-4430-a91c-174793fb5b04");
        private const string H264DecoderFile = "brovmf.dll";
        private const string H264DecoderName = "Brovan H264 Video Decoder MFT";

        // MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_HARDWARE
        private const uint HardwareAsyncFlags = 6;

        // MFTEnum2 needs merit for adapter matching. MFGetMFTMerit checks nonzero merit against the OPM certificate.
        private const uint Merit = 0;

        // NT: PROPVARIANT types in an MFGetAttributesAsBlob blob.
        private const ushort VtUInt32 = 19;
        private const ushort VtString = 31;

        // mfreadwrite filters hardware MFTs by the DXGI vendor ID. Registration uses the guest's registry view.
        internal static void Publish(WinSysHelper WinHelper, uint DxgiVendorId)
        {
            if (Disabled || DxgiVendorId == 0)
                return;

            string Directory = WinHelper.IsX86Guest ? "SysWOW64" : "System32";
            string DllPath = WindowsVersionInfo.SystemRoot + "\\" + Directory + "\\" + H264DecoderFile;
            if (!GeneralHelper.IO.VirtualCopyExists(DllPath))
                return;

            string Clsid = H264DecoderClsid.ToString("D");
            string ServerKey = ClassesKey + @"\CLSID\{" + Clsid + @"}\InprocServer32";
            string TransformKey = TransformsKey + "\\" + Clsid;
            string CategoryLink = TransformsKey + @"\Categories\" + VideoDecoderCategory.ToString("D") + "\\" + Clsid;

            if (!WinHelper.CreateRegistryKeyPath(ServerKey, true, out _)
                || !SetString(WinHelper, ServerKey, string.Empty, DllPath)
                || !SetString(WinHelper, ServerKey, "ThreadingModel", "Both"))
                return;

            if (!WinHelper.CreateRegistryKeyPath(TransformKey, true, out _)
                || !SetString(WinHelper, TransformKey, string.Empty, H264DecoderName)
                || !WinHelper.SetRegistryValue(TransformKey, "InputTypes", WinSysHelper.RegBinary,
                    EncodeTypes((MediaTypeVideo, SubtypeH264), (MediaTypeVideo, SubtypeH264Es)))
                || !WinHelper.SetRegistryValue(TransformKey, "OutputTypes", WinSysHelper.RegBinary, EncodeTypes((MediaTypeVideo, SubtypeNv12)))
                || !WinHelper.SetRegistryValue(TransformKey, "MFTFlags", WinSysHelper.RegDword, BitConverter.GetBytes(HardwareAsyncFlags))
                || !WinHelper.SetRegistryValue(TransformKey, "Attributes", WinSysHelper.RegBinary, EncodeAttributes(Clsid.ToUpperInvariant(),
                    $"VEN_{DxgiVendorId:X4}")))
                return;

            // mfplat requires EnableDecoders, normally set by the display driver's INF.
            if (!WinHelper.TryReadRegistryValue(HardwareMftKey, EnableDecodersValue, out _)
                && (!WinHelper.CreateRegistryKeyPath(HardwareMftKey, true, out _)
                    || !WinHelper.SetRegistryValue(HardwareMftKey, EnableDecodersValue, WinSysHelper.RegDword, BitConverter.GetBytes(1u))))
                return;

            WinHelper.CreateRegistryKeyPath(CategoryLink, true, out _);
        }

        private static bool SetString(WinSysHelper WinHelper, string KeyPath, string Name, string Value) =>
            WinHelper.SetRegistryValue(KeyPath, Name, WinSysHelper.RegSz, Encoding.Unicode.GetBytes(Value + "\0"));

        private static byte[] EncodeTypes(params (Guid Major, Guid Subtype)[] Types)
        {
            byte[] Data = new byte[Types.Length * 32];
            for (int Index = 0; Index < Types.Length; Index++)
            {
                Types[Index].Major.TryWriteBytes(Data.AsSpan(Index * 32, 16));
                Types[Index].Subtype.TryWriteBytes(Data.AsSpan(Index * 32 + 16, 16));
            }

            return Data;
        }

        // MFGetAttributesAsBlob uses 32-byte AFMI entries with NUL-terminated strings after the table.
        private static byte[] EncodeAttributes(string HardwareUrl, string VendorId)
        {
            (Guid Key, ushort Type, uint Value, string Text)[] Items =
            {
                (HardwareUrlAttribute, VtString, 0, HardwareUrl),
                (HardwareVendorAttribute, VtString, 0, VendorId),
                (DynamicFormatChangeAttribute, VtUInt32, 1, null),
                (MeritAttribute, VtUInt32, Merit, null),
                (AsyncAttribute, VtUInt32, 1, null),
            };

            int StringBytes = 0;
            foreach (var Item in Items)
            {
                if (Item.Text != null)
                    StringBytes += (Item.Text.Length + 1) * 2;
            }

            int TableEnd = 8 + Items.Length * 32;
            byte[] Blob = new byte[TableEnd + StringBytes];
            Encoding.ASCII.GetBytes("AFMI").CopyTo(Blob, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(Blob.AsSpan(4), (uint)Items.Length);

            int StringOffset = TableEnd;
            for (int Index = 0; Index < Items.Length; Index++)
            {
                Span<byte> Entry = Blob.AsSpan(8 + Index * 32, 32);
                Items[Index].Key.TryWriteBytes(Entry);
                BinaryPrimitives.WriteUInt16LittleEndian(Entry.Slice(16), Items[Index].Type);
                if (Items[Index].Text == null)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(24), Items[Index].Value);
                    continue;
                }

                int Size = (Items[Index].Text.Length + 1) * 2;
                BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(24), (uint)Size);
                BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(28), (uint)StringOffset);
                Encoding.Unicode.GetBytes(Items[Index].Text, Blob.AsSpan(StringOffset));
                StringOffset += Size;
            }

            return Blob;
        }
    }
}
