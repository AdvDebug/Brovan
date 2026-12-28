using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: smss makes these symbolic links at every boot (CreateRegistryLinksForMachine), and a saved hive does not have them.
    internal sealed class RegistryLinks
    {
        private const string ManagerImage = KnownDlls.NativeDirectory + @"\smss.exe";
        private const string Root = @"\REGISTRY\MACHINE\SOFTWARE\";
        private const string Wow64Node = "Wow6432Node";
        private const int StringBytes = 16;
        private const int BufferOffset = 8;
        private const int MaxNameBytes = 1024;
        private const int MaxImageBytes = 8 << 20;
        private const int MaxHops = 8;

        private readonly Dictionary<string, string> _targets = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> _names = new(StringComparer.OrdinalIgnoreCase);

        internal int Count => _targets.Count;

        internal static RegistryLinks Load()
        {
            RegistryLinks Links = new();
            byte[] Image = null;
            try
            {
                string HostPath = GeneralHelper.IO.ResolveHostPath(ManagerImage, BinaryFormat.PE, NativeSystemView: true);
                if (string.IsNullOrEmpty(HostPath) || !File.Exists(HostPath))
                    return Links;

                using FileStream Source = File.OpenRead(HostPath);
                if (Source.Length > MaxImageBytes)
                    return Links;

                int Length = (int)Source.Length;
                Image = ArrayPool<byte>.Shared.Rent(Length);
                Source.ReadExactly(Image, 0, Length);
                Links.Read(Image, Length);
            }
            catch (Exception Failure) when (Failure is IOException or UnauthorizedAccessException or BadImageFormatException)
            {
                Utils.LogError($"[Registry] The keys that both registry views share are not known: {Failure.Message}");
            }
            finally
            {
                if (Image != null)
                    ArrayPool<byte>.Shared.Return(Image);
            }
            return Links;
        }

        // The image holds pairs of UNICODE_STRING, the link and its target.
        internal void Read(byte[] Image, int Length)
        {
            PEHeaders Headers = new(new MemoryStream(Image, 0, Length, false));
            if (Headers.PEHeader is not { Magic: PEMagic.PE32Plus } Header)
                return;

            ReadOnlySpan<byte> Bytes = Image.AsSpan(0, Length);
            foreach (SectionHeader Section in Headers.SectionHeaders)
            {
                if ((Section.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0)
                    continue;

                int End = (int)Math.Min((long)Section.PointerToRawData + Section.SizeOfRawData, Length);
                int At = Section.PointerToRawData;
                while (At <= End - 2 * StringBytes)
                {
                    if (TryReadName(Bytes, Headers, Header.ImageBase, At, out string Link)
                        && Link.Contains(Wow64Node, StringComparison.OrdinalIgnoreCase)
                        && TryReadName(Bytes, Headers, Header.ImageBase, At + StringBytes, out string Target))
                    {
                        if (_targets.TryAdd(Link, Target))
                            AddName(Link);
                        At += 2 * StringBytes;
                    }
                    else
                    {
                        At += sizeof(ulong);
                    }
                }
            }
        }

        private void AddName(string Link)
        {
            int Separator = Link.LastIndexOf('\\');
            string Parent = Link.Substring(0, Separator);
            if (!_names.TryGetValue(Parent, out List<string> Names))
                _names[Parent] = Names = new List<string>();
            Names.Add(Link.Substring(Separator + 1));
        }

        internal IReadOnlyList<string> ChildrenOf(string NtPath) =>
            NtPath != null && _names.TryGetValue(NtPath, out List<string> Names) ? Names : Array.Empty<string>();

        private static bool TryReadName(ReadOnlySpan<byte> Bytes, PEHeaders Headers, ulong ImageBase, int At, out string Name)
        {
            Name = null;
            int NameBytes = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(At));
            int MaximumBytes = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(At + sizeof(ushort)));
            if (NameBytes <= Root.Length * sizeof(char) || NameBytes > MaxNameBytes || (NameBytes & 1) != 0 || MaximumBytes != NameBytes + sizeof(char))
                return false;

            ulong Rva = BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(At + BufferOffset)) - ImageBase;
            if (Rva > int.MaxValue)
                return false;

            int Index = Headers.GetContainingSectionIndex((int)Rva);
            if (Index < 0)
                return false;

            long Offset = Headers.SectionHeaders[Index].PointerToRawData + (long)Rva - Headers.SectionHeaders[Index].VirtualAddress;
            if (Offset < 0 || Offset + NameBytes > Bytes.Length)
                return false;

            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(Bytes.Slice((int)Offset, NameBytes));
            if (!Text.StartsWith(Root, StringComparison.OrdinalIgnoreCase))
                return false;

            Name = Text.ToString();
            return true;
        }

        internal string Follow(string NtPath)
        {
            if (_targets.Count == 0 || NtPath == null || !NtPath.Contains(Wow64Node, StringComparison.OrdinalIgnoreCase))
                return NtPath;

            Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>> Targets = _targets.GetAlternateLookup<ReadOnlySpan<char>>();
            for (int Hop = 0; Hop < MaxHops; Hop++)
            {
                string Next = null;
                for (int End = Root.Length; Next == null && End < NtPath.Length; End++)
                {
                    int Separator = NtPath.IndexOf('\\', End);
                    End = Separator < 0 ? NtPath.Length : Separator;
                    if (Targets.TryGetValue(NtPath.AsSpan(0, End), out string Target))
                        Next = Target + NtPath.Substring(End);
                }
                if (Next == null)
                    break;

                NtPath = Next;
            }
            return NtPath;
        }
    }
}
