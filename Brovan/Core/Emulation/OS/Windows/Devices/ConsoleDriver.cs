using System;
using System.Buffers.Binary;
using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal readonly record struct ConsoleOpen(ulong HandlePtr, ulong IoStatusBlock, AccessMask Access, ulong Root, uint ShareAccess, uint Options, bool Inherit,
        ulong EaBuffer = 0, uint EaLength = 0);

    internal static class ConsoleDriver
    {
        internal const string DeviceName = "\\Device\\ConDrv";
        private const string DosPrefix = "\\??\\";

        // Every other access is refused (CdpConvertClientDesiredAccess).
        private const uint ObjectAccess = 0x001201BF;

        private const uint MaxEaBytes = 1 << 17;
        private const int EaHeaderBytes = 8;
        private const ulong AttachToParent = ulong.MaxValue;

        // False for a name of another device.
        internal static bool TryOpen(BinaryEmulator Instance, in ConsoleOpen Open, string ObjectName, string FullName, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            WinFile Root = null;
            string Name;
            if (Open.Root != 0)
            {
                Root = Instance.WinHelper.HandleManager.GetObjectByHandle<WinFile>(Open.Root);
                if (Root == null || Root.ConsoleKind == ConsoleObjectKind.None)
                    return false;

                Name = ObjectName ?? string.Empty;
            }
            else if (!TryNameObject(FullName, out Name))
            {
                return false;
            }

            Status = OpenObject(Instance, in Open, Root, Name);
            return true;
        }

        private static bool TryNameObject(string Path, out string Name)
        {
            Name = null;
            if (Path == null)
                return false;

            if (Path.StartsWith(DeviceName, StringComparison.OrdinalIgnoreCase) && (Path.Length == DeviceName.Length || Path[DeviceName.Length] == '\\'))
            {
                Name = Path.Substring(DeviceName.Length);
                return true;
            }

            if (!Path.StartsWith(DosPrefix, StringComparison.Ordinal))
                return false;

            ReadOnlySpan<char> Link = Path.AsSpan(DosPrefix.Length);
            if (Link.Equals("CON", StringComparison.OrdinalIgnoreCase))
                Name = "\\Console";
            else if (Link.Equals("CONIN$", StringComparison.OrdinalIgnoreCase))
                Name = "\\CurrentIn";
            else if (Link.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase))
                Name = "\\CurrentOut";
            return Name != null;
        }

        private static NTSTATUS OpenObject(BinaryEmulator Instance, in ConsoleOpen Open, WinFile Root, string Name)
        {
            if (Open.Access == AccessMask.None)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            switch (Name.ToUpperInvariant())
            {
                case "\\CONNECT":
                    return Connect(Instance, in Open, Root);

                case "\\REFERENCE":
                    if (Root == null)
                        return NTSTATUS.STATUS_INVALID_HANDLE;
                    if (Root.ConsoleKind != ConsoleObjectKind.Connect)
                        return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                    return Publish(Instance, in Open, ConsoleObjectKind.Reference);

                case "\\INPUT":
                    return OpenDefault(Instance, in Open, Root, ConsoleObjectKind.Input);

                case "\\OUTPUT":
                    return OpenDefault(Instance, in Open, Root, ConsoleObjectKind.Output);

                case "\\CURRENTIN":
                    return CreateClient(Instance, in Open, Root, ConsoleObjectKind.Input);

                case "\\CURRENTOUT":
                case "\\SCREENBUFFER":
                    return CreateClient(Instance, in Open, Root, ConsoleObjectKind.Output);

                case "\\CONSOLE":
                    return CreateClient(Instance, in Open, Root, ConsoleObjectKind.None);

                default:
                    return NTSTATUS.STATUS_NOT_FOUND;
            }
        }

        private static NTSTATUS Connect(BinaryEmulator Instance, in ConsoleOpen Open, WinFile Root)
        {
            NTSTATUS Status = TryReadEa(Instance, in Open, "attach"u8, out byte[] Attach);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Attach != null)
            {
                if (Attach.Length != sizeof(ulong))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                WinSysHelper Helper = Instance.WinHelper;
                ulong Asked = BinaryPrimitives.ReadUInt64LittleEndian(Attach);
                uint Target = Asked == AttachToParent ? Helper.PPID : Asked <= uint.MaxValue ? (uint)Asked : 0;
                if (Target == 0 || WinSysHelper.FindProcessById(Helper.GetProcessList(), Target, out _) == null)
                    return NTSTATUS.STATUS_INVALID_CID;
            }
            else if (Root == null)
            {
                // Only the console broker of a service connects without a console to name.
                return NTSTATUS.STATUS_SERVER_DISABLED;
            }
            else if (Root.ConsoleKind != ConsoleObjectKind.Reference)
            {
                return NTSTATUS.STATUS_INVALID_HANDLE;
            }

            return Publish(Instance, in Open, ConsoleObjectKind.Connect);
        }

        private static NTSTATUS OpenDefault(BinaryEmulator Instance, in ConsoleOpen Open, WinFile Root, ConsoleObjectKind Kind)
        {
            if (!IsObjectAccess(Open.Access))
                return NTSTATUS.STATUS_ACCESS_DENIED;
            if (FindConnection(Instance, Root, out _) != NTSTATUS.STATUS_SUCCESS)
                return NTSTATUS.STATUS_INVALID_HANDLE;
            return Publish(Instance, in Open, Kind);
        }

        // Kind None stands for a name that opens the side its access asks for.
        private static NTSTATUS CreateClient(BinaryEmulator Instance, in ConsoleOpen Open, WinFile Root, ConsoleObjectKind Kind)
        {
            NTSTATUS Status = FindConnection(Instance, Root, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;
            if (!IsObjectAccess(Open.Access))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Kind == ConsoleObjectKind.None)
            {
                // conhost refuses both sides together.
                bool Reads = Holds(Open.Access, NtCreateFile.FileGenericMapping.GenericRead);
                if (Reads == Holds(Open.Access, NtCreateFile.FileGenericMapping.GenericWrite))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
                Kind = Reads ? ConsoleObjectKind.Input : ConsoleObjectKind.Output;
            }

            return Publish(Instance, in Open, Kind);
        }

        private static bool IsObjectAccess(AccessMask Access) => ((uint)Access & ~ObjectAccess) == 0;

        private static bool Holds(AccessMask Access, uint Rights) => ((uint)Access & Rights) == Rights;

        private static NTSTATUS Publish(BinaryEmulator Instance, in ConsoleOpen Open, ConsoleObjectKind Kind)
        {
            WinFile File = WinSysHelper.CreateConsoleObject(Kind, NtCreateFile.ModeFromCreateOptions(Open.Options));
            WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(File, Open.Access, Open.Inherit ? ObjectHandleFlags.Inherit : ObjectHandleFlags.None);
            Instance.WinHelper.WritePointer(Open.HandlePtr, Handle.Handle);
            Instance.WinHelper.WriteIoStatusBlock(Instance, Open.IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // CdGetProcessConnection.
        internal static NTSTATUS FindConnection(BinaryEmulator Instance, WinFile Root, out WinFile Connection)
        {
            Connection = Root;
            if (Root != null && Root.ConsoleKind == ConsoleObjectKind.Connect)
                return NTSTATUS.STATUS_SUCCESS;

            Connection = null;
            WinSysHelper Helper = Instance.WinHelper;
            ulong Parameters = Helper.ReadPointer(Instance.PEB + (Helper.PointerSize == 8 ? 0x20UL : 0x10UL));
            ulong Handle = Parameters == 0 ? 0 : Helper.ReadPointer(Parameters + 0x10);
            IHandleObject Named = Handle == 0 ? null : Helper.HandleManager.GetObjectByHandle(Handle);
            if (Named == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;
            if (Named is not WinFile File)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
            if (File.ConsoleKind != ConsoleObjectKind.Connect)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            Connection = File;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // Value is null when no item has the name.
        internal static NTSTATUS TryReadEa(BinaryEmulator Instance, in ConsoleOpen Open, ReadOnlySpan<byte> Name, out byte[] Value)
        {
            Value = null;
            if (Open.EaBuffer == 0 || Open.EaLength == 0)
                return NTSTATUS.STATUS_SUCCESS;
            if (Open.EaLength > MaxEaBytes)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            byte[] List = new byte[Open.EaLength];
            if (!Instance.ReadMemory(Open.EaBuffer, List, Open.EaLength))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            int Offset = 0;
            while (true)
            {
                ReadOnlySpan<byte> Item = List.AsSpan(Offset);
                if (Item.Length < EaHeaderBytes)
                    return NTSTATUS.STATUS_EA_LIST_INCONSISTENT;

                uint Next = BinaryPrimitives.ReadUInt32LittleEndian(Item);
                int NameLength = Item[5];
                int ValueOffset = EaHeaderBytes + NameLength + 1;
                int ValueLength = BinaryPrimitives.ReadUInt16LittleEndian(Item.Slice(6));
                if (ValueOffset + ValueLength > Item.Length || Item[ValueOffset - 1] != 0)
                    return NTSTATUS.STATUS_EA_LIST_INCONSISTENT;

                if (Value == null && Ascii.EqualsIgnoreCase(Item.Slice(EaHeaderBytes, NameLength), Name))
                    Value = Item.Slice(ValueOffset, ValueLength).ToArray();

                if (Next == 0)
                    return NTSTATUS.STATUS_SUCCESS;
                if (Next > (uint)Item.Length || Next < (uint)(ValueOffset + ValueLength) || (Next & 3) != 0)
                    return NTSTATUS.STATUS_EA_LIST_INCONSISTENT;
                Offset += (int)Next;
            }
        }
    }
}
