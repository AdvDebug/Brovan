using System;
using System.Buffers.Binary;
using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal readonly record struct ConsoleOpen(ulong HandlePtr, ulong IoStatusBlock, AccessMask Access, ulong Root, uint ShareAccess, uint Options, bool Inherit,
        ulong EaBuffer = 0, uint EaLength = 0);

    // CdSubmitUserIo. The driver has one layout for the clients of both widths, and takes the low half of an address from a 32-bit one.
    internal readonly ref struct ConsoleUserIo
    {
        private const int HeaderBytes = 0x10;
        private const int EntryBytes = 0x10;
        private const uint MaxBuffers = 0x0FFFFFFE;

        private readonly ReadOnlySpan<byte> Raw;
        private readonly DeviceData Origin;
        private readonly bool IsNarrow;

        // The file the request goes to, or zero for the file it was sent on.
        internal ulong Client => BinaryPrimitives.ReadUInt64LittleEndian(Raw);

        internal uint InputCount => BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x08));

        internal uint OutputCount => BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x0C));

        private ConsoleUserIo(BinaryEmulator Instance, in DeviceData Data)
        {
            Raw = Data.InputBuffer.AsSpan(0, (int)Data.InputLength);
            Origin = Data;
            IsNarrow = Instance.WinHelper.PointerSize != 8;
        }

        internal static NTSTATUS TryRead(BinaryEmulator Instance, in DeviceData Data, out ConsoleUserIo Request)
        {
            Request = default;
            if (Data.InputBuffer == null || Data.InputLength < HeaderBytes)
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            ConsoleUserIo Read = new ConsoleUserIo(Instance, in Data);
            ulong Buffers = (ulong)Read.InputCount + Read.OutputCount;
            if (Buffers > MaxBuffers)
                return NTSTATUS.STATUS_INTEGER_OVERFLOW;
            if (Data.InputLength < HeaderBytes + Buffers * EntryBytes)
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            Request = Read;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal WinPendingIo SyncIo(BinaryEmulator Instance) => new WinPendingIo(in Origin, Instance.CurrentThreadId);

        internal bool TryGetBuffer(uint Index, out uint Size, out ulong Address)
        {
            Size = 0;
            Address = 0;
            if (Index >= InputCount + OutputCount)
                return false;

            ReadOnlySpan<byte> Entry = Raw.Slice(HeaderBytes + (int)Index * EntryBytes, EntryBytes);
            Size = BinaryPrimitives.ReadUInt32LittleEndian(Entry);
            Address = IsNarrow ? BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x08)) : BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(0x08));
            return Address != 0;
        }
    }

    internal static class ConsoleDriver
    {
        internal const string DeviceName = "\\Device\\ConDrv";
        internal const uint IoctlIssueUserIo = 0x500016;
        internal const uint IoctlGetServerPid = 0x500023;
        private const string DosPrefix = "\\??\\";

        // Every other access is refused (CdpConvertClientDesiredAccess).
        private const uint ObjectAccess = 0x001201BF;

        // CdpObjectCreationTable.
        private const uint KindInput = 1;
        private const uint KindOutput = 2;
        private const uint KindScreenBuffer = 3;
        private const uint KindByAccess = 4;

        private const int ClientHeaderBytes = 12;
        private const uint ShareReadWrite = 3;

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
                if (Root == null || (Root.ConsoleKind == ConsoleObjectKind.None && ConsoleFile.Of(Root) == null))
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

            uint Mode = NtCreateFile.ModeFromCreateOptions(Open.Options);
            switch (Name.ToUpperInvariant())
            {
                case "\\SERVER":
                    // The other end is another process of the session.
                    ConsoleConnection Made = GuestSession.OwnSlot < 0 ? null : Instance.WinHelper.MakeConsoles().Create();
                    return Publish(Instance, in Open, Made == null ? null : ConsoleFile.TryMake(Made, ConsoleFileKind.Server, Mode));

                case "\\CONNECT":
                    return Connect(Instance, in Open, Root);

                case "\\REFERENCE":
                    if (Root == null)
                        return NTSTATUS.STATUS_INVALID_HANDLE;
                    if (ConsoleFile.Of(Root) is { Kind: ConsoleFileKind.Server or ConsoleFileKind.Connect } Referenced)
                        return Publish(Instance, in Open, ConsoleFile.TryMake(Referenced.Console, ConsoleFileKind.Reference, Mode));
                    if (Root.ConsoleKind != ConsoleObjectKind.Connect)
                        return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                    return Publish(Instance, in Open, ConsoleObjectKind.Reference);

                case "\\INPUT":
                    return OpenDefault(Instance, in Open, Root, ConsoleObjectKind.Input);

                case "\\OUTPUT":
                    return OpenDefault(Instance, in Open, Root, ConsoleObjectKind.Output);

                case "\\CURRENTIN":
                    return CreateClient(Instance, in Open, Root, KindInput);

                case "\\CURRENTOUT":
                    return CreateClient(Instance, in Open, Root, KindOutput);

                case "\\SCREENBUFFER":
                    return CreateClient(Instance, in Open, Root, KindScreenBuffer);

                case "\\CONSOLE":
                    return CreateClient(Instance, in Open, Root, KindByAccess);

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
            else if (ConsoleFile.Of(Root) is { Kind: ConsoleFileKind.Reference } Reference)
            {
                Status = TryReadEa(Instance, in Open, "server"u8, out byte[] Server);
                return Status == NTSTATUS.STATUS_SUCCESS ? ConsoleOpenWait.Connect(Instance, Reference.Console, in Open, Server) : Status;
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

            ConsoleFile Served = ConsoleFile.Of(Root);
            if (Served is not { Kind: ConsoleFileKind.Server })
            {
                if (FindConnection(Instance, Root, out WinFile Connection) != NTSTATUS.STATUS_SUCCESS)
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                Served = ConsoleFile.Of(Connection);
                if (Served == null)
                    return Publish(Instance, in Open, Kind);
            }

            if (!Served.Console.Record.HasEvent)
                return NTSTATUS.STATUS_INVALID_DEVICE_STATE;
            return Publish(Instance, in Open, ConsoleFile.TryMake(Served.Console, Kind == ConsoleObjectKind.Input ? ConsoleFileKind.Input : ConsoleFileKind.Output,
                NtCreateFile.ModeFromCreateOptions(Open.Options)));
        }

        private static NTSTATUS CreateClient(BinaryEmulator Instance, in ConsoleOpen Open, WinFile Root, uint Kind)
        {
            NTSTATUS Status = FindConnection(Instance, Root, out WinFile Connection);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ConsoleFile Served = ConsoleFile.Of(Connection);
            if (Served is { Console.Record.HasEvent: false })
                return NTSTATUS.STATUS_INVALID_DEVICE_STATE;
            if (!IsObjectAccess(Open.Access))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            AccessMask Access = ToGeneric(Open.Access);
            if (Served != null)
            {
                Status = TryReadEa(Instance, in Open, default, out byte[] Value);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                byte[] Data = new byte[ClientHeaderBytes + (Value?.Length ?? 0)];
                BinaryPrimitives.WriteUInt32LittleEndian(Data, Kind);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.AsSpan(4), Kind == KindScreenBuffer ? Open.ShareAccess : ShareReadWrite);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.AsSpan(8), (uint)Access);
                Value?.CopyTo(Data, ClientHeaderBytes);
                return ConsoleOpenWait.CreateObject(Instance, Served, in Open, Kind, Data);
            }

            if (Kind == KindByAccess)
            {
                // conhost refuses both sides together.
                bool Reads = (Access & AccessMask.GenericRead) != 0;
                if (Reads == ((Access & AccessMask.GenericWrite) != 0))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
                Kind = Reads ? KindInput : KindOutput;
            }

            return Publish(Instance, in Open, Kind == KindInput ? ConsoleObjectKind.Input : ConsoleObjectKind.Output);
        }

        private static bool IsObjectAccess(AccessMask Access) => ((uint)Access & ~ObjectAccess) == 0;

        // CdpConvertClientDesiredAccess. A generic right stands for all of its rights.
        private static AccessMask ToGeneric(AccessMask Access)
        {
            GENERIC_MAPPING Map = NtCreateFile.FileGenericMapping;
            return Whole(Map.GenericRead, AccessMask.GenericRead) | Whole(Map.GenericWrite, AccessMask.GenericWrite) | Whole(Map.GenericExecute, AccessMask.GenericExecute);

            AccessMask Whole(uint Rights, AccessMask Generic) => ((uint)Access & Rights) == Rights ? Generic : AccessMask.None;
        }

        private static NTSTATUS Publish(BinaryEmulator Instance, in ConsoleOpen Open, ConsoleObjectKind Kind)
        {
            Publish(Instance, in Open, WinSysHelper.CreateConsoleObject(Kind, NtCreateFile.ModeFromCreateOptions(Open.Options)), 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Publish(BinaryEmulator Instance, in ConsoleOpen Open, WinFile File)
        {
            if (File == null)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            Publish(Instance, in Open, File, 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void Publish(BinaryEmulator Instance, in ConsoleOpen Open, WinFile File, ulong Information)
        {
            WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(File, Open.Access, Open.Inherit ? ObjectHandleFlags.Inherit : ObjectHandleFlags.None);
            Instance.WinHelper.WritePointer(Open.HandlePtr, Handle.Handle);
            Instance.WinHelper.WriteIoStatusBlock(Instance, Open.IoStatusBlock, NTSTATUS.STATUS_SUCCESS, Information);
        }

        // NT: an input or output file has no console of its own, and a request on it goes to the console of the process that makes it.
        internal static bool TryRedirect(BinaryEmulator Instance, WinFile File, ConsoleRequest Request, out NTSTATUS Status)
        {
            Status = FindConnection(Instance, null, out WinFile Connection);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return true;
            if (ConsoleFile.Of(Connection) is not ConsoleFile Served)
                return false;

            Status = Served.Send(Instance, File.ConsoleKind == ConsoleObjectKind.Input ? ConsoleTarget.Input : ConsoleTarget.Output, 0, Request);
            return true;
        }

        private static bool IsConnection(WinFile File) => File.ConsoleKind == ConsoleObjectKind.Connect || ConsoleFile.Of(File) is { Connection: not 0 };

        // CdGetProcessConnection.
        internal static NTSTATUS FindConnection(BinaryEmulator Instance, WinFile Root, out WinFile Connection)
        {
            Connection = Root;
            if (Root != null && IsConnection(Root))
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
            if (!IsConnection(File))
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
