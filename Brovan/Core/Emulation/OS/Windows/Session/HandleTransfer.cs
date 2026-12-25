using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class HandleTransfer
    {
        private const byte KindPipe = 1;
        private const byte KindFile = 2;
        private const byte KindDevice = 3;
        private const byte KindConsole = 4;
        private const byte KindHostStream = 5;
        private const byte KindSection = 6;
        private const byte KindUncarried = 7;
        private const byte KindSharedEvent = 8;
        private const byte KindProcess = 9;
        private const byte KindSharedMutex = 10;
        private const byte KindSharedSemaphore = 11;
        private const byte KindServedConsole = 12;

        // NtCreateSection makes no larger section.
        private const ulong MaxFileSectionBytes = 1UL << 62;

        private const uint SecImage = 0x01000000;

        internal static bool TryWriteRecord(BinaryEmulator Instance, ulong Handle, HandleEntry Entry, out byte[] Record)
        {
            using MemoryStream Buffer = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Buffer, Encoding.UTF8, true))
            {
                if (!TryWrite(Instance, Writer, Handle, Entry, out _))
                {
                    Record = Array.Empty<byte>();
                    return false;
                }
            }

            Record = Buffer.ToArray();
            return true;
        }

        internal static NTSTATUS ApplyRecord(BinaryEmulator Instance, ReadOnlySpan<byte> Record, Placement Placement, out ulong Handle)
        {
            using BinaryReader Reader = new BinaryReader(new MemoryStream(Record.ToArray(), false), Encoding.UTF8);
            return TryApply(Instance, Instance.WinHelper, Reader, Placement, out Handle) switch
            {
                ApplyResult.Applied => NTSTATUS.STATUS_SUCCESS,
                ApplyResult.Damaged => NTSTATUS.STATUS_INVALID_PARAMETER,
                _ => NTSTATUS.STATUS_NOT_SUPPORTED,
            };
        }

        // False with a Refusal other than success when the handle should cross but its object failed, so the launch fails.
        internal static bool TryWrite(BinaryEmulator Instance, BinaryWriter Writer, ulong Handle, HandleEntry Entry, out NTSTATUS Refusal)
        {
            Refusal = NTSTATUS.STATUS_SUCCESS;
            if (Entry.Object is WinSection Section)
            {
                if (Section.Fill != null && Section.Size <= WinSysHelper.MaxSessionSectionBytes && !SectionFill.Complete(Instance, Section, SectionFill.Stats.Event.CompletedForShare))
                {
                    Refusal = NTSTATUS.STATUS_IN_PAGE_ERROR;
                    return false;
                }

                if (Instance.WinHelper.TryShareSectionStorage(Section) && TryWriteSection(Writer, Handle, Entry, Section, ObjectSecurity.Find(Instance, Section)))
                    return true;

                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] Section handle 0x{Handle:X} has no storage another process can map.", LogFlags.Issues);
                return false;
            }

            if (Entry.Object is not WinFile File)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] Handle 0x{Handle:X} ({Entry.Object?.ObjectType}) cannot pass to another process.", LogFlags.Issues);
                return false;
            }

            if (!TryWriteFile(Writer, Handle, Entry, File))
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[-] File handle 0x{Handle:X} ({File.Path}) cannot pass to another process.", LogFlags.Issues);
                return false;
            }

            return true;
        }

        private static bool TryWriteFile(BinaryWriter Writer, ulong Handle, HandleEntry Entry, WinFile File)
        {
            // The child emulator shares this host console and these standard streams.
            if (File.ConsoleKind != ConsoleObjectKind.None)
            {
                WriteHeader(Writer, Handle, Entry, KindConsole);
                Writer.Write((byte)File.ConsoleKind);
                Writer.Write(File.Mode);
                return true;
            }

            if (ConsoleFile.Of(File) is ConsoleFile Served)
            {
                WriteHeader(Writer, Handle, Entry, KindServedConsole);
                Writer.Write(Served.Console.Record.Location);
                Writer.Write((byte)Served.Kind);
                Writer.Write(Served.Number);
                Writer.Write(File.Mode);
                return true;
            }

            if (File.HostStream != HostStreamKind.None)
            {
                WriteHeader(Writer, Handle, Entry, KindHostStream);
                Writer.Write((byte)File.HostStream);
                return true;
            }

            if (File.Pipe != null)
            {
                GuestPipeChannel Channel = File.Pipe.Channel;
                if (Channel == null)
                    return false;

                WriteHeader(Writer, Handle, Entry, KindPipe);
                Writer.Write(File.Pipe.GuestPath ?? string.Empty);
                Writer.Write(Channel.BackingPath);
                Writer.Write(Channel.IsServer);
                Writer.Write(Channel.ConnectedGeneration);
                Writer.Write(File.Pipe.ReadMode);
                Writer.Write(File.Pipe.CompletionMode);
                Writer.Write(File.Mode);
                return true;
            }

            if (File.Device)
            {
                if (!File.IsNullDevice)
                    return false;

                WriteHeader(Writer, Handle, Entry, KindDevice);
                Writer.Write(File.Path);
                Writer.Write(File.Mode);
                return true;
            }

            if (string.IsNullOrEmpty(File.Path))
                return false;

            if (!File.TryShare())
                return false;

            WriteHeader(Writer, Handle, Entry, KindFile);
            Writer.Write(File.Directory);
            Writer.Write(File.ShareAccess);
            Writer.Write(File.Mode);
            Writer.Write(File.Shared.CellPath);
            return true;
        }

        private static bool TryWriteSection(BinaryWriter Writer, ulong Handle, HandleEntry Entry, WinSection Section, byte[]? Descriptor)
        {
            if (Section.SharedMemoryPath == null)
                return false;

            WriteHeader(Writer, Handle, Entry, KindSection);
            Writer.Write(Section.SharedMemoryPath);
            Writer.Write(Section.Size);
            Writer.Write(Section.Protection);
            Writer.Write(Section.Attributes);
            Writer.Write(Section.Path ?? string.Empty);
            Writer.Write(Section.FileUnlinked);
            Writer.Write(Section.File != null);
            if (Section.File != null)
            {
                Writer.Write(Section.File.Writable);
                GeneralHelper.IO.HostFileStamp Identity = Section.File.Identity;
                Writer.Write(Identity.Volume);
                Writer.Write(Identity.IdLow);
                Writer.Write(Identity.IdHigh);
            }

            Writer.Write(Descriptor?.Length ?? 0);
            if (Descriptor != null)
                Writer.Write(Descriptor);
            return true;
        }

        internal static void WriteUncarried(BinaryWriter Writer, ulong Handle, HandleEntry Entry) => WriteHeader(Writer, Handle, Entry, KindUncarried);

        internal static byte[] WriteSharedRecord(ulong Handle, HandleEntry Entry, SharedEventKey Key, ulong Ticket)
        {
            using MemoryStream Buffer = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Buffer, Encoding.UTF8, true))
                WriteShared(Writer, Handle, Entry, Key, Ticket);
            return Buffer.ToArray();
        }

        // The ticket names who may adopt the object: the launch of a launch record, or the target member of a pushed record.
        internal static void WriteShared(BinaryWriter Writer, ulong Handle, HandleEntry Entry, SharedEventKey Key, ulong Ticket)
        {
            switch (Entry.Object)
            {
                case WinEvent Event:
                    WriteHeader(Writer, Handle, Entry, KindSharedEvent);
                    Writer.Write(Event.EventType);
                    break;

                case WinSemaphore Semaphore:
                    WriteHeader(Writer, Handle, Entry, KindSharedSemaphore);
                    Writer.Write(Semaphore.MaximumCount);
                    break;

                default:
                    WriteHeader(Writer, Handle, Entry, KindSharedMutex);
                    break;
            }

            Writer.Write(Key.RecordId);
            Writer.Write(Key.RecordGeneration);
            Writer.Write(Key.TableEpoch);
            Writer.Write(Ticket);
            Writer.Write(((WaitableHandleObject)Entry.Object).IsNamed ? Entry.Object.ObjectId : string.Empty);
        }

        // Only a launch record carries this kind, because the exit cell it names lives as long as the launch.
        internal static void WriteProcess(BinaryWriter Writer, ulong Handle, HandleEntry Entry, in ProcessHandleSubject Subject)
        {
            WriteHeader(Writer, Handle, Entry, KindProcess);
            Subject.Write(Writer);
        }

        private static void WriteHeader(BinaryWriter Writer, ulong Handle, HandleEntry Entry, byte Kind)
        {
            Writer.Write(Handle);
            Writer.Write((uint)Entry.Permissions);
            Writer.Write((uint)Entry.Flags);
            Writer.Write(Kind);
        }

        internal enum Placement
        {
            // NT gives an inherited handle the value it has in the creator.
            AtRecordValue,
            NewValue,
        }

        internal enum ApplyResult
        {
            Applied,
            Refused,
            Damaged,
        }

        // Object is null when the record is whole and its object could not be opened here.
        internal readonly record struct Arrived(ulong RecordHandle, IHandleObject? Object, AccessMask Access, ObjectHandleFlags Flags, ulong PushedTicket);

        // A damaged record ends the reader, because the entries after it cannot be found.
        internal static ApplyResult TryApply(BinaryEmulator Emulator, WinSysHelper Helper, BinaryReader Reader, Placement Placement, out ulong Handle)
        {
            Handle = 0;
            if (!TryRead(Emulator, Helper, Reader, Placement, out Arrived Arrived))
                return ApplyResult.Damaged;

            if (Arrived.Object == null)
            {
                if (Placement == Placement.AtRecordValue)
                    Helper.HandleManager.AddHandleAt(Arrived.RecordHandle, new WinUncarriedHandle(), Arrived.Access, Arrived.Flags);
                return ApplyResult.Refused;
            }

            return TryPlace(Emulator, Helper, Arrived, Placement, out Handle) ? ApplyResult.Applied : ApplyResult.Refused;
        }

        // The object of a true return has no handle yet, so the caller places it or drops it.
        internal static bool TryReadRecord(BinaryEmulator Instance, ReadOnlySpan<byte> Record, out Arrived Arrived)
        {
            using BinaryReader Reader = new BinaryReader(new MemoryStream(Record.ToArray(), false), Encoding.UTF8);
            return TryRead(Instance, Instance.WinHelper, Reader, Placement.NewValue, out Arrived);
        }

        private static bool TryRead(BinaryEmulator Emulator, WinSysHelper Helper, BinaryReader Reader, Placement Placement, out Arrived Arrived)
        {
            try
            {
                ulong RecordHandle = Reader.ReadUInt64();
                AccessMask Access = (AccessMask)Reader.ReadUInt32();
                ObjectHandleFlags Flags = (ObjectHandleFlags)Reader.ReadUInt32();
                IHandleObject? Object = ReadObject(Emulator, Helper, Reader, RecordHandle, Access, Placement, out ulong PushedTicket);
                Arrived = new Arrived(RecordHandle, Object, Access, Flags, PushedTicket);
                return true;
            }
            catch (Exception Error) when (Error is EndOfStreamException || Error is IOException || Error is FormatException || Error is ArgumentException)
            {
                Utils.LogError($"[HandleTransfer] A handle record is damaged: {Error.Message}");
                Arrived = default;
                return false;
            }
        }

        // Each kind reads all of its fields before it takes anything, so a damaged record leaves nothing behind.
        /// <param name="PushedTicket">The ticket of a shared object that was pushed, which the reader redeems once the handle is placed.</param>
        private static IHandleObject? ReadObject(BinaryEmulator Emulator, WinSysHelper Helper, BinaryReader Reader, ulong Handle, AccessMask Access,
            Placement Placement, out ulong PushedTicket)
        {
            PushedTicket = 0;
            byte Kind = Reader.ReadByte();
            WinFile File;
            switch (Kind)
            {
                case KindUncarried:
                    return new WinUncarriedHandle();

                case KindPipe:
                {
                    string GuestPath = Reader.ReadString();
                    string BackingPath = Reader.ReadString();
                    bool Server = Reader.ReadBoolean();
                    uint Generation = Reader.ReadUInt32();
                    uint ReadMode = Reader.ReadUInt32();
                    uint CompletionMode = Reader.ReadUInt32();
                    uint Mode = Reader.ReadUInt32();

                    if (!IsPipeBacking(BackingPath) ||
                        GuestNamedPipe.TryAttach(GuestPath, BackingPath, Server, Generation, ReadMode, CompletionMode, out GuestNamedPipe Pipe) != NTSTATUS.STATUS_SUCCESS)
                    {
                        Utils.LogError($"[HandleTransfer] Pipe handle 0x{Handle:X} ({GuestPath}) could not be attached.");
                        return null;
                    }

                    File = new WinFile { Path = GuestPath, Device = true, Mode = Mode, Handler = Pipe.HandleControl, Pipe = Pipe };
                    break;
                }

                case KindConsole:
                {
                    ConsoleObjectKind Console = (ConsoleObjectKind)Reader.ReadByte();
                    if (Console is not (ConsoleObjectKind.Connect or ConsoleObjectKind.Input or ConsoleObjectKind.Output or ConsoleObjectKind.Reference))
                        throw new FormatException($"unknown console object kind {(byte)Console}");

                    File = WinSysHelper.CreateConsoleObject(Console, Reader.ReadUInt32());
                    break;
                }

                case KindServedConsole:
                {
                    string Location = Reader.ReadString();
                    ConsoleFileKind Served = (ConsoleFileKind)Reader.ReadByte();
                    ulong Number = Reader.ReadUInt64();
                    uint Mode = Reader.ReadUInt32();
                    if (Served > ConsoleFileKind.Object)
                        throw new FormatException($"unknown console file kind {(byte)Served}");

                    File = Helper.MakeConsoles().Open(Location) is ConsoleConnection Shared ? ConsoleFile.TryMake(Shared, Served, Mode, Number) : null;
                    if (File == null)
                        return null;
                    break;
                }

                case KindHostStream:
                {
                    HostStreamKind Stream = (HostStreamKind)Reader.ReadByte();
                    if (Stream is not (HostStreamKind.Input or HostStreamKind.Output or HostStreamKind.Error))
                        throw new FormatException($"unknown host stream kind {(byte)Stream}");

                    // Stands for this process's own stream, which may be a console here, but not the hidden one.
                    File = HostTerminal.IsHidden ? WinSysHelper.CreateHostStreamFile(Stream) : WinSysHelper.CreateStandardHandleFile(Stream);
                    break;
                }

                case KindDevice:
                {
                    string DevicePath = Reader.ReadString();
                    uint Mode = Reader.ReadUInt32();
                    if (!Helper.TryCreateDevice(DevicePath, null, out string InternalPath, out WinDeviceDelegate Handler, out NTSTATUS Status) || Status != NTSTATUS.STATUS_SUCCESS)
                        return null;

                    File = new WinFile { Path = InternalPath, Device = true, Mode = Mode, Handler = Handler };
                    break;
                }

                case KindFile:
                {
                    bool Directory = Reader.ReadBoolean();
                    uint ShareAccess = Reader.ReadUInt32();
                    uint Mode = Reader.ReadUInt32();
                    string CellPath = Reader.ReadString();

                    SharedFileObject Shared = SharedFileObject.Open(CellPath);
                    if (Shared == null)
                    {
                        Utils.LogError($"[HandleTransfer] File handle 0x{Handle:X} ({CellPath}) has no file object any more.");
                        return null;
                    }

                    File = new WinFile
                    {
                        Real = true,
                        Directory = Directory,
                        GrantedAccess = Access,
                        ShareAccess = ShareAccess,
                        Mode = Mode,
                        Shared = Shared,
                    };

                    // The open host file serves this handle after another process deleted the name.
                    WindowsFileStream Stream = string.IsNullOrEmpty(File.Path) ? null : WindowsFileStream.FromGuestPath(File.Path);
                    Stream?.OpenForLookup(!Directory);
                    File.FileStream = Stream;
                    if (Stream == null || (Directory ? !Stream.ExistsAsDirectory : !Stream.ExistsAsFile))
                    {
                        Utils.LogError($"[HandleTransfer] File handle 0x{Handle:X} ({File.Path}) no longer exists.");
                        Drop(Helper, File);
                        return null;
                    }
                    break;
                }

                case KindSection:
                    return ReadSection(Emulator, Helper, Reader, Handle);

                case KindSharedEvent:
                {
                    uint EventType = Reader.ReadUInt32();
                    SharedEventKey Key = new SharedEventKey(Reader.ReadInt32(), Reader.ReadUInt32(), Reader.ReadUInt64());
                    ulong Ticket = Reader.ReadUInt64();
                    string Name = Reader.ReadString();
                    if (EventType > 1 || Ticket == 0)
                        throw new FormatException("a shared event with an unknown type or no ticket");

                    if (Placement == Placement.AtRecordValue)
                        return SharedLaunch.Adopt(Key, Ticket, Handle, Name, () => SharedPush.NewEvent(Helper, EventType, Key, Name));

                    PushedTicket = Ticket;
                    return SharedPush.Adopt(Helper, EventType, Key);
                }

                case KindSharedMutex:
                {
                    SharedEventKey Key = new SharedEventKey(Reader.ReadInt32(), Reader.ReadUInt32(), Reader.ReadUInt64());
                    ulong Ticket = Reader.ReadUInt64();
                    string Name = Reader.ReadString();
                    if (Ticket == 0)
                        throw new FormatException("a shared mutex with no ticket");

                    if (Placement == Placement.AtRecordValue)
                        return SharedLaunch.Adopt(Key, Ticket, Handle, Name, () => SharedPush.NewMutex(Helper, Key, Name));

                    PushedTicket = Ticket;
                    return SharedPush.AdoptMutex(Helper, Key);
                }

                case KindSharedSemaphore:
                {
                    int Maximum = Reader.ReadInt32();
                    SharedEventKey Key = new SharedEventKey(Reader.ReadInt32(), Reader.ReadUInt32(), Reader.ReadUInt64());
                    ulong Ticket = Reader.ReadUInt64();
                    string Name = Reader.ReadString();
                    if (Maximum <= 0 || Ticket == 0)
                        throw new FormatException("a shared semaphore with no maximum or no ticket");

                    if (Placement == Placement.AtRecordValue)
                        return SharedLaunch.Adopt(Key, Ticket, Handle, Name, () => SharedPush.NewSemaphore(Helper, Maximum, Key, Name));

                    PushedTicket = Ticket;
                    return SharedPush.AdoptSemaphore(Helper, Maximum, Key);
                }

                case KindProcess:
                {
                    ProcessHandleSubject Subject = ProcessHandleSubject.Read(Reader);
                    if (Placement != Placement.AtRecordValue)
                        throw new FormatException("a process handle outside a launch record");

                    return ProcessHandleLaunch.Adopt(Subject, Handle);
                }

                default:
                    throw new FormatException($"unknown handle kind {Kind}");
            }

            return File;
        }

        private static WinSection? ReadSection(BinaryEmulator Emulator, WinSysHelper Helper, BinaryReader Reader, ulong Handle)
        {
            string MemoryPath = Reader.ReadString();
            ulong Size = Reader.ReadUInt64();
            uint Protection = Reader.ReadUInt32();
            uint Attributes = Reader.ReadUInt32();
            string FilePath = Reader.ReadString();
            bool FileUnlinked = Reader.ReadBoolean();
            bool MapsFile = Reader.ReadBoolean();
            bool Writable = MapsFile && Reader.ReadBoolean();
            GeneralHelper.IO.HostFileStamp Identity = MapsFile ? new(Reader.ReadUInt64(), Reader.ReadUInt64(), Reader.ReadUInt64(), 0, 0, 0) : default;
            int DescriptorLength = Reader.ReadInt32();
            if ((uint)DescriptorLength > ObjectSecurity.MaxDescriptorBytes)
                throw new FormatException($"section handle 0x{Handle:X} with a descriptor of 0x{DescriptorLength:X} bytes");

            byte[] Descriptor = Reader.ReadBytes(DescriptorLength);
            if (Descriptor.Length != DescriptorLength || (DescriptorLength != 0 && !ObjectSecurity.IsKeepable(Descriptor)))
                throw new FormatException($"section handle 0x{Handle:X} with a damaged descriptor");

            if (Size == 0 || Size > (MapsFile ? MaxFileSectionBytes : WinSysHelper.MaxSessionSectionBytes) || (Attributes & SecImage) != 0)
                throw new FormatException($"section handle 0x{Handle:X} with size 0x{Size:X} and attributes 0x{Attributes:X}");

            ulong StorageSize = Emulator.AlignToPageSize(Size);
            HostFileMapping? File = MapsFile ? HostFileMapping.TryOpen(MemoryPath, FilePath, Size, Writable, Identity) : null;
            GuestSharedMemory? Memory = MapsFile ? null : GuestSharedMemory.Open(MemoryPath, StorageSize);
            string Location = File?.Location ?? Memory?.Location;
            IntPtr Storage = File != null ? Helper.AdoptFileMapping(File, StorageSize) : Helper.AdoptSessionMemory(Memory, StorageSize);
            if (Storage == IntPtr.Zero)
            {
                Utils.LogError($"[HandleTransfer] Section handle 0x{Handle:X} ({MemoryPath}) could not be mapped.");
                return null;
            }

            WinSection Section = Helper.CreateTransferredSection(Size, Protection, Attributes, string.IsNullOrEmpty(FilePath) ? null : FilePath, Storage, Location);
            Section.FileUnlinked = FileUnlinked;
            Section.File = File;
            ObjectSecurity.Keep(Helper, Section, DescriptorLength != 0 ? Descriptor : null);
            return Section;
        }

        // Drops the object when it gets no handle.
        internal static bool TryPlace(BinaryEmulator Emulator, WinSysHelper Helper, in Arrived Arrived, Placement Placement, out ulong Handle)
        {
            Handle = 0;
            if (Helper.FilesRanDown && Arrived.Object is WinFile)
            {
                Drop(Helper, Arrived.Object);
                return false;
            }

            WinHandle? Added = Placement == Placement.AtRecordValue
                ? Helper.HandleManager.AddHandleAt(Arrived.RecordHandle, Arrived.Object, Arrived.Access, Arrived.Flags)
                : Helper.HandleManager.AddHandle(Arrived.Object, Arrived.Access, Arrived.Flags);

            if (Added == null)
            {
                Utils.LogError($"[HandleTransfer] Handle value 0x{Arrived.RecordHandle:X} is not usable here.");
                Drop(Helper, Arrived.Object);
                return false;
            }

            if (Arrived.Object is WinFile File)
            {
                Helper.WinFiles.Add(File);
                Helper.RegisterOpenFile(File);
            }

            Handle = Added.Handle;

            // The ticket is used only for a handle that exists, so a record that was not placed leaves it to the pusher.
            if (Arrived.PushedTicket != 0)
                SharedPush.Redeem(Emulator, Arrived.Object, Arrived.PushedTicket, Handle);
            return true;
        }

        internal static void Drop(WinSysHelper Helper, IHandleObject Object)
        {
            if (Object is WinFile File)
            {
                File.Pipe?.Dispose();
                ConsoleFile.Of(File)?.Closed(Helper.Emulator, File);
                Helper.ReleaseFileObject(File);
            }
            else if (Object is WinSection Section)
            {
                Helper.ReleaseSectionIfUnreferenced(Section);
            }
        }

        // The record comes from another process, so it may only name pipes in this session.
        private static bool IsPipeBacking(string BackingPath)
        {
            if (string.IsNullOrEmpty(BackingPath))
                return false;

            string Full = Path.GetFullPath(BackingPath);
            string Root = Path.GetFullPath(GuestSession.Directory) + Path.DirectorySeparatorChar;
            return Full.StartsWith(Root, GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal) &&
                Full.EndsWith(".pipe", StringComparison.Ordinal);
        }
    }
}
