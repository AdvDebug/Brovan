using System;
using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Follows hidclass.sys (HidpIrpMajorDeviceControl, HidpIrpMajorRead, HidpProcessInterruptReport).
    internal sealed class HidPadDevice : IWinDevice
    {
        internal static readonly Guid InterfaceClass = new Guid("4d1e55b2-f16f-11cf-88cb-001111000030");

        internal const string Name = "\\Device\\HidGamepad";

        public string DeviceName => Name;

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            InternalPath = null;
            Handler = null;
            if (!GamepadNodes.TryOpenPad(Instance, DevicePath, InterfaceClass, out int Slot, out long Claim, out string Link))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            HostGamepads Pads = Instance.Gamepads;
            Pads.KeepHistory();
            if (!Pads.TryGetSequence(Slot, Claim, out ulong Sequence))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            InternalPath = "\\??\\" + Link;
            Handler = new HidPadFile(Slot, Claim, Sequence).Handle;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }

    // hidclass keeps one report queue per file object.
    internal sealed class HidPadFile : IWinDeviceFile, IWinDeviceRead
    {
        internal const int ReportLength = 15;

        private const uint DeviceType = 0xB;
        private const uint Buffered = 0;
        private const uint InDirect = 1;
        private const uint OutDirect = 2;
        private const uint Neither = 3;
        private const uint IoctlGetDriverConfig = (DeviceType << 16) | (100 << 2) | Buffered;
        private const uint IoctlSetFeature = (DeviceType << 16) | (100 << 2) | InDirect;
        private const uint IoctlGetFeature = (DeviceType << 16) | (100 << 2) | OutDirect;
        private const uint IoctlGetCollectionDescriptor = (DeviceType << 16) | (100 << 2) | Neither;
        private const uint IoctlSetDriverConfig = (DeviceType << 16) | (101 << 2) | Buffered;
        private const uint IoctlSetOutputReport = (DeviceType << 16) | (101 << 2) | InDirect;
        private const uint IoctlFlushQueue = (DeviceType << 16) | (101 << 2) | Neither;
        private const uint IoctlGetPollFrequency = (DeviceType << 16) | (102 << 2) | Buffered;
        private const uint IoctlGetPhysicalDescriptor = (DeviceType << 16) | (102 << 2) | OutDirect;
        private const uint IoctlSetPollFrequency = (DeviceType << 16) | (103 << 2) | Buffered;
        private const uint IoctlGetHardwareId = (DeviceType << 16) | (103 << 2) | OutDirect;
        private const uint IoctlGetNumInputBuffers = (DeviceType << 16) | (104 << 2) | Buffered;
        private const uint IoctlGetInputReport = (DeviceType << 16) | (104 << 2) | OutDirect;
        private const uint IoctlSetNumInputBuffers = (DeviceType << 16) | (105 << 2) | Buffered;
        private const uint IoctlGetOutputReport = (DeviceType << 16) | (105 << 2) | OutDirect;
        private const uint IoctlGetCollectionInformation = (DeviceType << 16) | (106 << 2) | Buffered;
        private const uint IoctlGetManufacturerString = (DeviceType << 16) | (110 << 2) | OutDirect;
        private const uint IoctlGetProductString = (DeviceType << 16) | (111 << 2) | OutDirect;
        private const uint IoctlGetSerialNumberString = (DeviceType << 16) | (112 << 2) | OutDirect;
        private const uint IoctlGetIndexedString = (DeviceType << 16) | (120 << 2) | OutDirect;
        private const uint IoctlGetMsGenreDescriptor = (DeviceType << 16) | (121 << 2) | OutDirect;

        private const int DefaultInputBuffers = 32;
        private const int MinInputBuffers = 2;
        private const int MaxInputBuffers = 512;
        private const int CollectionInformationSize = 12;
        private const ushort VendorId = 0x045E;
        private const ushort ProductId = 0x028E;
        private const int ProductStringIndex = 1;
        private const string ProductString = "Controller (XBOX 360 For Windows)\0";

        private readonly int Slot;
        private readonly long Claim;
        private ulong Sequence;
        private int Buffers = DefaultInputBuffers;
        internal ulong ClaimedStamp;

        internal HidPadFile(int Slot, long Claim, ulong Sequence)
        {
            this.Slot = Slot;
            this.Claim = Claim;
            this.Sequence = Sequence;
        }

        // NT: closing the handle leaves its pending reads pending. A later report or a cancel ends them.
        public void Closed(BinaryEmulator Instance, WinFile File)
        {
        }

        public NTSTATUS Read(BinaryEmulator Instance, WinFile File, ulong EventHandle, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, ulong Buffer, uint Length)
        {
            if (Length < ReportLength)
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            HidReadRequest Request = new HidReadRequest
            {
                Io = PendingIoRequest.CreateIo(Instance, File, EventHandle, ApcRoutine, ApcContext, IoStatusBlock),
                Owner = this,
                Source = Instance.WinHelper.GamepadNodes,
                Buffer = Buffer,
                Length = Length,
            };

            return Instance.WinHelper.PendingIo.Submit(Instance, Request);
        }

        // A read takes every whole report that fits when issued, and one report once it has waited.
        internal bool TryTakeReports(BinaryEmulator Instance, HidReadRequest Request)
        {
            int Wanted = Request.Waited ? 1 : (int)Math.Min(Request.Length / ReportLength, (uint)Buffers);
            Span<byte> Data = Instance.WinHelper.Shared.GetSpan((uint)(Wanted * ReportLength)).Slice(0, Wanted * ReportLength);
            Span<GamepadState> Batch = stackalloc GamepadState[16];
            int Taken = 0;
            while (Taken < Wanted)
            {
                Span<GamepadState> Into = Batch.Slice(0, Math.Min(Batch.Length, Wanted - Taken));
                if (!Instance.Gamepads.TryReadHistory(Slot, Claim, Buffers, ref Sequence, Into, out int Read))
                {
                    Request.End(NTSTATUS.STATUS_DEVICE_NOT_CONNECTED, 0);
                    return true;
                }

                for (int Index = 0; Index < Read; Index++)
                    WriteReport(Data.Slice((Taken + Index) * ReportLength, ReportLength), Batch[Index]);

                Taken += Read;
                if (Read < Into.Length)
                    break;
            }

            if (Taken == 0)
                return false;

            int Bytes = Taken * ReportLength;
            bool Written = Instance.WriteMemory(Request.Buffer, Data.Slice(0, Bytes));
            Request.End(Written ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION, Written ? (ulong)Bytes : 0);
            return true;
        }

        // Xbox 360 HID report: Y axes down, both triggers on Z, hat 1 up and clockwise, 0 centred.
        internal static void WriteReport(Span<byte> Report, in GamepadState State)
        {
            Report.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(1), (ushort)(State.LeftX + 0x8000));
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(3), (ushort)(0x7FFF - State.LeftY));
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(5), (ushort)(State.RightX + 0x8000));
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(7), (ushort)(0x7FFF - State.RightY));
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(9), (ushort)(0x8000 + State.LeftTrigger * 128 - State.RightTrigger * 128));

            ushort Pressed = State.Buttons;
            int Buttons = 0;
            if ((Pressed & 0x1000) != 0) Buttons |= 1 << 0;
            if ((Pressed & 0x2000) != 0) Buttons |= 1 << 1;
            if ((Pressed & 0x4000) != 0) Buttons |= 1 << 2;
            if ((Pressed & 0x8000) != 0) Buttons |= 1 << 3;
            if ((Pressed & 0x0100) != 0) Buttons |= 1 << 4;
            if ((Pressed & 0x0200) != 0) Buttons |= 1 << 5;
            if ((Pressed & 0x0020) != 0) Buttons |= 1 << 6;
            if ((Pressed & 0x0010) != 0) Buttons |= 1 << 7;
            if ((Pressed & 0x0040) != 0) Buttons |= 1 << 8;
            if ((Pressed & 0x0080) != 0) Buttons |= 1 << 9;
            Buttons |= Hat(Pressed) << 10;
            BinaryPrimitives.WriteUInt16LittleEndian(Report.Slice(11), (ushort)Buttons);
        }

        private static int Hat(ushort Pressed)
        {
            int Vertical = ((Pressed & 0x0001) != 0 ? 1 : 0) - ((Pressed & 0x0002) != 0 ? 1 : 0);
            int Horizontal = ((Pressed & 0x0008) != 0 ? 1 : 0) - ((Pressed & 0x0004) != 0 ? 1 : 0);
            return (Vertical, Horizontal) switch
            {
                (1, 0) => 1,
                (1, 1) => 2,
                (0, 1) => 3,
                (-1, 1) => 4,
                (-1, 0) => 5,
                (-1, -1) => 6,
                (0, -1) => 7,
                (1, -1) => 8,
                _ => 0,
            };
        }

        internal NTSTATUS Handle(uint Code, ref DeviceData Data, BinaryEmulator Instance)
        {
            ReadOnlySpan<byte> Input = Data.InputBuffer == null
                ? ReadOnlySpan<byte>.Empty
                : Data.InputBuffer.AsSpan(0, (int)Math.Min(Data.InputLength, (uint)Data.InputBuffer.Length));
            Span<byte> Output = Data.OutputBuffer == null
                ? Span<byte>.Empty
                : Data.OutputBuffer.AsSpan(0, (int)Math.Min(Data.OutputLength, (uint)Data.OutputBuffer.Length));
            Data.Information = 0;

            switch (Code)
            {
                case IoctlGetCollectionInformation:
                    return GetCollectionInformation(ref Data, Output);
                case IoctlGetCollectionDescriptor:
                    return GetCollectionDescriptor(ref Data, Output);
                case IoctlGetNumInputBuffers:
                    if (Output.Length < sizeof(uint))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    BinaryPrimitives.WriteUInt32LittleEndian(Output, (uint)Buffers);
                    Data.Information = sizeof(uint);
                    return NTSTATUS.STATUS_SUCCESS;
                case IoctlSetNumInputBuffers:
                {
                    if (Input.Length < sizeof(uint))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    uint Buffers = BinaryPrimitives.ReadUInt32LittleEndian(Input);
                    if (Buffers < MinInputBuffers || Buffers > MaxInputBuffers)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    if (Instance.Gamepads.TryGetSequence(Slot, Claim, out ulong Newest))
                    {
                        ulong Kept = (ulong)Math.Min(this.Buffers, (int)Buffers);
                        if (Newest > Kept && Sequence < Newest - Kept)
                            Sequence = Newest - Kept;
                    }

                    this.Buffers = (int)Buffers;
                    return NTSTATUS.STATUS_SUCCESS;
                }
                case IoctlFlushQueue:
                    if (Instance.Gamepads.TryGetSequence(Slot, Claim, out ulong Current))
                        Sequence = Current;
                    return NTSTATUS.STATUS_SUCCESS;
                case IoctlGetPollFrequency:
                case IoctlSetPollFrequency:
                    return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
                case IoctlGetDriverConfig:
                case IoctlSetDriverConfig:
                    return NTSTATUS.STATUS_NOT_IMPLEMENTED;
                case IoctlGetHardwareId:
                    return GetHardwareId(ref Data, Output);
                case IoctlGetProductString:
                    return GetString(ref Data, Output, ProductString);
                case IoctlGetIndexedString:
                    if (Output.IsEmpty)
                        return NTSTATUS.STATUS_INVALID_USER_BUFFER;
                    return Input.Length >= sizeof(uint) && BinaryPrimitives.ReadUInt32LittleEndian(Input) == ProductStringIndex
                        ? GetString(ref Data, Output, ProductString)
                        : NTSTATUS.STATUS_INVALID_PARAMETER;
                case IoctlGetManufacturerString:
                case IoctlGetSerialNumberString:
                case IoctlGetMsGenreDescriptor:
                    return Output.IsEmpty ? NTSTATUS.STATUS_INVALID_USER_BUFFER : NTSTATUS.STATUS_INVALID_PARAMETER;
                case IoctlGetInputReport:
                case IoctlGetPhysicalDescriptor:
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
                case IoctlGetFeature:
                case IoctlSetFeature:
                case IoctlSetOutputReport:
                case IoctlGetOutputReport:
                    return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
                default:
                    return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
            }
        }

        private static NTSTATUS GetCollectionInformation(ref DeviceData Data, Span<byte> Output)
        {
            if (Data.OutputBuffer == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Information = stackalloc byte[CollectionInformationSize];
            Information.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Information, (uint)PreparsedData.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(Information.Slice(6), VendorId);
            BinaryPrimitives.WriteUInt16LittleEndian(Information.Slice(8), ProductId);

            int Copied = Math.Min(Output.Length, CollectionInformationSize);
            Information.Slice(0, Copied).CopyTo(Output);
            Data.Information = CollectionInformationSize;
            return Output.Length < CollectionInformationSize ? NTSTATUS.STATUS_INVALID_BUFFER_SIZE : NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS GetCollectionDescriptor(ref DeviceData Data, Span<byte> Output)
        {
            if (Data.OutputBuffer == null)
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            int Copied = Math.Min(Output.Length, PreparsedData.Length);
            PreparsedData.Slice(0, Copied).CopyTo(Output);
            Data.Information = (ulong)PreparsedData.Length;
            return Output.Length < PreparsedData.Length ? NTSTATUS.STATUS_INVALID_BUFFER_SIZE : NTSTATUS.STATUS_SUCCESS;
        }

        // IoGetDeviceProperty(DevicePropertyHardwareID) of the HID node.
        private static NTSTATUS GetHardwareId(ref DeviceData Data, Span<byte> Output)
        {
            if (Output.IsEmpty)
                return NTSTATUS.STATUS_INVALID_USER_BUFFER;

            string Ids = GamepadNodes.HidHardwareIds + "\0\0";
            int Bytes = Ids.Length * sizeof(char);
            if (Output.Length < Bytes)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            for (int Index = 0; Index < Ids.Length; Index++)
                BinaryPrimitives.WriteUInt16LittleEndian(Output.Slice(Index * sizeof(char)), Ids[Index]);

            Data.Information = (ulong)Bytes;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS GetString(ref DeviceData Data, Span<byte> Output, string Text)
        {
            if (Output.IsEmpty)
                return NTSTATUS.STATUS_INVALID_USER_BUFFER;

            int Bytes = Text.Length * sizeof(char);
            if (Output.Length < Bytes)
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            for (int Index = 0; Index < Text.Length; Index++)
                BinaryPrimitives.WriteUInt16LittleEndian(Output.Slice(Index * sizeof(char)), Text[Index]);

            Data.Information = (ulong)Bytes;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // IOCTL_HID_GET_COLLECTION_DESCRIPTOR on Windows 11 26100. It holds no pointer, so x64 and x86 read the same bytes.
        private static ReadOnlySpan<byte> PreparsedData => new byte[]
        {
            0x48, 0x69, 0x64, 0x50, 0x20, 0x4b, 0x44, 0x52, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x07, 0x00, 0x07, 0x00, 0x0f, 0x00, 0x07, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
            0x07, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0xd8, 0x02, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x01, 0x00, 0x03, 0x00, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x30, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x01, 0x00, 0x07, 0x00, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x02, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x00, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x05, 0x00, 0x10, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x33, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x01, 0x00, 0x09, 0x00, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x03, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x0a, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 0x00, 0x1c, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0e, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02,
            0x04, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x42, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x05, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x39, 0x00, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x10, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
    }

    internal sealed class HidReadRequest : PendingIoRequest
    {
        internal HidPadFile Owner;
        internal IPendingIoSource Source;
        internal ulong Buffer;
        internal uint Length;

        // hidclass completes a read that waited with the one report that arrives.
        internal bool Waited;

        internal override string WaitLabel => "hid-read";

        internal override IPendingIoSource WaitsOn => Source;

        // hidclass completes the reads of one file object in the order they were issued.
        internal override void Claim(ulong Stamp) => Owner.ClaimedStamp = Stamp;

        internal override bool IsClaimed(ulong Stamp) => Owner.ClaimedStamp == Stamp;

        internal override bool TryProgress(BinaryEmulator Instance)
        {
            if (Owner.TryTakeReports(Instance, this))
                return true;

            Waited = true;
            return false;
        }
    }
}
