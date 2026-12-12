using System;
using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Follows xusb22!XInputRequestDispatcher::Dispatch.
    internal sealed class XusbDevice : IWinDevice
    {
        internal static readonly Guid InterfaceClass = new Guid("ec87f1e3-c13b-4100-b5f7-8b84d54260cb");

        private const ushort VendorId = 0x045E;
        private const ushort ProductId = 0x028E;
        private const ushort Revision = 0x0114;

        private const uint DeviceType = 0x8000;
        private const uint MethodBuffered = 0;
        private const uint ReadAccess = 1;
        private const uint WriteAccess = 2;
        private const uint ReadWriteAccess = 3;
        private const uint IoctlGetInformation = (DeviceType << 16) | (ReadAccess << 14) | (0x800 << 2) | MethodBuffered;
        private const uint IoctlGetCapabilities = (DeviceType << 16) | (ReadWriteAccess << 14) | (0x801 << 2) | MethodBuffered;
        private const uint IoctlGetLedState = (DeviceType << 16) | (ReadWriteAccess << 14) | (0x802 << 2) | MethodBuffered;
        private const uint IoctlGetState = (DeviceType << 16) | (ReadWriteAccess << 14) | (0x803 << 2) | MethodBuffered;
        private const uint IoctlSetState = (DeviceType << 16) | (WriteAccess << 14) | (0x804 << 2) | MethodBuffered;
        private const uint IoctlGetBattery = (DeviceType << 16) | (ReadWriteAccess << 14) | (0x806 << 2) | MethodBuffered;
        private const uint IoctlGetShareButton = (DeviceType << 16) | (ReadAccess << 14) | (0x8E0 << 2) | MethodBuffered;

        private const ushort DriverVersion = 0x0103;
        private const ushort Request0100 = 0x0100;
        private const ushort Request0101 = 0x0101;
        private const ushort Request0102 = 0x0102;
        private const byte PadsPerDevice = 1;
        private const byte SubtypeGamepad = 1;
        private const byte NoAudioPort = 0xFF;
        private const byte BatteryWired = 1;
        private const byte BatteryFull = 3;
        private const byte SetIndicator = 1;
        private const byte SetMotors = 2;

        private const int InformationSize = 12;
        private const int Capabilities0101Size = 24;
        private const int Capabilities0102Size = 36;
        private const int State0100Size = 20;
        private const int State0101Size = 29;
        private const int LedStateSize = 3;
        private const int BatterySize = 4;
        private const int SetStateSize = 5;
        private const int SetStateVersionedSize = 9;

        // Buttons, triggers and the four axes a wired pad reports (xusb22 xmmword_14001D888).
        private static ReadOnlySpan<byte> WiredCapabilities => new byte[] { 0xFF, 0xF7, 0xFF, 0xFF, 0xC0, 0xFF, 0xC0, 0xFF, 0xC0, 0xFF, 0xC0, 0xFF, 0, 0, 0, 0 };

        internal const string Name = "\\Device\\Xusb";

        public string DeviceName => Name;

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            InternalPath = null;
            Handler = null;
            if (!Instance.WinHelper.DeviceNodes.TryFindInterface(DevicePath, out DeviceInterface Interface) || !Interface.Enabled
                || !GamepadNodes.TryGetSlot(Interface.Node, out int Slot))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            GamepadReading Reading = Instance.Gamepads.Read(Slot);
            if (!Reading.Connected)
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            InternalPath = "\\??\\" + Interface.Link;
            Handler = new PadHandle(Slot, Reading.Claim).Handle;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class PadHandle
        {
            private readonly int Slot;
            private readonly long Claim;

            internal PadHandle(int Slot, long Claim)
            {
                this.Slot = Slot;
                this.Claim = Claim;
            }

            internal NTSTATUS Handle(uint Code, ref DeviceData Data, BinaryEmulator Instance) => XusbDevice.Handle(Code, ref Data, Instance, Slot, Claim);
        }

        private static NTSTATUS Handle(uint Code, ref DeviceData Data, BinaryEmulator Instance, int Slot, long Claim)
        {
            ReadOnlySpan<byte> Input = Data.InputBuffer == null
                ? ReadOnlySpan<byte>.Empty
                : Data.InputBuffer.AsSpan(0, (int)Math.Min(Data.InputLength, (uint)Data.InputBuffer.Length));
            Span<byte> Output = Data.OutputBuffer == null
                ? Span<byte>.Empty
                : Data.OutputBuffer.AsSpan(0, (int)Math.Min(Data.OutputLength, (uint)Data.OutputBuffer.Length));
            Data.Information = 0;

            HostGamepads Pads = Instance.Gamepads;
            return Code switch
            {
                IoctlGetInformation => GetInformation(ref Data, Output),
                IoctlGetCapabilities => GetCapabilities(ref Data, Input, Output, Pads, Slot, Claim),
                IoctlGetState => GetState(ref Data, Input, Output, Pads, Slot, Claim),
                IoctlGetLedState => GetLedState(ref Data, Input, Output, Pads, Slot, Claim),
                IoctlSetState => SetState(Input, Pads, Slot, Claim),
                IoctlGetBattery => GetBattery(ref Data, Input, Output, Pads, Slot, Claim),
                IoctlGetShareButton => GetShareButton(ref Data, Output),
                _ => NTSTATUS.STATUS_INVALID_PARAMETER,
            };
        }

        private static NTSTATUS GetInformation(ref DeviceData Data, Span<byte> Output)
        {
            if (Output.IsEmpty)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Data.Information = InformationSize;
            if (Output.Length < InformationSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Output.Slice(0, InformationSize).Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(Output, DriverVersion);
            Output[2] = PadsPerDevice;
            BinaryPrimitives.WriteUInt16LittleEndian(Output.Slice(8), VendorId);
            BinaryPrimitives.WriteUInt16LittleEndian(Output.Slice(10), ProductId);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A pad index past the device is an invalid parameter. A pad that left is not connected.
        private static NTSTATUS CheckPad(byte Index, HostGamepads Pads, int Slot, long Claim, out GamepadReading Reading)
        {
            Reading = default;
            if (Index >= PadsPerDevice)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Reading = Pads.Read(Slot);
            return Reading.Claim == Claim ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_DEVICE_NOT_CONNECTED;
        }

        private static NTSTATUS GetCapabilities(ref DeviceData Data, ReadOnlySpan<byte> Input, Span<byte> Output, HostGamepads Pads, int Slot, long Claim)
        {
            if (Output.Length < 2 || Input.Length < 2)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ushort Version = BinaryPrimitives.ReadUInt16LittleEndian(Input);
            int Size = Version switch
            {
                Request0101 => Capabilities0101Size,
                Request0102 => Capabilities0102Size,
                _ => 0,
            };
            if (Size == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Data.Information = (ulong)Size;
            if (Input.Length < 3 || Output.Length < Size)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = CheckPad(Input[2], Pads, Slot, Claim, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Span<byte> Reply = Output.Slice(0, Size);
            Reply.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(Reply, DriverVersion);
            Reply[3] = SubtypeGamepad;
            if (Version == Request0101)
            {
                WiredCapabilities.CopyTo(Reply.Slice(4));
                BinaryPrimitives.WriteUInt16LittleEndian(Reply.Slice(22), 0xFFFF);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Reply[2] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(Reply.Slice(6), VendorId);
            BinaryPrimitives.WriteUInt16LittleEndian(Reply.Slice(8), ProductId);
            BinaryPrimitives.WriteUInt16LittleEndian(Reply.Slice(10), Revision);
            WiredCapabilities.CopyTo(Reply.Slice(16));
            BinaryPrimitives.WriteUInt16LittleEndian(Reply.Slice(34), 0xFFFF);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A one-byte request is version 0x0100, which carries only the index.
        private static NTSTATUS GetState(ref DeviceData Data, ReadOnlySpan<byte> Input, Span<byte> Output, HostGamepads Pads, int Slot, long Claim)
        {
            if (Input.IsEmpty || Output.Length < 2)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ushort Version = Input.Length >= 2 ? BinaryPrimitives.ReadUInt16LittleEndian(Input) : Request0100;
            if (Version > Request0101)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int Size = Input.Length >= 2 ? State0101Size : State0100Size;
            Data.Information = (ulong)Size;
            if (Output.Length < Size || (Version != Request0101 && Version != Request0100))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            byte Index = Version == Request0101 ? (Input.Length >= 3 ? Input[2] : PadsPerDevice) : Input[0];
            NTSTATUS Status = CheckPad(Index, Pads, Slot, Claim, out GamepadReading Reading);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Span<byte> Reply = Output.Slice(0, Version == Request0101 ? State0101Size : State0100Size);
            Reply.Clear();
            GamepadState State = Reading.State;
            if (Version == Request0101)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(Reply, DriverVersion);
                Reply[2] = 1;
                Reply[4] = NoAudioPort;
                BinaryPrimitives.WriteUInt32LittleEndian(Reply.Slice(5), Reading.Packet);
                WriteGamepad(Reply.Slice(11), State);
            }
            else
            {
                Reply[0] = 1;
                Reply[2] = NoAudioPort;
                BinaryPrimitives.WriteUInt32LittleEndian(Reply.Slice(3), Reading.Packet);
                WriteGamepad(Reply.Slice(8), State);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void WriteGamepad(Span<byte> Target, in GamepadState State)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(Target, State.Buttons);
            Target[2] = State.LeftTrigger;
            Target[3] = State.RightTrigger;
            BinaryPrimitives.WriteInt16LittleEndian(Target.Slice(4), State.LeftX);
            BinaryPrimitives.WriteInt16LittleEndian(Target.Slice(6), State.LeftY);
            BinaryPrimitives.WriteInt16LittleEndian(Target.Slice(8), State.RightX);
            BinaryPrimitives.WriteInt16LittleEndian(Target.Slice(10), State.RightY);
        }

        private static NTSTATUS GetLedState(ref DeviceData Data, ReadOnlySpan<byte> Input, Span<byte> Output, HostGamepads Pads, int Slot, long Claim)
        {
            if (Output.IsEmpty || Input.Length < 2 || BinaryPrimitives.ReadUInt16LittleEndian(Input) > Request0101)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Data.Information = LedStateSize;
            if (Output.Length < LedStateSize || Input.Length < 3 || Input[2] >= PadsPerDevice
                || !Pads.TryGetIndicator(Slot, Claim, out byte Indicator))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            BinaryPrimitives.WriteUInt16LittleEndian(Output, DriverVersion);
            Output[2] = Indicator;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // {index, indicator, low motor, high motor, flags}. Version 0x0101 adds two bytes (DispatchSetState).
        private static NTSTATUS SetState(ReadOnlySpan<byte> Input, HostGamepads Pads, int Slot, long Claim)
        {
            if (Input.Length < SetStateSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            byte High = Input[3];
            if (Input.Length >= SetStateSize + sizeof(ushort))
            {
                if (BinaryPrimitives.ReadUInt16LittleEndian(Input.Slice(SetStateSize)) != Request0101 || Input.Length < SetStateVersionedSize)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                int Room = High >= 0x99 ? 0 : (0x99 - High) / 2;
                High = (byte)(High + Math.Min((Input[7] + Input[8]) >> 2, Room));
            }

            byte What = Input[4];
            if (Input[0] >= PadsPerDevice || !Pads.TrySetOutputs(Slot, Claim,
                (What & SetIndicator) != 0 ? Input[1] : null,
                (What & SetMotors) != 0 ? (ushort)(Input[2] * 0x101) : null,
                (What & SetMotors) != 0 ? (ushort)(High * 0x101) : null))
                return NTSTATUS.STATUS_DEVICE_NOT_CONNECTED;

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The request is {version, index, device type}: 0 is the pad and 1 its headset port.
        private static NTSTATUS GetBattery(ref DeviceData Data, ReadOnlySpan<byte> Input, Span<byte> Output, HostGamepads Pads, int Slot, long Claim)
        {
            if (Output.IsEmpty || Input.Length < 2 || BinaryPrimitives.ReadUInt16LittleEndian(Input) != Request0102)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Data.Information = BatterySize;
            if (Output.Length < BatterySize || Input.Length < BatterySize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Reply = Output.Slice(0, BatterySize);
            Reply.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(Reply, DriverVersion);
            if (Input[3] == 1)
                return NTSTATUS.STATUS_SUCCESS;
            if (Input[3] != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = CheckPad(Input[2], Pads, Slot, Claim, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status == NTSTATUS.STATUS_INVALID_PARAMETER ? NTSTATUS.STATUS_DEVICE_NOT_CONNECTED : Status;

            Reply[2] = BatteryWired;
            Reply[3] = BatteryFull;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS GetShareButton(ref DeviceData Data, Span<byte> Output)
        {
            if (Output.Length < sizeof(uint))
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            BinaryPrimitives.WriteUInt32LittleEndian(Output, 1);
            Data.Information = sizeof(uint);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
