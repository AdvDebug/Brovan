using System;
using System.Globalization;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class GamepadNodes : IPendingIoSource
    {
        private const string XusbPrefix = @"USB\VID_045E&PID_028E\";
        private const string HidPrefix = @"HID\VID_045E&PID_028E&IG_00\2&1f6b0e0&";
        private const string HidSuffix = "&0000";
        internal const string HidHardwareIds = @"HID\VID_045E&PID_028E&IG_00" + "\0" + @"HID\VID_045E&UP:0001_U:0005" + "\0"
            + "HID_DEVICE_SYSTEM_GAME" + "\0" + "HID_DEVICE_UP:0001_U:0005" + "\0" + "HID_DEVICE";
        private static readonly Guid XnaCompositeClass = new Guid("d61ca365-5af4-4486-998b-9db4734c6ca3");
        private static readonly Guid HidClass = new Guid("745a17a0-74d3-11d0-b6fe-00a0c90f57da");

        private long SyncedMembership = -1;
        private readonly HostGamepads Pads;

        internal GamepadNodes(HostGamepads Pads)
        {
            this.Pads = Pads;
        }

        long IPendingIoSource.Generation => Pads.StateGeneration;

        // Runs under KernelLock.
        internal void Reconcile(BinaryEmulator Instance)
        {
            if (Pads.NeedsStart)
            {
                using (Instance.WinHelper.LeaveKernelLock())
                    Pads.EnsureStarted();
            }

            long Membership = Pads.MembershipGeneration;
            if (SyncedMembership == Membership)
                return;

            SyncedMembership = Membership;
            WinSysHelper WinHelper = Instance.WinHelper;
            DeviceNodes Nodes = WinHelper.DeviceNodes;
            for (int Slot = 0; Slot < Pads.Capacity; Slot++)
            {
                bool Connected = Pads.Read(Slot).Connected;
                string Number = Slot.ToString(CultureInfo.InvariantCulture);
                string XusbId = XusbPrefix + Number;
                string HidId = HidPrefix + Number + HidSuffix;
                bool Present = Nodes.TryFind(XusbId, out DeviceNode Node);
                if (Connected && !Present)
                {
                    Node = BuildXusbNode(Nodes.Root, XusbId);
                    if (!Nodes.TryAdd(WinHelper, Node))
                        continue;

                    Nodes.RegisterInterface(WinHelper, Node, XusbDevice.InterfaceClass, XusbDevice.Name);
                    DeviceNode Hid = BuildHidNode(Node, HidId);
                    if (Nodes.TryAdd(WinHelper, Hid))
                        Nodes.RegisterInterface(WinHelper, Hid, HidPadDevice.InterfaceClass, HidPadDevice.Name, LowerCaseLink: true);
                }
                else if (!Connected && Present)
                {
                    if (Nodes.TryFind(HidId, out DeviceNode Hid))
                        Nodes.TryRemove(WinHelper, Hid);

                    Nodes.TryRemove(WinHelper, Node);
                }
            }
        }

        internal static bool TryOpenPad(BinaryEmulator Instance, string DevicePath, Guid Class, out int Slot, out long Claim, out string Link)
        {
            Slot = -1;
            Claim = 0;
            Link = null;
            if (!Instance.WinHelper.DeviceNodes.TryFindInterface(DevicePath, out DeviceInterface Interface) || !Interface.Enabled
                || Interface.ClassGuid != Class || !TryGetSlot(Interface.Node, out Slot))
                return false;

            GamepadReading Reading = Instance.Gamepads.Read(Slot);
            if (!Reading.Connected)
                return false;

            Claim = Reading.Claim;
            Link = Interface.Link;
            return true;
        }

        private static bool TryGetSlot(DeviceNode Node, out int Slot)
        {
            Slot = -1;
            ReadOnlySpan<char> Id = Node.InstanceId.AsSpan();
            if (Id.StartsWith(XusbPrefix, StringComparison.OrdinalIgnoreCase))
                Id = Id.Slice(XusbPrefix.Length);
            else if (Id.StartsWith(HidPrefix, StringComparison.OrdinalIgnoreCase) && Id.EndsWith(HidSuffix, StringComparison.Ordinal))
                Id = Id.Slice(HidPrefix.Length, Id.Length - HidPrefix.Length - HidSuffix.Length);
            else
                return false;

            return int.TryParse(Id, NumberStyles.None, CultureInfo.InvariantCulture, out Slot);
        }

        // The strings come from xusb22.inf.
        private static DeviceNode BuildXusbNode(DeviceNode Root, string Id)
        {
            DeviceNode Node = new DeviceNode
            {
                InstanceId = Id,
                Parent = Root,
                Status = DeviceNodes.StatusNtEnumerator | DeviceNodes.StatusNtDriver | DeviceNodes.StatusDisableable
                    | DeviceNodes.StatusStarted | DeviceNodes.StatusDriverLoaded,
            };

            Node.SetString(DeviceNodes.DeviceDesc, "Xbox 360 Controller for Windows");
            Node.SetStringList(DeviceNodes.HardwareIds, @"USB\VID_045E&PID_028E&REV_0114" + "\0" + @"USB\VID_045E&PID_028E");
            Node.SetString(DeviceNodes.Class, "XnaComposite");
            Node.SetGuid(DeviceNodes.ClassGuid, XnaCompositeClass);
            Node.SetString(DeviceNodes.Manufacturer, "Microsoft");
            return Node;
        }

        // As Windows shows them for the HID child of an Xbox 360 pad.
        private static DeviceNode BuildHidNode(DeviceNode Parent, string Id)
        {
            DeviceNode Node = new DeviceNode
            {
                InstanceId = Id,
                Parent = Parent,
                Status = DeviceNodes.StatusNtEnumerator | DeviceNodes.StatusNtDriver | DeviceNodes.StatusStarted
                    | DeviceNodes.StatusDriverLoaded,
            };

            Node.SetString(DeviceNodes.DeviceDesc, "HID-compliant game controller");
            Node.SetStringList(DeviceNodes.HardwareIds, HidHardwareIds);
            Node.SetString(DeviceNodes.Class, "HIDClass");
            Node.SetGuid(DeviceNodes.ClassGuid, HidClass);
            Node.SetString(DeviceNodes.Manufacturer, "(Standard system devices)");
            return Node;
        }
    }
}
