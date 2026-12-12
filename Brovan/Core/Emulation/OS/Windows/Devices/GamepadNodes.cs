using System;
using System.Globalization;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The device nodes of the host pads: a wired Xbox 360 node with the XUSB interface for each claimed slot. Slot n is
    // instance n, so a pad that comes back gets the node and the Enum key it had.
    internal sealed class GamepadNodes
    {
        private const string XusbPrefix = @"USB\VID_045E&PID_028E\";
        private static readonly Guid XnaCompositeClass = new Guid("d61ca365-5af4-4486-998b-9db4734c6ca3");

        private long SyncedMembership = -1;

        // Runs under KernelLock.
        internal void Reconcile(BinaryEmulator Instance)
        {
            HostGamepads Pads = Instance.Gamepads;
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
                string Id = XusbPrefix + Slot.ToString(CultureInfo.InvariantCulture);
                bool Present = Nodes.TryFind(Id, out DeviceNode Node);
                if (Connected && !Present)
                {
                    Node = BuildXusbNode(Nodes.Root, Id);
                    if (Nodes.TryAdd(WinHelper, Node))
                        Nodes.RegisterInterface(WinHelper, Node, XusbDevice.InterfaceClass, XusbDevice.Name);
                }
                else if (!Connected && Present)
                {
                    Nodes.TryRemove(WinHelper, Node);
                }
            }
        }

        internal static bool TryGetSlot(DeviceNode Node, out int Slot)
        {
            Slot = -1;
            string Id = Node.InstanceId;
            return Id.StartsWith(XusbPrefix, StringComparison.OrdinalIgnoreCase)
                && int.TryParse(Id.AsSpan(XusbPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out Slot);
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
    }
}
