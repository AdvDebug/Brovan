using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows.RPC;
using Brovan.Core.Emulation.OS.Windows.RPC.Ports;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal readonly record struct AlpcCarriedView(byte[]? Data, bool Secure)
    {
        internal bool IsEmpty => Data == null;
        internal int Length => Data?.Length ?? 0;
    }

    internal sealed class AlpcPortSection
    {
        internal ulong Size { get; init; }
        internal ulong Used;
    }

    internal sealed class AlpcView
    {
        internal ulong Base { get; init; }
        internal ulong Size { get; init; }
        internal WinSection Mapping { get; init; }

        // Null for a view that came with a message, whose id is then set.
        internal AlpcPortSection? Section { get; init; }
        internal uint MessageId { get; init; }
    }

    internal readonly record struct AlpcSentView(uint Flags, AlpcView? View, AlpcCarriedView Carried);

    // The sections and views of one end of a port. NT keeps them in the port's resource list, so a view that a server
    // receives belongs to the port it receives on, and it stays after its connection closes.
    internal sealed class AlpcViewTable
    {
        // NT: AlpcpViewGranularity and AlpcpRegionGranularity.
        private const ulong ViewGranularity = 0x1000;
        private const ulong RegionGranularity = 0x10000;
        private const int MaxResources = 0x10000;

        private Dictionary<ulong, AlpcPortSection>? Sections;
        private Dictionary<ulong, AlpcView>? Views;
        private Dictionary<uint, AlpcView>? ReceivedViews;
        private ulong LastSection;

        internal NTSTATUS CreateSection(ulong Size, ulong Largest, out ulong Handle, out ulong ActualSize)
        {
            Handle = 0;
            ActualSize = 0;
            if (Size > Largest - RegionGranularity)
                return NTSTATUS.STATUS_SECTION_TOO_BIG;

            Sections ??= new Dictionary<ulong, AlpcPortSection>();
            if (Sections.Count >= MaxResources)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            ActualSize = RoundUp(Size, RegionGranularity);
            Handle = ++LastSection;
            Sections.Add(Handle, new AlpcPortSection { Size = ActualSize });
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: the views of a deleted section stay.
        internal bool DeleteSection(ulong Handle) => Sections != null && Sections.Remove(Handle);

        internal NTSTATUS CreateView(BinaryEmulator Instance, ulong SectionHandle, ulong Size, out AlpcView? View)
        {
            View = null;
            if (Sections == null || !Sections.TryGetValue(SectionHandle, out AlpcPortSection? Section))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            ulong Free = Section.Size - Section.Used;
            if (Size > Free)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            View = Map(Instance, RoundUp(Size, ViewGranularity), default, Section, 0);
            if (View == null)
                return NTSTATUS.STATUS_NO_MEMORY;

            Section.Used += RoundUp(Size, RegionGranularity);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal AlpcView? MapReceived(BinaryEmulator Instance, ReadOnlySpan<byte> Data, uint MessageId)
        {
            AlpcView? View = Map(Instance, RoundUp((ulong)Data.Length, ViewGranularity), Data, null, MessageId);
            if (View != null && MessageId != 0)
                (ReceivedViews ??= new Dictionary<uint, AlpcView>())[MessageId] = View;
            return View;
        }

        // NT keeps the view of a message that ends, unless the ending message gives it back.
        internal bool EndMessage(BinaryEmulator Instance, uint MessageId, bool GivesBack)
        {
            if (ReceivedViews == null || !ReceivedViews.Remove(MessageId, out AlpcView? View))
                return false;

            if (GivesBack)
                Delete(Instance, View);
            return true;
        }

        internal NTSTATUS Find(BinaryEmulator Instance, ulong SectionHandle, ulong Base, out AlpcView? View)
        {
            View = null;
            if (Sections == null || !Sections.TryGetValue(SectionHandle, out AlpcPortSection? Section))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Views == null || !Views.TryGetValue(Base, out AlpcView? Found) || Found.Section != Section || !Instance.WinHelper.IsSectionViewAt(Base, Found.Mapping))
                return NTSTATUS.STATUS_INVALID_ADDRESS;

            View = Found;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal bool Delete(BinaryEmulator Instance, ulong Base)
        {
            if (Views == null || !Views.Remove(Base, out AlpcView? View))
                return false;

            Unmap(Instance, View);
            return true;
        }

        internal void Delete(BinaryEmulator Instance, AlpcView View)
        {
            if (Views != null && Views.TryGetValue(View.Base, out AlpcView? Current) && Current == View)
                Delete(Instance, View.Base);
        }

        internal void Release(BinaryEmulator Instance)
        {
            Sections = null;
            ReceivedViews = null;
            if (Views == null)
                return;

            foreach (AlpcView View in Views.Values)
                Unmap(Instance, View);
            Views = null;
        }

        private AlpcView? Map(BinaryEmulator Instance, ulong Size, ReadOnlySpan<byte> Data, AlpcPortSection? Section, uint MessageId)
        {
            Views ??= new Dictionary<ulong, AlpcView>();
            if (Views.Count >= MaxResources)
                return null;

            ulong Base = Instance.WinHelper.MapUnnamedSectionView(Size, Data, MemoryProtection.ReadWrite, out WinSection? Mapping);
            if (Base == 0)
                return null;

            // An entry that is still here names a view the guest unmapped itself.
            AlpcView View = new AlpcView { Base = Base, Size = Size, Mapping = Mapping!, Section = Section, MessageId = MessageId };
            if (Views.Remove(Base, out AlpcView? Stale))
                Forget(Stale);
            Views.Add(Base, View);
            return View;
        }

        private void Unmap(BinaryEmulator Instance, AlpcView View)
        {
            Forget(View);
            Instance.WinHelper.UnmapUnnamedSectionView(View.Base, View.Mapping);
        }

        private void Forget(AlpcView View)
        {
            if (View.Section != null)
                View.Section.Used -= RoundUp(View.Size, RegionGranularity);
            else if (ReceivedViews != null && ReceivedViews.TryGetValue(View.MessageId, out AlpcView? Current) && Current == View)
                ReceivedViews.Remove(View.MessageId);
        }

        private static ulong RoundUp(ulong Size, ulong Granularity) => (Size + Granularity - 1) & ~(Granularity - 1);
    }

    internal static partial class AlpcMessaging
    {
        // ALPC_DATA_VIEW_ATTR holds Flags, the section handle, the base and the size, each in a pointer-sized slot.
        private const int ViewAttributeSize = 0x20;
        private const int ViewAttributeSize32 = 0x10;
        private const int ViewSectionField = 1;
        private const int ViewBaseField = 2;
        private const int ViewSizeField = 3;

        private const uint UnmapExistingViewFlag = 0x10000;
        private const uint AutoReleaseViewFlag = 0x20000;
        private const uint SecuredViewFlag = 0x40000;
        private const uint ViewAttributeFlags = UnmapExistingViewFlag | AutoReleaseViewFlag | SecuredViewFlag;

        private static long QueuedViewBytes;

        private static bool HasRoomForView(int Length)
        {
            if (Length == 0 || QueuedViewBytes + Length <= MemoryBudget.AlpcQueuedViewBytes)
                return true;

            Utils.LogError($"[-] ALPC: a view of 0x{Length:X} bytes is refused, because the messages of this process already hold 0x{QueuedViewBytes:X} bytes of views.");
            return false;
        }

        internal static NTSTATUS CreatePortSection(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong SectionHandle, ulong Size, ulong HandlePtr, ulong ActualSizePtr)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if ((Flags & ~SecuredViewFlag) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Helper.ProbeForWrite(HandlePtr, (uint)Helper.PointerSize);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Status = Helper.ProbeForWrite(ActualSizePtr, (uint)Helper.PointerSize);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = ReferenceViewTable(Instance, PortHandle, out AlpcViewTable? Table, out bool Disconnected);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Size == 0 || (SectionHandle != 0 && (Flags & SecuredViewFlag) != 0))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // The receiver gets a copy of the view, which cannot stand for a section that others map as well.
            if (SectionHandle != 0)
            {
                Utils.LogError("[-] ALPC: a port section over a section of the program is not supported.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            if (Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            Status = Table!.CreateSection(Size, Helper.PointerSize == 8 ? (ulong)long.MaxValue : uint.MaxValue, out ulong Handle, out ulong ActualSize);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Helper.WritePointer(HandlePtr, Handle) && Helper.WritePointer(ActualSizePtr, ActualSize))
                return NTSTATUS.STATUS_SUCCESS;

            Table.DeleteSection(Handle);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal static NTSTATUS DeletePortSection(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong SectionHandle)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = ReferenceViewTable(Instance, PortHandle, out AlpcViewTable? Table, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Table!.DeleteSection(SectionHandle) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
        }

        internal static NTSTATUS CreateSectionView(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong AttributePtr)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if ((AttributePtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            Span<byte> Attribute = stackalloc byte[ViewAttributeSize];
            Attribute = Attribute.Slice(0, PointerSize == 8 ? ViewAttributeSize : ViewAttributeSize32);
            if (!Instance.ReadMemory(AttributePtr, Attribute))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ProbeForWrite(AttributePtr, (uint)Attribute.Length);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ulong Size = WinSysHelper.ReadPointerField(Attribute, ViewSizeField, PointerSize);
            if (BinaryPrimitives.ReadUInt32LittleEndian(Attribute) != 0 || Size == 0 || WinSysHelper.ReadPointerField(Attribute, ViewBaseField, PointerSize) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Status = ReferenceViewTable(Instance, PortHandle, out AlpcViewTable? Table, out bool Disconnected);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            Status = Table!.CreateView(Instance, WinSysHelper.ReadPointerField(Attribute, ViewSectionField, PointerSize), Size, out AlpcView? View);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WritePointer(AttributePtr + ViewBaseField * PointerSize, View!.Base)
                && Instance.WinHelper.WritePointer(AttributePtr + ViewSizeField * PointerSize, View.Size))
                return NTSTATUS.STATUS_SUCCESS;

            Table.Delete(Instance, View);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal static NTSTATUS DeleteSectionView(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong ViewBase)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = ReferenceViewTable(Instance, PortHandle, out AlpcViewTable? Table, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Table!.Delete(Instance, ViewBase) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_ADDRESS;
        }

        private static NTSTATUS ReferenceViewTable(BinaryEmulator Instance, ulong PortHandle, out AlpcViewTable? Table, out bool Disconnected)
        {
            Table = null;
            Disconnected = false;
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out ulong PortKey, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Table = ViewsOf(Port, PortKey);
            Disconnected = Port.Handler != null ? IsDisconnected(Port, PortKey) : Port.Disconnected;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static AlpcViewTable ViewsOf(WinPort Port, ulong HandleKey) => ServedClientOf(Port, HandleKey)?.Views ?? Port.Views;

        // The checks and their order follow AlpcpCaptureViewAttribute. A send that parks and runs again captures again,
        // so nothing is released here. Target is the connection that carries the message, if one does.
        internal static NTSTATUS CaptureView(BinaryEmulator Instance, AlpcViewTable Table, ulong AttributesPtr, ulong AttributeHeader, AlpcConnection? Target,
            int DataLength, out AlpcSentView Sent)
        {
            Sent = default;
            if (AttributesPtr == 0 || !HasSentAttribute(AttributeHeader, ViewAttribute))
                return NTSTATUS.STATUS_SUCCESS;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Attribute = stackalloc byte[ViewAttributeSize];
            Attribute = Attribute.Slice(0, PointerSize == 8 ? ViewAttributeSize : ViewAttributeSize32);
            if (!Instance.ReadMemory(AttributesPtr + AttributeOffset(Instance, (uint)AttributeHeader, ViewAttribute), Attribute))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Attribute);
            if ((Flags & ~ViewAttributeFlags) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Sent = new AlpcSentView(Flags, null, default);
            ulong SectionHandle = WinSysHelper.ReadPointerField(Attribute, ViewSectionField, PointerSize);
            if (SectionHandle == 0)
                return NTSTATUS.STATUS_SUCCESS;

            ulong Base = WinSysHelper.ReadPointerField(Attribute, ViewBaseField, PointerSize);
            if (Base == 0)
                return NTSTATUS.STATUS_INVALID_ADDRESS;

            NTSTATUS Status = Table.Find(Instance, SectionHandle, Base, out AlpcView? View);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!HasRoomForView((int)Math.Min(View!.Size, int.MaxValue)))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            if (Target?.Remote != null && WaitsForRoom(Instance, Target.Remote, DataLength, (int)View.Size, out Status))
                return Status;

            byte[] Data = GC.AllocateUninitializedArray<byte>((int)View.Size);
            if (!Instance.ReadMemory(View.Base, Data))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Sent = new AlpcSentView(Flags, View, new AlpcCarriedView(Data, (Flags & SecuredViewFlag) != 0));
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT finds an attribute by the attributes the buffer allocates, not the valid ones (AlpcGetMessageAttribute).
        internal static bool HasSentAttribute(ulong AttributeHeader, uint Flag) => ((uint)AttributeHeader & (uint)(AttributeHeader >> 32) & Flag) != 0;

        // NT also takes the view of a reply to a request that is cancelled (AlpcpSendMessage). Other failures leave it.
        internal static void ReleaseSentView(BinaryEmulator Instance, AlpcViewTable Table, in AlpcSentView Sent, NTSTATUS Status = NTSTATUS.STATUS_SUCCESS)
        {
            bool Goes = Status == NTSTATUS.STATUS_REQUEST_CANCELED
                || ((Sent.Flags & AutoReleaseViewFlag) != 0 && Status is NTSTATUS.STATUS_SUCCESS or NTSTATUS.STATUS_PENDING);
            if (Sent.View != null && Goes)
                Table.Delete(Instance, Sent.View);
        }

        internal static bool EndMessage(BinaryEmulator Instance, AlpcViewTable Table, uint MessageId, in AlpcSentView Sent)
            => Table.EndMessage(Instance, MessageId, (Sent.Flags & UnmapExistingViewFlag) != 0);

        // NT drops the view of a receiver that did not allocate the attribute, and a view that cannot be mapped leaves its
        // message without it. False means the attribute could not be written.
        internal static bool TryExposeView(BinaryEmulator Instance, AlpcViewTable Table, in AlpcCarriedView Carried, uint MessageId, ulong AttributesPtr, uint Allocated,
            ref uint Valid, out AlpcView? Exposed)
        {
            Exposed = null;
            if (Carried.IsEmpty || AttributesPtr == 0 || (Allocated & ViewAttribute) == 0)
                return true;

            Exposed = Table.MapReceived(Instance, Carried.Data, MessageId);
            if (Exposed == null)
            {
                Utils.LogError($"[-] ALPC: a view of 0x{Carried.Length:X} bytes does not fit in the receiver, so its message arrives without it.");
                return true;
            }

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Attribute = stackalloc byte[ViewAttributeSize];
            Attribute = Attribute.Slice(0, PointerSize == 8 ? ViewAttributeSize : ViewAttributeSize32);
            Attribute.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Attribute, Carried.Secure ? SecuredViewFlag : 0);
            WinSysHelper.WritePointerField(Attribute, ViewBaseField, PointerSize, Exposed.Base);
            WinSysHelper.WritePointerField(Attribute, ViewSizeField, PointerSize, Exposed.Size);
            if (Instance.WriteMemory(AttributesPtr + AttributeOffset(Instance, Allocated, ViewAttribute), Attribute))
            {
                Valid |= ViewAttribute;
                return true;
            }

            Table.Delete(Instance, Exposed);
            Exposed = null;
            return false;
        }

        internal static bool WriteReplyAttributes(BinaryEmulator Instance, AlpcViewTable Table, in AlpcCarriedView Carried, uint MessageId, ulong AttributesPtr, out uint Valid)
        {
            Valid = 0;
            if (AttributesPtr == 0)
                return true;

            AlpcView? Exposed = null;
            if (!Carried.IsEmpty && (!Instance.WinHelper.TryReadUInt32(AttributesPtr, out uint Allocated)
                || !TryExposeView(Instance, Table, Carried, MessageId, AttributesPtr, Allocated, ref Valid, out Exposed)))
            {
                return false;
            }

            if (Instance.WinHelper.WriteUInt32(AttributesPtr + 4, Valid))
                return true;

            if (Exposed != null)
                Table.Delete(Instance, Exposed);
            return false;
        }

        internal static NTSTATUS JoinRequest(WinPort Port, ref byte[] Message, in AlpcCarriedView Carried)
        {
            if (Carried.IsEmpty)
                return NTSTATUS.STATUS_SUCCESS;

            if (SpeaksLrpc(Port) && LrpcPacket.TryJoinView(Message, HeaderSize, LrpcMessageType.Request, Carried.Data, out byte[]? Whole))
            {
                Message = Whole!;
                return NTSTATUS.STATUS_SUCCESS;
            }

            Utils.LogError($"[-] ALPC: \"{Port.Name}\", a port Brovan serves, does not take the view of 0x{Carried.Length:X} bytes a client sent.");
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }

        internal static AlpcCarriedView SplitResponse(WinPort Port, ref byte[] Reply)
        {
            return SpeaksLrpc(Port) && LrpcPacket.TrySplitView(ref Reply, HeaderSize, LrpcMessageType.Response, out byte[]? Stub)
                ? new AlpcCarriedView(Stub, Secure: true)
                : default;
        }

        private static bool SpeaksLrpc(WinPort Port) => CsrssPortHandler.QueuesAnswers(Port) || Port.Handler == UserManagerRpcPortHandler.Handle
            || Port.Handler == AudioSrvPortHandler.Handle || Port.Handler == DnsResolverPortHandler.Handle;
    }
}
