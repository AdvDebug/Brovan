using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateSymbolicLinkObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong LinkHandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Instance.WinHelper.GetArg(1);

            if (!Instance.IsMemoryRangeMapped(LinkHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = ReadTarget(Instance, Instance.WinHelper.GetArg(3), out SharedLink Target);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = Instance.WinHelper.ReadCreateObjectName(Instance.WinHelper.GetArg(2), out string Name, out uint Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinSymbolicLink Link, out Status, TypeIgnoresCase: true))
                return Status;

            if (!WinSysHelper.TryGrantObjectAccess(DesiredAccess, WinSysHelper.ObjectAccessKind.SymbolicLink, AccessMask.SymbolicLinkAllAccess, out AccessMask Granted))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Link == null && Name != null)
            {
                if (!SharedObjectClient.Covers(Instance, Name))
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                if (!Target.IsValid)
                {
                    Utils.LogError($"[Issues] The symbolic link {Name} has a target of more than {SharedLink.MaxChars} characters, which Brovan does not keep. It is refused.");
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }

                SharedDisposition Disposition = (Attributes & WinSysHelper.OBJ_OPENIF) != 0 ? SharedDisposition.OpenIf : SharedDisposition.Create;
                return SharedObjectClient.CreateOrOpen(Instance, SharedObjectKind.SymbolicLink, Name, Attributes, Disposition, new SharedCreation(Link: Target), Granted,
                    LinkHandlePtr);
            }

            Link ??= new WinSymbolicLink { FullName = Instance.WinHelper.GenerateAnonymousObjectName("SymbolicLink_"), Target = Target.Target, TargetTail = Target.Tail };
            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Link, Granted, WinSysHelper.NewHandleFlagsOf(Attributes));
            return Instance.WinHelper.PublishNewHandle(LinkHandlePtr, Handle.Handle);
        }

        // NT keeps the whole buffer, and a query gives it back.
        private static NTSTATUS ReadTarget(BinaryEmulator Instance, ulong Address, out SharedLink Target)
        {
            Target = default;
            bool Wide = Instance.WinHelper.PointerSize == 8;
            Span<byte> Raw = stackalloc byte[16];
            if (!Instance.ReadMemory(Address, Raw.Slice(0, Wide ? 16 : 8)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Raw);
            int MaximumLength = BinaryPrimitives.ReadUInt16LittleEndian(Raw.Slice(2)) & ~1;
            ulong Buffer = Wide ? BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(4));
            if (MaximumLength == 0 || (Length & 1) != 0 || Length > MaximumLength)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Text = Instance.WinHelper.Shared.GetSpan((uint)MaximumLength).Slice(0, MaximumLength);
            if (!Instance.ReadMemory(Buffer, Text))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            string Kept = new string(MemoryMarshal.Cast<byte, char>(Text));
            Target = new SharedLink(Kept.Substring(0, Length / 2), Kept.Substring(Length / 2));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
