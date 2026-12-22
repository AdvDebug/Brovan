using System.Runtime.CompilerServices;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The security descriptor an object keeps, self-relative, with the generic rights mapped to its type's rights.
    // An entry lives as long as its object. The table is touched only under KernelLock.
    internal sealed class ObjectSecurity
    {
        // Half of what one mailbox lane carries, so a record that is pushed with a descriptor has the other half for
        // the rest of its entry.
        internal const int MaxDescriptorBytes = GuestSessionMailbox.MaxPayloadBytes / 2;

        // The longest default DACL a token may hold: one that a descriptor still has room for beside the header and the
        // longest owner and group. The token form takes more in a field.
        internal const int MaxDefaultDaclBytes = MaxDescriptorBytes - NtAccessCheck.SelfRelativeHeaderSize - 2 * NtQueryInformationToken.MaxSidLength;

        private const uint RefusedByDuplicate = 0x0CE00000;
        private const uint AccessSystemSecurity = 0x01000000;

        private readonly ConditionalWeakTable<IHandleObject, byte[]> Kept = new ConditionalWeakTable<IHandleObject, byte[]>();

        // NT captures the descriptor of a create before it does anything else, so a create calls this first, fails with
        // Status on false, and gives the result to Keep for the object it makes. A NULL pointer captures nothing.
        internal static bool TryCapture(BinaryEmulator Instance, HandleType Type, ulong DescriptorPtr, out byte[]? Descriptor, out NTSTATUS Status)
        {
            Descriptor = null;
            Status = NTSTATUS.STATUS_SUCCESS;
            if (DescriptorPtr == 0)
                return true;

            Status = NtAccessCheck.CaptureDescriptor(Instance, DescriptorPtr, out NtAccessCheck.Descriptor Captured);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return false;

            WinToken Token = NtQueryInformationToken.EffectiveToken(Instance);
            if (Token == null || NtQuerySecurityObject.GenericMappingOf(Type) is not { } Mapping)
            {
                Status = NTSTATUS.STATUS_NOT_SUPPORTED;
                return false;
            }

            Status = Compose(Captured, Token, Mapping, out byte[] Composed);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return false;

            Descriptor = Composed;
            return true;
        }

        internal static void Keep(WinSysHelper Helper, IHandleObject Object, byte[]? Descriptor)
        {
            if (Descriptor != null)
                Helper.ObjectSecurity.Kept.AddOrUpdate(Object, Descriptor);
        }

        internal static byte[]? Find(BinaryEmulator Instance, IHandleObject Object)
            => Instance.WinHelper.ObjectSecurity.Kept.TryGetValue(Object, out byte[] Descriptor) ? Descriptor : null;

        // What a duplicate reads of its object's type. NT: the security method of a file and of a key is the type's own.
        internal readonly record struct TypeRights(GENERIC_MAPPING Mapping, uint ValidAccess, bool OwnSecurityMethod);

        internal static TypeRights? TypeRightsOf(IHandleObject Object)
        {
            if (Object is WinSymbolicLink)
                return new TypeRights(WinSysHelper.SymbolicLinkGenericMapping, NtQuerySecurityObject.SymbolicLinkValidAccessMask, false);

            return TypeRightsOf(Object.ObjectType);
        }

        internal static TypeRights? TypeRightsOf(HandleType Type)
        {
            if (NtQuerySecurityObject.GenericMappingOf(Type) is not { } Mapping || NtQuerySecurityObject.ValidAccessMaskOf(Type) is not { } ValidAccess)
                return null;

            return new TypeRights(Mapping, ValidAccess, Type is HandleType.FileHandle or HandleType.RegistryKeyHandle);
        }

        /// <param name="Caller">The token to check, or null for the one the current thread acts with.</param>
        internal static NTSTATUS CheckDuplicate(BinaryEmulator Instance, IHandleObject Object, DuplicateFlags Flags, AccessMask Held, uint Asked, WinToken? Caller,
            out AccessMask Target)
        {
            byte[]? Descriptor = Find(Instance, Object);
            WinToken Token = Caller ?? (Descriptor != null ? NtQueryInformationToken.EffectiveToken(Instance) : null);
            return CheckDuplicate(Flags, Held, Asked, TypeRightsOf(Object), Descriptor, Token, out Target);
        }

        // NT refuses these before it looks at the source handle, so it does not close the source either.
        internal static bool RefusesDuplicate(DuplicateFlags Flags, uint Asked)
            => (Flags & DuplicateFlags.DUPLICATE_SAME_ACCESS) == 0 && (Asked & RefusedByDuplicate) != 0;

        // NT (ObDuplicateObject): a duplicate that names its access is refused for a bit of 0x0CE00000. Its access is mapped
        // and cut to the type's valid rights and ACCESS_SYSTEM_SECURITY. When the source lacks a bit of that, a type with
        // its own security method refuses, and any other type checks the whole access against the object's descriptor.
        // An object that keeps no descriptor grants it, and a type with no row only loses MAXIMUM_ALLOWED.
        internal static NTSTATUS CheckDuplicate(DuplicateFlags Flags, AccessMask Held, uint Asked, TypeRights? Type, ReadOnlySpan<byte> Descriptor, WinToken Token,
            out AccessMask Target)
        {
            Target = Held;
            if ((Flags & DuplicateFlags.DUPLICATE_SAME_ACCESS) != 0)
                return NTSTATUS.STATUS_SUCCESS;

            Target = AccessMask.None;
            if (RefusesDuplicate(Flags, Asked))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Type is not { } Rights)
            {
                Target = (AccessMask)Asked & ~AccessMask.MaximumAllowed;
                return NTSTATUS.STATUS_SUCCESS;
            }

            uint Cut = NtAccessCheck.ApplyGenericMapping(Asked, Rights.Mapping) & (Rights.ValidAccess | AccessSystemSecurity);
            uint HeldRights = NtAccessCheck.ApplyGenericMapping((uint)(Held & ~AccessMask.MaximumAllowed), Rights.Mapping);
            // A handle that holds MAXIMUM_ALLOWED grants every right of its type (HandleManager.Grants).
            if ((Held & AccessMask.MaximumAllowed) != 0)
                HeldRights |= Rights.ValidAccess;

            Target = (AccessMask)Cut;
            if ((Cut & ~HeldRights) == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (Rights.OwnSecurityMethod)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Descriptor.IsEmpty)
                return NTSTATUS.STATUS_SUCCESS;

            return Token == null
                ? NTSTATUS.STATUS_ACCESS_DENIED
                : NtAccessCheck.CheckHost(Descriptor, Token, ReadOnlySpan<byte>.Empty, Cut, Rights.Mapping, out _);
        }

        // NT: an open by name checks the access it asks against the descriptor of the object, with the mapping of its type.
        // An object that keeps no descriptor grants what was asked.
        internal static NTSTATUS CheckOpen(WinToken? Token, HandleType Type, ReadOnlySpan<byte> Descriptor, ref AccessMask Access)
        {
            if (Descriptor.IsEmpty || NtQuerySecurityObject.GenericMappingOf(Type) is not { } Mapping)
                return NTSTATUS.STATUS_SUCCESS;

            if (Token == null)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            NTSTATUS Status = NtAccessCheck.CheckHost(Descriptor, Token, ReadOnlySpan<byte>.Empty, NtAccessCheck.ApplyGenericMapping((uint)Access, Mapping), Mapping,
                out uint Granted);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Access = (AccessMask)Granted;

            return Status;
        }

        // The checks of a descriptor that arrives in a record from another process, after the reader bounded its length.
        internal static bool IsKeepable(ReadOnlySpan<byte> Descriptor)
        {
            return NtAccessCheck.TryParseSelfRelative(Descriptor, out NtAccessCheck.Descriptor Parts)
                && !Parts.Owner.IsEmpty && !Parts.Group.IsEmpty && Parts.Sacl.IsEmpty;
        }

        // NT gives a new object the owner and the primary group of the creator's token when its descriptor names none, and
        // the token's default DACL when it has no DACL part (SeAssignSecurity). A token with no default DACL leaves the
        // object with no DACL part. The SACL is not kept.
        internal static NTSTATUS Compose(in NtAccessCheck.Descriptor Captured, WinToken Token, in GENERIC_MAPPING Mapping, out byte[] Descriptor)
        {
            Descriptor = Array.Empty<byte>();
            ReadOnlySpan<byte> Owner = Captured.Owner.IsEmpty ? NtQueryInformationToken.OwnerOf(Token) : Captured.Owner;
            ReadOnlySpan<byte> Group = Captured.Group.IsEmpty ? NtQueryInformationToken.PrimaryGroupOf(Token) : Captured.Group;
            byte[] Default = Captured.DaclPresent ? null : NtQuerySecurityObject.DaclOf(Token, Mapping);
            ReadOnlySpan<byte> Dacl = Captured.DaclPresent ? Captured.Dacl : Default;
            ushort Control = Captured.DaclPresent || Default != null ? NtAccessCheck.SeDaclPresent : (ushort)0;

            int OwnerOffset = NtAccessCheck.SelfRelativeHeaderSize;
            int GroupOffset = OwnerOffset + Owner.Length;
            int DaclOffset = GroupOffset + Group.Length;
            int Length = DaclOffset + Dacl.Length;
            if (Length > MaxDescriptorBytes)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            byte[] Buffer = new byte[Length];
            NtAccessCheck.WriteSelfRelativeHeader(Buffer, Control, OwnerOffset, GroupOffset, Dacl.IsEmpty ? 0 : DaclOffset);
            Owner.CopyTo(Buffer.AsSpan(OwnerOffset));
            Group.CopyTo(Buffer.AsSpan(GroupOffset));
            Dacl.CopyTo(Buffer.AsSpan(DaclOffset));
            if (!NtAccessCheck.MapGenericRights(Buffer, Mapping))
                return NTSTATUS.STATUS_INVALID_SECURITY_DESCR;

            Descriptor = Buffer;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
