namespace Brovan.Core.Emulation
{
    internal enum GuestAccess
    {
        Read,
        Write,
        Fetch,
    }

    internal static class GuestPageEntries
    {
        public const ulong Present = 1UL << 0;
        public const ulong Writable = 1UL << 1;
        public const ulong User = 1UL << 2;
        public const ulong Accessed = 1UL << 5;
        public const ulong Dirty = 1UL << 6;
        public const ulong LargePage = 1UL << 7;
        // A software bit, set on a not-present PDE that still names its page table.
        public const ulong Withheld = 1UL << 9;
        public const ulong NoExecute = 1UL << 63;
        public const ulong AddressMask = 0x000FFFFFFFFFF000UL;
        public const ulong TableFlags = Present | Writable | User;

        public const ulong FaultPresent = 1UL << 0;
        public const ulong FaultWrite = 1UL << 1;
        public const ulong FaultFetch = 1UL << 4;

        public static ulong Leaf(ulong address, ulong physicalPage, bool present, bool writable, bool executable)
        {
            if (!present)
                return 0;

            ulong entry = physicalPage | Present;
            if (writable)
                entry |= Writable;

            if (address < InternalPages.AddressBase)
                entry |= User;
            if (!executable)
                entry |= NoExecute;

            return entry;
        }

        // A processor may still cache the old entry, so the caller flushes every processor before it returns.
        public static bool RemovesAccess(ulong oldEntry, ulong newEntry)
            => (oldEntry & ~newEntry & (Present | Writable)) != 0 || (newEntry & ~oldEntry & NoExecute) != 0;

        // The leaf cannot express execute-only or write-only, so any permission reads.
        public static bool Allows(bool readable, bool writable, bool executable, GuestAccess access)
            => access switch
            {
                GuestAccess.Write => writable,
                GuestAccess.Fetch => executable,
                _ => readable || writable || executable,
            };

        // A present read fault would fault again, so only a not-present, write or fetch fault can be stale.
        public static bool IsStaleFault(ulong errorCode, bool readable, bool writable, bool executable)
        {
            GuestAccess access = (errorCode & FaultWrite) != 0 ? GuestAccess.Write
                : (errorCode & FaultFetch) != 0 ? GuestAccess.Fetch : GuestAccess.Read;
            if ((errorCode & FaultPresent) != 0 && access == GuestAccess.Read)
                return false;

            return Allows(readable, writable, executable, access);
        }
    }
}
