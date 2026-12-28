using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    public class WindowsSharedBuffer
    {
        private byte[] Buffer;
        private int SmallRequestRun;

        public int Length => Buffer.Length;

        public WindowsSharedBuffer()
        {
            Buffer = Array.Empty<byte>();
        }

        public Span<byte> GetSpan(ulong Size)
        {
            if (Size > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(Size));

            EnsureCapacity((int)Size);
            return Buffer.AsSpan(0, (int)Size);
        }

        public byte[] GetBuffer(ulong Size)
        {
            if (Size > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(Size));

            EnsureCapacity((int)Size);
            return Buffer;
        }

        public void Clear(ulong Size)
        {
            if (Size > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(Size));

            int Count = (int)Math.Min(Size, (ulong)Buffer.Length);
            Buffer.AsSpan(0, Count).Clear();
        }

        private void EnsureCapacity(int Size)
        {
            int Retained = MemoryBudget.SharedBufferBytes;

            if (Size <= Buffer.Length)
            {
                if (Buffer.Length > Retained && Size <= Retained && ++SmallRequestRun >= MemoryBudget.SharedBufferTrimAfter)
                {
                    Buffer = new byte[Retained];
                    SmallRequestRun = 0;
                }

                return;
            }

            SmallRequestRun = 0;

            int NewSize = Buffer.Length == 0 ? 0x1000 : Buffer.Length;
            while (NewSize < Size)
            {
                if (NewSize > int.MaxValue / 2)
                {
                    NewSize = Size;
                    break;
                }

                NewSize *= 2;
            }

            Array.Resize(ref Buffer, NewSize);
        }
    }

    internal struct HandleEntry
    {
        public IHandleObject Object;
        public AccessMask Permissions;
        public ObjectHandleFlags Flags;

        // A handle Brovan keeps for itself, as WinSysHelper.Hold opens one. It is no handle of the guest.
        public bool Held;
    }

    internal readonly record struct HeldHandle(ulong Handle, IHandleObject Object, AccessMask Access);

    /// <summary>
    /// Generic handles manager (for Processes, Files, Mutex, etc)
    /// </summary>
    internal class HandleManager
    {
        public static readonly ulong KNOWN_DLLS_DIRECTORY = 0x1111;
        public static readonly ulong KNOWN_DLLS32_DIRECTORY = 0x1112;
        public static readonly ulong RPC_CONTROL_DIRECTORY = 0x1114;
        public static readonly ulong CurrentProcess = ulong.MaxValue;
        public static readonly ulong CurrentThread = 0xFFFFFFFFFFFFFFFE;
        public const ulong CurrentProcess32 = uint.MaxValue;
        public const ulong CurrentThread32 = 0xFFFFFFFEUL;

        public static bool IsCurrentThreadPseudoHandle(ulong Handle) => Handle == CurrentThread || Handle == CurrentThread32;

        public static bool IsCurrentProcessPseudoHandle(ulong Handle) => Handle == CurrentProcess || Handle == CurrentProcess32;

        public const long CurrentProcessToken = -4;
        public const long CurrentThreadToken = -5;
        public const long CurrentThreadEffectiveToken = -6;

        public static bool IsTokenPseudoHandle(ulong Handle)
        {
            long Signed = ToSignedHandle(Handle);
            return Signed >= CurrentThreadEffectiveToken && Signed <= CurrentProcessToken;
        }

        public static long ToSignedHandle(ulong Handle) => Handle <= uint.MaxValue ? (int)(uint)Handle : (long)Handle;

        private ulong NextHandle = 0x40;
        private ulong HandleExtent = 0x400;
        private readonly Dictionary<ulong, HandleEntry> HandleTable = new();
        private int HeldCount;

        // The values that ring 0 gives out and takes back. The slot of a value says whether the guest has it. HandleTable gets
        // the entry when the host looks at such a handle.
        private readonly Dictionary<ulong, WaitableHandleObject> Stocked = new();
        private readonly Dictionary<string, List<ulong>> ObjectIdToHandles = new();
        private readonly BinaryEmulator Emulator;
        private readonly RankedLock TableLock;
        internal readonly SignalledWaitables Signalled = new();
        private KernelHandleSlots? KernelSlots;
        private readonly WinEvent SignalledWaitObject = new WinEvent { Signaled = true };
        private readonly WinEvent UnsignalledPortObject = new WinEvent();

        public HandleManager(BinaryEmulator Emulator)
        {
            this.Emulator = Emulator;
            TableLock = new RankedLock("HandleTable", RankedLock.LeafRank, Emulator);
            Emulator.AddRankedLock(TableLock);
        }

        public WinHandle AddHandle(IHandleObject obj, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return Insert(AllocateHandleValue(), obj, Permissions, Flags);
        }

        // NT gives an inherited handle the value it had in the creator. Null when the value is taken or invalid.
        public WinHandle AddHandleAt(ulong Handle, IHandleObject obj, AccessMask Permissions, ObjectHandleFlags Flags)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (Handle == 0 || (Handle & 3) != 0 || Handle > uint.MaxValue || HandleTable.ContainsKey(Handle) || Stocked.ContainsKey(Handle)
                || IsReservedHandleValue(Handle))
                return null;

            return Insert(Handle, obj, Permissions, Flags);
        }

        private WinHandle Insert(ulong handle, IHandleObject obj, AccessMask Permissions, ObjectHandleFlags Flags)
        {
            // Entering the table is the first moment a thread can wait on this object, so it is also the first
            // moment its state changes are worth reporting. The wait object of a file is made by the first wait.
            if (obj is not WinFile)
                Wire(WaitObjectOf(obj));

            WinHandle winHandle = new WinHandle
            {
                Handle = handle,
                HandleType = obj.ObjectType,
                Permissions = Permissions
            };

            HandleTable[handle] = new HandleEntry { Object = obj, Permissions = Permissions, Flags = Flags };
            RaiseExtent(handle);

            HandleIndex.Add(ObjectIdToHandles, obj.ObjectId, handle);

            return winHandle;
        }

        internal void Wire(WaitableHandleObject Waitable)
        {
            if (Waitable == null || Waitable.WakeSignal != null)
                return;

            Waitable.Signalled = Signalled;
            Waitable.Owner = Emulator;
            Volatile.Write(ref Waitable.WakeSignal, Emulator.WakeSignal);
        }

        private void RaiseExtent(ulong Handle)
        {
            if (Handle >= HandleExtent)
                HandleExtent = (Handle | 0x3FF) + 1;
        }

        // A value whose slot belongs to the stock could never be served in ring 0.
        private ulong AllocateHandleValue()
        {
            while (HandleTable.ContainsKey(NextHandle) || IsReservedHandleValue(NextHandle) || KernelSlots?.BelongsToStock(NextHandle) == true)
                NextHandle += 4;

            ulong Handle = NextHandle;
            NextHandle += 4;
            return Handle;
        }

        private static bool IsReservedHandleValue(ulong Handle)
        {
            return Handle == KNOWN_DLLS_DIRECTORY ||
                Handle == KNOWN_DLLS32_DIRECTORY ||
                Handle == RPC_CONTROL_DIRECTORY ||
                Handle == CurrentProcess ||
                Handle == CurrentThread ||
                Handle == 0;
        }

        private bool TryGetEntry(ulong Handle, out ulong Key, out HandleEntry Entry)
        {
            if (HandleTable.TryGetValue(Handle, out Entry))
            {
                Key = Handle;
                return true;
            }

            // NT ignores the low two bits of a handle (OBJ_HANDLE_TAGBITS).
            // user mode stores flags there, ntdll's loader lock and RPC among others. Handle values are allocated four apart, so masking
            // cannot alias two live handles.
            Key = Handle & ~3UL;
            return ((Key != Handle && HandleTable.ContainsKey(Key)) || Adopt(Key)) && HandleTable.TryGetValue(Key, out Entry);
        }

        // False when the guest does not have it now.
        private bool Adopt(ulong Handle)
        {
            if (Stocked.Count == 0 || !Stocked.TryGetValue(Handle, out WaitableHandleObject? Object) || !KernelSlots!.TryKeep(Handle))
                return false;

            Stocked.Remove(Handle);
            Adoptions++;
            KernelWaitCell Cell = Object.KernelCell!;
            Insert(Handle, Object, Cell.Owner.StockAccessOf(Cell), ObjectHandleFlags.None);
            return true;
        }

        internal void TryAdopt(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            Adopt(Handle);
        }

        internal void AdoptAll(List<WaitableHandleObject> Adopted)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            AdoptAllLocked(Adopted);
        }

        // Whatever looks at the whole table starts with it.
        private void AdoptAllLocked(List<WaitableHandleObject>? Adopted = null)
        {
            foreach ((ulong Handle, WaitableHandleObject Object) in Stocked)
            {
                if (Adopt(Handle))
                    Adopted?.Add(Object);
            }
        }

        internal ulong AddToStock(WaitableHandleObject Object)
        {
            const int Tries = 64;

            using RankedLock.Scope TableScope = TableLock.EnterScope();
            ulong Handle = AllocateHandleValue();
            for (int i = 0; i < Tries && !KernelSlots!.IsEmpty(Handle); i++)
                Handle = AllocateHandleValue();

            KernelSlots!.Reserve(Handle);
            Stocked.Add(Handle, Object);
            RaiseExtent(Handle);
            return Handle;
        }

        internal long Adoptions { get; private set; }

        internal long RefusedPublishes { get; private set; }

        public ObjectHandleFlags GetHandleFlags(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (TryGetEntry(Handle, out _, out HandleEntry Entry))
                return Entry.Flags;
            return ObjectHandleFlags.None;
        }

        public bool SetHandleFlags(ulong Handle, ObjectHandleFlags Flags)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (!TryGetEntry(Handle, out ulong Key, out HandleEntry Entry))
                return false;
            Entry.Flags = Flags;
            HandleTable[Key] = Entry;
            return true;
        }

        public T? GetObjectByHandle<T>(ulong Handle) where T : class, IHandleObject
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (TryGetEntry(Handle, out _, out HandleEntry Entry) && Entry.Object is T typedObj)
                return typedObj;
            return null;
        }

        // One take: the type, the granted access and the object come from the same entry.
        public T? GetObjectByHandle<T>(ulong Handle, HandleType Type, AccessMask Purpose) where T : class, IHandleObject
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (!TryGetEntry(Handle, out _, out HandleEntry Entry) || Entry.Object == null || Entry.Object.ObjectType != Type || !Grants(Entry.Permissions, Purpose))
                return null;
            return Entry.Object as T;
        }

        public IHandleObject? GetObjectByHandle(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (TryGetEntry(Handle, out _, out HandleEntry Entry) && Entry.Object is not WinUncarriedHandle)
                return Entry.Object;
            return null;
        }

        // Null for an object no wait object stands for, such as a console input file.
        internal WaitableHandleObject? WaitObjectOf(IHandleObject? Object) => Object switch
        {
            WinPort Port => (WaitableHandleObject?)DefaultWaitObject(Port),
            EmulatedThread Thread => WinEmulatedThread.GetState(Thread).EndObject,
            WinProcess Process => Process.Remote != null ? Process.Remote.EndObject : Process.EndObject,
            WaitableHandleObject Waitable => Waitable,
            WinKeyedEvent => SignalledWaitObject,
            WinFile { ConsoleKind: not ConsoleObjectKind.Input } File => ConsoleFile.Of(File)?.WaitEvent is WinEvent Input ? WiredEvent(Input) : FileWaitObject(File),
            _ => null,
        };

        private WaitableHandleObject WiredEvent(WinEvent Event)
        {
            Wire(Event);
            return Event;
        }

        private WaitableHandleObject FileWaitObject(WinFile File)
        {
            FileRequestObject Request = File.RequestObject;
            Wire(Request);
            return Request;
        }

        // NT: a wait on a port waits on its default object, which is always signalled when the port is not waitable.
        // A port that a handler serves never sends its clients a message, so a wait on it never ends.
        private IHandleObject? DefaultWaitObject(IHandleObject? Object)
        {
            if (Object is not WinPort Port)
                return null;

            if (Port.Handler != null)
                return UnsignalledPortObject;

            return (IHandleObject?)Port.WaitSemaphore ?? SignalledWaitObject;
        }

        public int CountHandlesByObjectId(string ObjectId)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return ObjectIdToHandles.TryGetValue(ObjectId, out List<ulong> Handles) ? Handles.Count : 0;
        }

        public bool HasHandleToObject(IHandleObject Object)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return HasHandleToObjectLocked(Object);
        }

        private bool HasHandleToObjectLocked(IHandleObject Object)
        {
            if (Object == null || !ObjectIdToHandles.TryGetValue(Object.ObjectId, out List<ulong> Handles))
                return false;

            for (int Index = 0; Index < Handles.Count; Index++)
            {
                if (HandleTable.TryGetValue(Handles[Index], out HandleEntry Entry) && ReferenceEquals(Entry.Object, Object))
                    return true;
            }

            return false;
        }

        // Puts New at every handle that names Old, and files those handles under the ObjectId of New.
        internal void ReplaceObject(IHandleObject Old, IHandleObject New)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (!ObjectIdToHandles.TryGetValue(Old.ObjectId, out List<ulong> Handles))
                return;

            Wire(WaitObjectOf(New));
            bool Refile = !string.Equals(Old.ObjectId, New.ObjectId, StringComparison.Ordinal);
            for (int Index = Handles.Count - 1; Index >= 0; Index--)
            {
                ulong Handle = Handles[Index];
                if (!HandleTable.TryGetValue(Handle, out HandleEntry Entry) || !ReferenceEquals(Entry.Object, Old))
                    continue;

                Entry.Object = New;
                HandleTable[Handle] = Entry;
                KernelSlots?.Clear(Handle);
                if (Refile)
                {
                    Handles.RemoveAt(Index);
                    HandleIndex.Add(ObjectIdToHandles, New.ObjectId, Handle);
                }
            }

            if (Handles.Count == 0)
                ObjectIdToHandles.Remove(Old.ObjectId);
        }

        internal KernelHandleSlots? CreateKernelSlots()
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return KernelSlots ??= KernelHandleSlots.TryCreate(Emulator);
        }

        // Before the backend frees the memory of the slots.
        internal void DropKernelSlots()
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            Stocked.Clear();
            KernelSlots = null;
        }

        // False when the handle names another object by now.
        internal bool TryPublish(ulong Handle, IHandleObject Object, int Cell, KernelHandleRights Rights, out bool Added)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            Added = false;
            if (KernelSlots == null || !TryGetEntry(Handle, out ulong Key, out HandleEntry Entry) || !ReferenceEquals(Entry.Object, Object))
                return false;

            if (KernelSlots.BelongsToStock(Key))
            {
                RefusedPublishes++;
                return false;
            }

            Added = KernelSlots.Set(Key, Cell, Rights);
            return true;
        }

        internal void Unpublish(IHandleObject Object)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (KernelSlots == null || !ObjectIdToHandles.TryGetValue(Object.ObjectId, out List<ulong>? Handles))
                return;

            foreach (ulong Handle in Handles)
            {
                if (HandleTable.TryGetValue(Handle, out HandleEntry Entry) && ReferenceEquals(Entry.Object, Object))
                    KernelSlots.Clear(Handle);
            }
        }

        public AccessMask GetPermissionsByHandle(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (TryGetEntry(Handle, out _, out HandleEntry Entry))
                return Entry.Permissions;
            return AccessMask.None;
        }

        public bool TryGetHandle(ulong Handle, out HandleEntry Entry)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return TryGetEntry(Handle, out _, out Entry);
        }

        // Every tag-bit form of a handle gives the same Key.
        public bool TryGetHandle(ulong Handle, out ulong Key, out HandleEntry Entry)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return TryGetEntry(Handle, out Key, out Entry);
        }

        // An entry that names an object here, so not the value of an inherited handle that did not cross.
        public bool TryGetLiveHandle(ulong Handle, out ulong Key, out HandleEntry Entry)
            => TryGetHandle(Handle, out Key, out Entry) && Entry.Object != null && Entry.Object is not WinUncarriedHandle;

        public bool TryRemoveHandle(ulong Handle, out HandleEntry Entry) => TryRemoveHandle(Handle, out Entry, out _);

        // LastHandle: no other handle names the same object, decided in the same take as the removal.
        public bool TryRemoveHandle(ulong Handle, out HandleEntry Entry, out bool LastHandle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            LastHandle = false;
            if (!TryGetEntry(Handle, out ulong Key, out Entry))
                return false;
            LastHandle = RemoveLocked(Key, Entry);
            return true;
        }

        internal enum Removal
        {
            Removed,
            Protected,
            Missing,
            Changed,
        }

        // NT: ObCloseHandleTableEntry refuses a protected entry before it removes it. An entry that names another object
        // than Expected is left for the caller to classify again. LastHandle is decided in the same take as the removal.
        public Removal TryRemoveHandle(ulong Handle, IHandleObject Expected, out bool LastHandle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            LastHandle = false;
            if (!TryGetEntry(Handle, out ulong Key, out HandleEntry Entry))
                return Removal.Missing;
            if (!ReferenceEquals(Entry.Object, Expected))
                return Removal.Changed;
            if ((Entry.Flags & ObjectHandleFlags.ProtectFromClose) != 0)
                return Removal.Protected;
            LastHandle = RemoveLocked(Key, Entry);
            return Removal.Removed;
        }

        private bool RemoveLocked(ulong Key, in HandleEntry Entry)
        {
            HandleTable.Remove(Key);
            KernelSlots?.Clear(Key);
            if (Entry.Held)
                HeldCount--;
            return HandleIndex.Remove(ObjectIdToHandles, HandleTable, Entry.Object, Entry.Object.ObjectId, Key);
        }

        public bool MarkHeld(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (!TryGetEntry(Handle, out ulong Key, out HandleEntry Entry) || Entry.Held)
                return false;
            Entry.Held = true;
            HandleTable[Key] = Entry;
            HeldCount++;
            return true;
        }

        internal bool IsHeld(IHandleObject Object)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (HeldCount == 0 || !ObjectIdToHandles.TryGetValue(Object.ObjectId, out List<ulong> Handles))
                return false;

            foreach (ulong Handle in Handles)
            {
                if (HandleTable.TryGetValue(Handle, out HandleEntry Entry) && Entry.Held)
                    return true;
            }

            return false;
        }

        public List<KeyValuePair<ulong, IHandleObject>> SnapshotHandles()
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            AdoptAllLocked();
            var Result = new List<KeyValuePair<ulong, IHandleObject>>(HandleTable.Count);
            foreach (var kv in HandleTable) Result.Add(new KeyValuePair<ulong, IHandleObject>(kv.Key, kv.Value.Object));
            return Result;
        }

        // NT grows a handle table by pages of 256 entries and never shrinks it.
        internal ulong Extent
        {
            get
            {
                using RankedLock.Scope TableScope = TableLock.EnterScope();
                return HandleExtent;
            }
        }

        // The guest's handles, as CopyLowestValues lists them.
        public int Count
        {
            get
            {
                using RankedLock.Scope TableScope = TableLock.EnterScope();
                AdoptAllLocked();
                return HandleTable.Count - HeldCount;
            }
        }

        // The lowest values of the guest's handles, as many as Lowest holds, in no order and in one take of the table
        // lock. Returns how many handles the guest has.
        public int CopyLowestValues(Span<uint> Lowest)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            AdoptAllLocked();
            int Kept = 0;
            foreach (KeyValuePair<ulong, HandleEntry> Pair in HandleTable)
            {
                if (!Pair.Value.Held)
                    KeepLowest(Lowest, ref Kept, (uint)Pair.Key);
            }

            return HandleTable.Count - HeldCount;
        }

        // Lowest[0..Kept) is a heap with its highest value first, so a table costs one pass and no more room than the
        // values asked for.
        internal static void KeepLowest(Span<uint> Lowest, ref int Kept, uint Value)
        {
            if (Kept < Lowest.Length)
            {
                int Slot = Kept++;
                while (Slot > 0)
                {
                    int Parent = (Slot - 1) / 2;
                    if (Lowest[Parent] >= Value)
                        break;
                    Lowest[Slot] = Lowest[Parent];
                    Slot = Parent;
                }

                Lowest[Slot] = Value;
                return;
            }

            if (Kept == 0 || Value >= Lowest[0])
                return;

            int Hole = 0;
            while (true)
            {
                int Child = Hole * 2 + 1;
                if (Child >= Kept)
                    break;
                if (Child + 1 < Kept && Lowest[Child + 1] > Lowest[Child])
                    Child++;
                if (Lowest[Child] <= Value)
                    break;
                Lowest[Hole] = Lowest[Child];
                Hole = Child;
            }

            Lowest[Hole] = Value;
        }

        public bool HandleExists(ulong Handle)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return TryGetEntry(Handle, out _, out _);
        }

        public bool HandleExists(ulong Handle, HandleType type)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            if (!TryGetEntry(Handle, out _, out HandleEntry Entry))
                return false;
            return Entry.Object != null && Entry.Object.ObjectType == type;
        }

        public bool CheckAccess(ulong Handle, AccessMask RequiredAccess)
        {
            using RankedLock.Scope TableScope = TableLock.EnterScope();
            return TryGetEntry(Handle, out _, out HandleEntry Entry) && Grants(Entry.Permissions, RequiredAccess);
        }

        public static bool Grants(AccessMask GrantedAccess, AccessMask RequiredAccess)
        {
            if (RequiredAccess == AccessMask.GiveTemp)
                return true;

            if ((GrantedAccess & AccessMask.MaximumAllowed) != 0 || (GrantedAccess & AccessMask.GenericAll) != 0)
                return true;

            return (GrantedAccess & RequiredAccess) == RequiredAccess;
        }
    }

    public sealed class KuserSharedDataManager
    {
        private const ulong PageSize = 0x1000;

        private const int OffsetTickCountLowDeprecated = 0x000;
        private const int OffsetTickCountMultiplier = 0x004;
        private const int OffsetInterruptTime = 0x008;
        private const int OffsetSystemTime = 0x014;
        private const int OffsetTimeZoneBias = 0x020;
        private const int OffsetNtSystemRoot = 0x030;
        private const int OffsetTimeZoneId = 0x240;
        private const int OffsetNtBuildNumber = 0x260;
        private const int OffsetNtProductType = 0x264;
        private const int OffsetProductTypeIsValid = 0x268;
        private const int OffsetNtMajorVersion = 0x26C;
        private const int OffsetNtMinorVersion = 0x270;
        private const int OffsetProcessorFeatures = 0x274;
        private const int OffsetSuiteMask = 0x2D0;
        private const int OffsetMitigationPolicies = 0x2D5;
        private const int OffsetCyclesPerYield = 0x2D6;
        private const int OffsetActiveConsoleId = 0x2D8;
        private const int OffsetConsoleSessionForegroundProcessId = 0x338;
        private const int OffsetUserModeGlobalLogger = 0x380;
        private const int UserModeGlobalLoggerLength = 0x20;
        private const int OffsetXStateConfiguration = 0x3D8;
        private const int OffsetQpcFrequency = 0x300;
        private const int OffsetTimeUpdateLock = 0x340;
        private const int OffsetBaselineSystemTimeQpc = 0x348;
        private const int OffsetBaselineInterruptTimeQpc = 0x350;
        private const int OffsetQpcSystemTimeIncrement = 0x358;
        private const int OffsetQpcInterruptTimeIncrement = 0x360;
        private const int OffsetQpcSystemTimeIncrementShift = 0x368;
        private const int OffsetQpcInterruptTimeIncrementShift = 0x369;
        private const int OffsetQpcBias = 0x3B8;
        private const int OffsetQpcData = 0x3C6;
        private const int OffsetSharedDataFlags = 0x2F0;

        // QpcData bit 0 lets ntdll answer QueryPerformanceCounter in user mode, bit 1 sends it through the
        // hypervisor shared page rather than a bare RDTSC. The remaining bits pick a serialising fence and
        // RDTSCP, neither of which buys anything against an emulated counter.
        private const byte QpcBypassThroughSharedPage = 0x03;
        private const int OffsetSystemCallX86 = 0x300;
        private const int OffsetSystemCallX64 = 0x308;

        private const ushort DefaultCyclesPerYield = 62;

        internal const long QpcFrequency = 10_000_000;

        // NT: ntdll takes (counts << shift) * increment >> 64 as 100 ns units, which is one unit per count here.
        private const ulong QpcTimeIncrement = 1UL << 63;
        private const byte QpcTimeIncrementShift = 1;
        private const int OffsetTickCountQuad = 0x320;
        private const int OffsetCookie = 0x330;

        private const ulong HundredNsPerDefaultTick = 156_250UL;
        private const uint TickCountMultiplier = (uint)((HundredNsPerDefaultTick << 24) / 10_000UL);

        private readonly BinaryEmulator Emulator;
        private MemoryHookCallback ReadHook;
        private bool Installed;
        private bool RefreshedOnRead;

        private long LastUpdateTimestamp;
        private ulong _timeUpdateLock;

        // The read hook runs inside the reading processor's run, so with host pointers to both pages it takes only this
        // lock and touches no backend state. The pages are secured, so their backing never moves.
        private readonly RankedLock ClockLock;
        private IntPtr KuserPage;
        private IntPtr SharedPagePointer;

        /// <summary>
        /// Guest address of the reference timestamp page ntdll reads through
        /// <c>RtlpHypervisorSharedUserVa</c>, or zero when the guest has to use the syscall.
        /// </summary>
        public ulong HypervisorSharedPage { get; private set; }

        public uint SharedDataFlags { get; private set; }

        internal const uint DbgElevationEnabled = 0x2;
        internal const uint DbgVirtEnabled = 0x4;
        internal const uint DbgInstallerDetectEnabled = 0x8;
        internal const uint DbgMultiSessionSku = 0x100;
        internal const uint DbgMultiUsersInSessionSku = 0x200;

        internal bool IsMultiSessionSku => (SharedDataFlags & DbgMultiSessionSku) != 0;

        private bool UsesSharedPage => Emulator._emulator.TimestampCounterIsEmulated || Emulator._emulator.TimestampCounterFrequency != 0;

        private static readonly ulong SharedPageMultiplier = (ulong)(((((UInt128)1) << 64)
            + BinaryEmulator.TscTicksPerQpcTick - 1) / BinaryEmulator.TscTicksPerQpcTick);

        private const int OffsetSharedPageSequence = 0x00;
        private const int OffsetSharedPageScale = 0x08;
        private const int OffsetSharedPageOffset = 0x10;

        // A skew jump moves the anchor; drift between two host clocks stays below this and would only show
        // to the guest as a backward step.
        private const long SharedPageReanchorTicks = 1000;
        private const long SharedPageBackwardTicks = 100000;

        // A host that is preempted between its reads of the two clocks would anchor the page too far ahead.
        private const long SharedPageReadTicks = 500;

        private ulong _sharedPageScale;
        private ulong _sharedPageOffset;
        private uint _sharedPageSequence;

        // The counter of a processor that has not run yet stands still, and the rates of the two clocks differ a little.
        private const long SharedPageRefreshMs = 16;
        private long _sharedPageRefreshTick;

        private ulong SharedPageScale
        {
            get
            {
                if (_sharedPageScale != 0)
                    return _sharedPageScale;

                ulong Frequency = Emulator._emulator.TimestampCounterFrequency;
                _sharedPageScale = Emulator._emulator.TimestampCounterIsEmulated || Frequency == 0
                    ? SharedPageMultiplier
                    : (ulong)((((UInt128)(ulong)QpcFrequency) << 64) / Frequency);

                // NTP slews the Linux clock against the TSC, so a page that runs a little slow is mostly corrected forward.
                if (!GeneralHelper.IsWindows && !Emulator._emulator.TimestampCounterIsEmulated)
                    _sharedPageScale -= _sharedPageScale >> 13;
                return _sharedPageScale;
            }
        }

        private void RefreshSharedPageIfDue()
        {
            if (SharedPagePointer == IntPtr.Zero || !SharedPageIsDue)
                return;

            using RankedLock.Scope ClockScope = ClockLock.EnterScope();
            if (SharedPageIsDue && TryRefreshSharedPageOffset())
                Volatile.Write(ref _sharedPageRefreshTick, Emulator.EmulatedTickCount64);
        }

        private bool SharedPageIsDue => Emulator.EmulatedTickCount64 - Volatile.Read(ref _sharedPageRefreshTick) >= SharedPageRefreshMs;

        private bool TryRefreshSharedPageOffset()
        {
            if (HypervisorSharedPage == 0 || Emulator._emulator.TimestampCounterIsEmulated)
                return true;

            ulong Before = Emulator.GetEmulatedPerformanceCounter();
            if (!Emulator._emulator.TryReadTimestampCounter(out ulong Counter) || Counter == 0)
                return false;

            ulong After = Emulator.GetEmulatedPerformanceCounter();
            if (After - Before > SharedPageReadTicks)
                return false;

            ulong Scaled = (ulong)(((UInt128)Counter * SharedPageScale) >> 64);
            ulong Offset = Before + (After - Before) / 2 - Scaled;
            long Delta = unchecked((long)(Offset - _sharedPageOffset));

            // A smaller offset steps a reader on another processor backwards, so it takes a much wider
            // miss to be worth publishing.
            if (_sharedPageSequence != 0 && Delta < SharedPageReanchorTicks && Delta > -SharedPageBackwardTicks)
                return true;

            _sharedPageOffset = Offset;
            _sharedPageSequence = _sharedPageSequence == uint.MaxValue ? 1 : _sharedPageSequence + 1;

            // The offset store lands before the sequence that publishes it.
            if (SharedPagePointer != IntPtr.Zero)
            {
                unsafe
                {
                    byte* Page = (byte*)SharedPagePointer;
                    *(ulong*)(Page + OffsetSharedPageOffset) = Offset;
                    Volatile.Write(ref *(uint*)(Page + OffsetSharedPageSequence), _sharedPageSequence);
                }
                return true;
            }

            Emulator._emulator.WriteMemory(HypervisorSharedPage + OffsetSharedPageOffset, Offset, 8);
            Emulator._emulator.WriteMemory(HypervisorSharedPage + OffsetSharedPageSequence, _sharedPageSequence, 4);
            return true;
        }

        public KuserSharedDataManager(BinaryEmulator Emulator)
        {
            this.Emulator = Emulator;
            ClockLock = new RankedLock("KuserClock", RankedLock.LeafRank, Emulator);
            Initialize();
        }

        public void Initialize()
        {
            if (Installed)
                return;

            byte[] Page = BuildInitialPage();
            SharedDataFlags = BinaryPrimitives.ReadUInt32LittleEndian(Page.AsSpan(OffsetSharedDataFlags, 4));
            LastUpdateTimestamp = 0;

            RefreshedOnRead = Emulator._emulator.MapMmio(Emulator.KUSER_SHARED_DATA, PageSize, FillTimeFields, IgnoreWrite);
            if (!Emulator.MapSecuredPage(Emulator.KUSER_SHARED_DATA, RefreshedOnRead))
                Utils.LogError($"[KUSER_MANAGER] Failed to map KUSER_SHARED_DATA: {Emulator.GetLastError()}");

            if (!RefreshedOnRead)
            {
                ReadHook = OnRead;
                RefreshedOnRead = Emulator._emulator.AddMemoryHook(Emulator.KUSER_SHARED_DATA,
                    Emulator.KUSER_SHARED_DATA + (PageSize - 1), BackendHookType.MemoryRead, ReadHook) != IntPtr.Zero;
            }

            if (!Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA, Page))
            {
                Utils.LogError($"[KUSER_MANAGER] Failed write the initial page data to KUSER_SHARED_DATA: {Emulator.GetLastError()}");
            }

            Installed = true;

            Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + (ulong)GetSystemCallOffset(), 0u, 4);
            InstallHypervisorSharedPage();
            KuserPage = Emulator.GetHostPointer(Emulator.KUSER_SHARED_DATA, PageSize);
            if (HypervisorSharedPage != 0)
            {
                SharedPagePointer = Emulator.GetHostPointer(HypervisorSharedPage, PageSize);
                if (SharedPagePointer == IntPtr.Zero)
                    KuserPage = IntPtr.Zero;
            }
            UpdateDynamicFields(true);
        }

        // Without host pointers the refresh writes through the backend, which can take its map lock, so it keeps
        // KernelLock.
        internal bool HasHostPointers => KuserPage != IntPtr.Zero;

        private void Refresh()
        {
            if (KuserPage == IntPtr.Zero)
            {
                using RankedLock.Scope KernelScope = Emulator.EnterKernelLockScope();
                UpdateDynamicFields(false);
                return;
            }

            if (Volatile.Read(ref LastUpdateTimestamp) == Emulator.EmulatedTickCount64)
                return;

            using RankedLock.Scope ClockScope = ClockLock.EnterScope();
            UpdateDynamicFields(false);
        }

        private void InstallHypervisorSharedPage()
        {
            if (!UsesSharedPage)
                return;

            ulong Address = Emulator.KUSER_SHARED_DATA + PageSize;
            if (!Emulator.MapSecuredPage(Address, false))
            {
                Utils.LogError($"[KUSER_MANAGER] Failed to map the hypervisor shared page: {Emulator.GetLastError()}");
                return;
            }

            // NT: ntdll reads the page only while the sequence is not 0, and calls NtQueryPerformanceCounter otherwise.
            _sharedPageSequence = Emulator._emulator.TimestampCounterIsEmulated ? 1u : 0u;

            byte[] Page = new byte[PageSize];
            BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(OffsetSharedPageSequence, 4), _sharedPageSequence);
            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(OffsetSharedPageScale, 8), SharedPageScale);

            if (!Emulator._emulator.WriteMemory(Address, Page))
            {
                Utils.LogError($"[KUSER_MANAGER] Failed to write the hypervisor shared page: {Emulator.GetLastError()}");
                return;
            }

            HypervisorSharedPage = Address;
        }

        private bool OnRead(BackendMemoryAccessType Type, ulong Address, uint Size, ulong Value)
        {
            Refresh();
            return true;
        }

        /// <summary>
        /// Brings the clock fields forward when no hooks/MMIO are installed.
        /// </summary>
        public void RefreshIfUnhooked()
        {
            if (RefreshedOnRead)
                RefreshSharedPageIfDue();
            else
                Refresh();
        }

        private void FillTimeFields(ulong Offset, Span<byte> Destination)
        {
            if (Offset != 0 || Destination.Length < OffsetBaselineInterruptTimeQpc + 8)
                return;

            WriteTimeFields(Destination);
            RefreshSharedPageIfDue();
        }

        private void WriteTimeFields(Span<byte> Page)
        {
            ComputeDynamicFields(out ulong SystemTime, out ulong SystemTimeCounter, out ulong InterruptTime, out ulong TickCountQuad);

            // NT: a reader of the precise times waits while the word is odd, and reads again when it changed.
            ref ulong UpdateLock = ref MemoryMarshal.AsRef<ulong>(Page.Slice(OffsetTimeUpdateLock, 8));
            Volatile.Write(ref UpdateLock, ++_timeUpdateLock);
            Interlocked.MemoryBarrier();

            WriteKsystemTimeToSpan(Page, OffsetSystemTime, SystemTime);
            WriteKsystemTimeToSpan(Page, OffsetInterruptTime, InterruptTime);
            WriteKsystemTimeToSpan(Page, OffsetTickCountQuad, TickCountQuad);
            BinaryPrimitives.WriteUInt32LittleEndian(Page.Slice(OffsetTickCountLowDeprecated, 4), (uint)TickCountQuad);
            BinaryPrimitives.WriteUInt64LittleEndian(Page.Slice(OffsetBaselineSystemTimeQpc, 8), SystemTimeCounter);
            BinaryPrimitives.WriteUInt64LittleEndian(Page.Slice(OffsetBaselineInterruptTimeQpc, 8), InterruptTime);

            Volatile.Write(ref UpdateLock, ++_timeUpdateLock);
            BinaryPrimitives.WriteInt64LittleEndian(Page.Slice(OffsetQpcFrequency, 8), QpcFrequency);
        }

        private void IgnoreWrite(ulong Offset, ReadOnlySpan<byte> Data)
        {
        }

        // Both count 100 ns units since the host started.
        internal ulong CurrentInterruptTime => Emulator.GetEmulatedPerformanceCounter();

        internal uint CurrentTickCount => (uint)((CurrentInterruptTime / HundredNsPerDefaultTick * TickCountMultiplier) >> 24);

        private void ComputeDynamicFields(out ulong SystemTime, out ulong SystemTimeCounter, out ulong InterruptTime, out ulong TickCountQuad)
        {
            SystemTime = unchecked((ulong)Emulator.GetEmulatedSystemTimeFileTimeUtc(out SystemTimeCounter));
            InterruptTime = CurrentInterruptTime;
            TickCountQuad = InterruptTime / HundredNsPerDefaultTick;
        }

        private void UpdateDynamicFields(bool Force)
        {
            long Now = Emulator.EmulatedTickCount64;
            if (!Force && Now == LastUpdateTimestamp)
                return;

            Volatile.Write(ref LastUpdateTimestamp, Now);

            if (KuserPage != IntPtr.Zero)
            {
                unsafe
                {
                    Span<byte> Page = new Span<byte>((void*)KuserPage, (int)PageSize);
                    BinaryPrimitives.WriteUInt32LittleEndian(Page.Slice(GetSystemCallOffset(), 4), 0u);
                    WriteTimeFields(Page);
                }
            }
            else
            {
                ComputeDynamicFields(out ulong SystemTime, out ulong SystemTimeCounter, out ulong InterruptTime, out ulong TickCountQuad);

                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + OffsetTimeUpdateLock, ++_timeUpdateLock, 8);
                Interlocked.MemoryBarrier();
                WriteKsystemTimeToMemory(OffsetSystemTime, SystemTime);
                WriteKsystemTimeToMemory(OffsetInterruptTime, InterruptTime);
                WriteKsystemTimeToMemory(OffsetTickCountQuad, TickCountQuad);

                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + OffsetTickCountLowDeprecated, (uint)TickCountQuad, 4);
                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + OffsetBaselineSystemTimeQpc, SystemTimeCounter, 8);
                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + OffsetBaselineInterruptTimeQpc, InterruptTime, 8);
                Interlocked.MemoryBarrier();
                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + OffsetTimeUpdateLock, ++_timeUpdateLock, 8);

                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + (ulong)GetSystemCallOffset(), 0u, 4);
                Emulator._emulator.WriteMemory(Emulator.KUSER_SHARED_DATA + (ulong)OffsetQpcFrequency, (ulong)QpcFrequency, 8);
            }
            TryRefreshSharedPageOffset();
        }

        private static void WriteKsystemTimeToSpan(Span<byte> Page, int Offset, ulong Value)
        {
            uint Low = (uint)(Value & 0xFFFFFFFF);
            uint High = (uint)(Value >> 32);

            // NT: a reader retries while High1Time differs from High2Time, so High2Time lands first and High1Time last.
            BitConverter.TryWriteBytes(Page.Slice(Offset + 8, 4), High);
            Volatile.Write(ref MemoryMarshal.AsRef<uint>(Page.Slice(Offset, 4)), Low);
            Volatile.Write(ref MemoryMarshal.AsRef<uint>(Page.Slice(Offset + 4, 4)), High);
        }

        private int GetSystemCallOffset()
        {
            return Emulator._binary.Architecture == BinaryArchitecture.x86 ? OffsetSystemCallX86 : OffsetSystemCallX64;
        }

        private byte[] BuildInitialPage()
        {
            byte[] Page = new byte[PageSize];
            if (GeneralHelper.IsWindows)
            {
                try
                {
                    IntPtr HostBase = new IntPtr(unchecked((int)Emulator.KUSER_SHARED_DATA));
                    for (int i = 0; i < Page.Length; i++)
                    {
                        Page[i] = Marshal.ReadByte(HostBase, i);
                    }
                }
                catch
                {
                }
                WriteUInt32(Page, OffsetNtBuildNumber, WindowsVersionInfo.BuildNumber);
                WriteUInt32(Page, OffsetNtProductType, WindowsVersionInfo.ProductTypeWinNt);
                Page[OffsetProductTypeIsValid] = 1;
                WriteUInt32(Page, OffsetNtMajorVersion, WindowsVersionInfo.MajorVersion);
                WriteUInt32(Page, OffsetNtMinorVersion, WindowsVersionInfo.MinorVersion);
                WriteUInt32(Page, OffsetCookie, (uint)RandomNumberGenerator.GetInt32(int.MaxValue));

                WriteUInt32(Page, OffsetQpcFrequency, unchecked((uint)QpcFrequency));
                WriteUInt32(Page, OffsetQpcFrequency + 4, unchecked((uint)(QpcFrequency >> 32)));
            }
            else
            {
                void WriteByte(int Offset, byte Value)
                {
                    if ((uint)Offset >= (uint)Page.Length)
                        return;

                    Page[Offset] = Value;
                }

                Random random = new Random();

                void WriteUInt16(int Offset, ushort Value)
                {
                    if (Offset < 0 || Offset + 2 > Page.Length)
                        return;

                    BinaryPrimitives.WriteUInt16LittleEndian(Page.AsSpan(Offset, 2), Value);
                }

                void WriteUInt32(int Offset, uint Value)
                {
                    if (Offset < 0 || Offset + 4 > Page.Length)
                        return;

                    BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(Offset, 4), Value);
                }

                void WriteInt64(int Offset, long Value)
                {
                    if (Offset < 0 || Offset + 8 > Page.Length)
                        return;

                    BinaryPrimitives.WriteInt64LittleEndian(Page.AsSpan(Offset, 8), Value);
                }

                long TimeZoneBias = NtQuerySystemInformation.CurrentTimeZoneBias(Emulator, out uint TimeZoneId);
                WriteKsystemTimeToSpan(Page, OffsetTimeZoneBias, unchecked((ulong)TimeZoneBias));
                WriteUInt32(OffsetTimeZoneId, TimeZoneId);

                if (Emulator._binary.Architecture != BinaryArchitecture.x86)
                    WriteInt64(OffsetQpcFrequency, QpcFrequency);

                // KdDebuggerEnabled
                WriteByte(0x02D4, 0x00);

                // NXSupportPolicy OptIn and SEHValidationPolicy OptIn, the defaults of a client Windows.
                WriteByte(OffsetMitigationPolicies, 0x0A);

                // SafeBootMode
                WriteByte(0x02EC, 0x00);

                // NtBuildNumber
                WriteUInt32(OffsetNtBuildNumber, WindowsVersionInfo.BuildNumber);

                // NtProductType (NtProductWinNt)
                WriteUInt32(OffsetNtProductType, WindowsVersionInfo.ProductTypeWinNt);
                WriteByte(OffsetProductTypeIsValid, 1);

                // NtMajorVersion / NtMinorVersion
                WriteUInt32(OffsetNtMajorVersion, WindowsVersionInfo.MajorVersion);
                WriteUInt32(OffsetNtMinorVersion, WindowsVersionInfo.MinorVersion);

                // SystemCall flag
                WriteUInt32(OffsetSystemCallX64, 0);

                // Cookie
                WriteUInt32(OffsetCookie, unchecked((uint)random.Next()));

                // ActiveProcessorCount
                WriteUInt32(0x03C0, unchecked((uint)Environment.ProcessorCount));

                WriteUInt16(OffsetCyclesPerYield, DefaultCyclesPerYield);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(OffsetTickCountMultiplier, 4), TickCountMultiplier);
            BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(OffsetSuiteMask, 4), WindowsVersionInfo.SuiteMask);

            // UAC is on in the guest, whatever the host has.
            uint SharedFlags = BinaryPrimitives.ReadUInt32LittleEndian(Page.AsSpan(OffsetSharedDataFlags, 4));
            BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(OffsetSharedDataFlags, 4),
                SharedFlags | DbgElevationEnabled | DbgVirtEnabled | DbgInstallerDetectEnabled);

            BinaryPrimitives.WriteUInt32LittleEndian(Page.AsSpan(OffsetActiveConsoleId, 4), WinToken.InteractiveSessionId);

            // Host ETW loggers and host process id.
            Array.Clear(Page, OffsetUserModeGlobalLogger, UserModeGlobalLoggerLength);
            Array.Clear(Page, OffsetConsoleSessionForegroundProcessId, 8);

            Page[OffsetQpcData] = UsesSharedPage ? QpcBypassThroughSharedPage : (byte)0;
            Page[OffsetQpcData + 1] = 0;

            Array.Clear(Page, OffsetQpcBias, 8);

            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(OffsetQpcSystemTimeIncrement, 8), QpcTimeIncrement);
            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(OffsetQpcInterruptTimeIncrement, 8), QpcTimeIncrement);
            Page[OffsetQpcSystemTimeIncrementShift] = QpcTimeIncrementShift;
            Page[OffsetQpcInterruptTimeIncrementShift] = QpcTimeIncrementShift;
            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(OffsetTimeUpdateLock, 8), _timeUpdateLock);

            string SystemRoot = WindowsVersionInfo.SystemRoot;
            Array.Clear(Page, OffsetNtSystemRoot, Math.Min(Page.Length - OffsetNtSystemRoot, 520));
            Span<byte> SystemRootBytes = Page.AsSpan(OffsetNtSystemRoot, Encoding.Unicode.GetByteCount(SystemRoot) + 2);
            Encoding.Unicode.GetBytes(SystemRoot.AsSpan(), SystemRootBytes);
            SystemRootBytes[SystemRootBytes.Length - 2] = 0;
            SystemRootBytes[SystemRootBytes.Length - 1] = 0;

            for (int i = 0; i < 64; i++)
                Page[OffsetProcessorFeatures + i] = 0;

            Array.Clear(Page, OffsetXStateConfiguration, Page.Length - OffsetXStateConfiguration);
            if (Emulator?._emulator?.SupportsAvx == true && Emulator.IsX64Guest)
                WriteXStateConfiguration(Page);

            Page[OffsetProcessorFeatures + 6] = 1;  // SSE
            Page[OffsetProcessorFeatures + 10] = 1; // SSE2
            Page[OffsetProcessorFeatures + 13] = 1; // SSE3
            Page[OffsetProcessorFeatures + 12] = 1; // NX
            Page[OffsetProcessorFeatures + 23] = 1; // FASTFAIL
            Page[OffsetProcessorFeatures + 28] = 1; // RDRAND
            Page[OffsetProcessorFeatures + 32] = 1; // RDTSCP
            if (Emulator?._emulator?.SupportsAvx == true)
            {
                Page[OffsetProcessorFeatures + 17] = 1; // XSAVE
                Page[OffsetProcessorFeatures + 39] = 1; // AVX
                if (System.Runtime.Intrinsics.X86.X86Base.IsSupported
                    && (System.Runtime.Intrinsics.X86.X86Base.CpuId(7, 0).Ebx & (1 << 5)) != 0)
                    Page[OffsetProcessorFeatures + 40] = 1; // AVX2
            }

            return Page;
        }

        // Component offsets count from the start of a full XSAVE image, so ntdll places YMM_Hi128
        // 64 bytes into the extended area that follows a CONTEXT.
        private static void WriteXStateConfiguration(byte[] Page)
        {
            const ulong Features = 0x7;
            const uint AreaSize = 832;
            int Base = OffsetXStateConfiguration;
            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(Base + 0x000, 8), Features);
            BinaryPrimitives.WriteUInt64LittleEndian(Page.AsSpan(Base + 0x008, 8), Features);
            WriteUInt32(Page, Base + 0x010, AreaSize);
            WriteUInt32(Page, Base + 0x014, 0);
            WriteUInt32(Page, Base + 0x018, 0);
            WriteUInt32(Page, Base + 0x01C, 160);
            WriteUInt32(Page, Base + 0x020, 160);
            WriteUInt32(Page, Base + 0x024, 256);
            WriteUInt32(Page, Base + 0x028, 576);
            WriteUInt32(Page, Base + 0x02C, 256);
            WriteUInt32(Page, Base + 0x228, AreaSize);
            WriteUInt32(Page, Base + 0x22C, 160);
            WriteUInt32(Page, Base + 0x230, 256);
            WriteUInt32(Page, Base + 0x234, 256);
            WriteUInt32(Page, Base + 0x340, AreaSize);
        }

        private static void WriteUInt32(byte[] Buffer, int Offset, uint Value)
        {
            Buffer[Offset + 0] = (byte)(Value & 0xFF);
            Buffer[Offset + 1] = (byte)((Value >> 8) & 0xFF);
            Buffer[Offset + 2] = (byte)((Value >> 16) & 0xFF);
            Buffer[Offset + 3] = (byte)((Value >> 24) & 0xFF);
        }

        private void WriteKsystemTimeToMemory(int Offset, ulong Value)
        {
            uint Low = (uint)(Value & 0xFFFFFFFF);
            uint High = (uint)(Value >> 32);

            ulong Address = Emulator.KUSER_SHARED_DATA + (ulong)Offset;
            Emulator._emulator.WriteMemory(Address + 8, High, 4);
            Emulator._emulator.WriteMemory(Address, Low, 4);

            // NT: a reader retries while High1Time differs from High2Time, so High1Time lands last.
            Interlocked.MemoryBarrier();
            Emulator._emulator.WriteMemory(Address + 4, High, 4);
        }
    }

    internal sealed class PebLdrTracker
    {
        private readonly int PointerSize;
        private readonly int PebOffsetLdr;

        private readonly int PebLdrSize;
        private readonly int PebLdrOffsetInLoadOrder;

        private const int ListEntryOffsetFlink = 0x0;

        private const int LdrEntryOffsetInLoadOrderLinks = 0x00;
        private readonly int LdrEntryOffsetDllBase;
        private readonly int LdrEntryOffsetSizeOfImage;
        private readonly int LdrEntryOffsetFullDllName;
        private readonly int LdrEntryOffsetBaseDllName;
        private readonly int LdrEntrySize;

        private readonly int UnicodeStringSize;
        private const int UnicodeStringOffsetLength = 0x0;
        private readonly int UnicodeStringOffsetBuffer;

        private const int MaxUnicodeStringBytes = 0x800; // hard cap (bytes)
        private const int MaxListEntries = 2048;

        private readonly BinaryEmulator Emulator;
        private readonly WinSysHelper WinHelper;

        private MemoryHookCallback PebLdrWriteHook;
        private MemoryHookCallback LdrDataWriteHook;
        private CodeHookCallback BlockHook;

        private bool PebHookInstalled;
        private bool BlockHookInstalled;
        private bool PollDriven;

        private readonly HashSet<ulong> HookedLdrDataBases = new HashSet<ulong>();

        private volatile bool PendingRefreshHooks;
        private volatile bool PendingSync;
        private int DelayEdges;

        private long LastPumpTicks;
        private ulong ListHead;
        private ulong LastHeadFlink;
        private ulong LastHeadBlink;

        private readonly Dictionary<ulong, ModuleInfo> LastSnapshot = new Dictionary<ulong, ModuleInfo>();
        private readonly HashSet<ulong> ReadEntries = new HashSet<ulong>();
        private bool WholeListDue = true;

        private struct ModuleInfo
        {
            public ulong DllBase;
            public uint SizeOfImage;
            public string BaseName;
            public string FullName;

            // The loader links an entry before it fills all of it.
            public readonly bool IsComplete => DllBase != 0 && SizeOfImage != 0 && !string.IsNullOrEmpty(BaseName);
        }

        internal PebLdrTracker(BinaryEmulator emulator, WinSysHelper winHelper)
        {
            Emulator = emulator;
            WinHelper = winHelper;

            PointerSize = winHelper.PointerSize;

            if (PointerSize == 8)
            {
                PebOffsetLdr = 0x18;
                PebLdrSize = 0x58;
                PebLdrOffsetInLoadOrder = 0x10;
                LdrEntryOffsetDllBase = 0x30;
                LdrEntryOffsetSizeOfImage = 0x40;
                LdrEntryOffsetFullDllName = 0x48;
                LdrEntryOffsetBaseDllName = 0x58;
                LdrEntrySize = 0x80;
                UnicodeStringSize = 0x10;
                UnicodeStringOffsetBuffer = 0x8;
                return;
            }

            PebOffsetLdr = 0x0C;
            PebLdrSize = 0x30;
            PebLdrOffsetInLoadOrder = 0x0C;
            LdrEntryOffsetDllBase = 0x18;
            LdrEntryOffsetSizeOfImage = 0x20;
            LdrEntryOffsetFullDllName = 0x24;
            LdrEntryOffsetBaseDllName = 0x2C;
            LdrEntrySize = 0x40;
            UnicodeStringSize = 0x8;
            UnicodeStringOffsetBuffer = 0x4;
        }

        internal void Install()
        {
            InstallBlockHook();
            PollDriven = !BlockHookInstalled;

            if (!PollDriven)
                InstallPebLdrPointerHook();

            NotifyImageMapped();
        }

        internal void NotifyImageMapped()
        {
            PendingRefreshHooks = true;
            PendingSync = true;
            DelayEdges = 2;
        }

        internal bool HasRead(ulong Base) => LastSnapshot.ContainsKey(Base);

        // An unload takes an entry out of the list, and the next load can get its memory and its base.
        internal void NotifyImageUnmapped(ulong Base)
        {
            if (LastSnapshot.Remove(Base, out ModuleInfo Info))
                LogUnloaded(Info);
            WholeListDue = true;
            NotifyImageMapped();
        }

        private void LogUnloaded(in ModuleInfo Info)
        {
            if ((Emulator.Settings.Flags & LogFlags.General) != 0)
                Emulator.TriggerEventMessage($"[-] Unloaded {Info.BaseName} at 0x{Info.DllBase:X}.", LogFlags.General);
        }

        internal void SyncFromSyscall()
        {
            if (!NeedsSyncFromSyscall())
                return;

            if (PollDriven)
                PollListHead();
            Drain();
        }

        // Also read without KernelLock, by a syscall that does not take it. With several workers the block hook only
        // counts its edges, and SyncFromSyscall runs the pump under KernelLock.
        internal bool NeedsSyncFromSyscall()
        {
            if (!PollDriven)
                return Emulator.RunsSeveralWorkers && (PendingSync || PendingRefreshHooks) && Volatile.Read(ref DelayEdges) == 0;
            if (PendingSync || PendingRefreshHooks)
                return true;

            ulong Head = Volatile.Read(ref ListHead);
            if (Head == 0)
                return true;

            return TryReadHeadLinks(Head, out ulong Flink, out ulong Blink)
                && (Flink != Volatile.Read(ref LastHeadFlink) || Blink != Volatile.Read(ref LastHeadBlink));
        }

        // Every load and unload touches the list head. Reading it costs less than a write watch on the page
        // it shares with the loader lock.
        private void PollListHead()
        {
            if (ListHead == 0)
            {
                ulong LdrData = SafeReadPointer(Emulator.PEB + (ulong)PebOffsetLdr);
                if (LdrData == 0 || !Emulator.IsRegionMapped(LdrData, (uint)PebLdrSize))
                    return;
                ListHead = LdrData + (ulong)PebLdrOffsetInLoadOrder;
                if (!Emulator.IsRegionMapped(ListHead, (uint)(PointerSize * 2)))
                {
                    ListHead = 0;
                    return;
                }
            }

            if (!TryReadHeadLinks(ListHead, out ulong Flink, out ulong Blink))
                return;
            if (Flink == LastHeadFlink && Blink == LastHeadBlink)
                return;

            LastHeadFlink = Flink;
            LastHeadBlink = Blink;
            PendingSync = true;
            DelayEdges = 2;
        }

        private void Drain()
        {
            if (!PendingSync && !PendingRefreshHooks)
                return;

            if (DelayEdges > 0)
            {
                DelayEdges--;
                return;
            }

            Pump();
        }

        private void InstallPebLdrPointerHook()
        {
            if (PebHookInstalled)
                return;

            ulong PebLdrPtr = Emulator.PEB + (ulong)PebOffsetLdr;

            PebLdrWriteHook = OnPebLdrPointerWrite;

            if (Emulator._emulator.AddMemoryHook(PebLdrPtr, PebLdrPtr + (ulong)PointerSize - 1, BackendHookType.MemoryWrite, PebLdrWriteHook) == IntPtr.Zero)
            {
                Utils.LogError($"[-] Failed to install PEB->Ldr MEM_WRITE hook. Error: {Emulator.GetLastError()}");
                return;
            }

            PebHookInstalled = true;
        }

        private void InstallBlockHook()
        {
            if (BlockHookInstalled)
                return;

            BlockHook = OnBlock;

            if (Emulator._emulator.AddCodeHook(1, 0, BlockHook) == IntPtr.Zero)
            {
                Utils.LogError($"[-] Failed to install BLOCK hook for LDR tracker. Error: {Emulator.GetLastError()}");
                return;
            }

            BlockHookInstalled = true;
        }

        private bool OnPebLdrPointerWrite(BackendMemoryAccessType type, ulong address, uint size, ulong value)
        {
            PendingRefreshHooks = true;
            PendingSync = true;
            DelayEdges = 2;
            return true;
        }

        private bool OnLdrDataWrite(BackendMemoryAccessType type, ulong address, uint size, ulong value)
        {
            PendingSync = true;
            DelayEdges = 2;
            return true;
        }

        private void OnBlock(ulong address, uint size)
        {
            if (!Emulator.RunsSeveralWorkers)
            {
                Drain();
                return;
            }

            int Edges = Volatile.Read(ref DelayEdges);
            if (Edges > 0 && (PendingSync || PendingRefreshHooks))
                Volatile.Write(ref DelayEdges, Edges - 1);
        }

        internal void Pump()
        {
            long Now = Stopwatch.GetTimestamp();
            long MinDelta = Stopwatch.Frequency / 2000; // ~0.5ms throttle
            if (LastPumpTicks != 0 && (Now - LastPumpTicks) < MinDelta)
                return;

            LastPumpTicks = Now;

            if (PendingRefreshHooks)
            {
                PendingRefreshHooks = false;
                if (!PollDriven)
                    RefreshLdrHooks();
            }

            if (!PendingSync)
                return;

            // A list write on another processor during the snapshot sets the flag again.
            PendingSync = false;
            if (!TrySnapshotAndApply())
            {
                PendingSync = true;
                DelayEdges = 2;
            }
        }

        private void RefreshLdrHooks()
        {
            ulong LdrData = SafeReadPointer(Emulator.PEB + (ulong)PebOffsetLdr);

            if (LdrData == 0 || !Emulator.IsRegionMapped(LdrData, (uint)PebLdrSize))
            {
                PendingRefreshHooks = true;
                return;
            }

            if (HookedLdrDataBases.Contains(LdrData))
                return;

            ulong Begin = LdrData;
            ulong End = LdrData + (ulong)PebLdrSize - 1;

            LdrDataWriteHook = OnLdrDataWrite;

            if (Emulator._emulator.AddMemoryHook(Begin, End, BackendHookType.MemoryWrite, LdrDataWriteHook) == IntPtr.Zero)
            {
                Utils.LogError($"[-] Failed to install PEB_LDR_DATA MEM_WRITE hook. Error: {Emulator.GetLastError()}");
                return;
            }

            HookedLdrDataBases.Add(LdrData);
        }

        // The loader adds a module at the tail, so a load is read from there back to an entry that was read before.
        private bool TryApplyNewModules()
        {
            ulong LdrData = SafeReadPointer(Emulator.PEB + (ulong)PebOffsetLdr);
            ulong Head = LdrData + (ulong)PebLdrOffsetInLoadOrder;
            if (WholeListDue || LdrData == 0 || !Emulator.IsRegionMapped(Head, (uint)(PointerSize * 2)))
                return false;

            List<(ulong Entry, ModuleInfo Info)> Added = new List<(ulong Entry, ModuleInfo Info)>();
            ulong Cursor = SafeReadPointer(Head + (ulong)PointerSize);
            while (!ReadEntries.Contains(Cursor))
            {
                if (Cursor == Head || Cursor == 0 || Added.Count == MaxListEntries || !TryReadEntry(Cursor, out ModuleInfo Info) || !Info.IsComplete)
                    return false;

                Added.Add((Cursor, Info));
                Cursor = SafeReadPointer(Cursor + (ulong)PointerSize);
            }

            for (int Index = Added.Count - 1; Index >= 0; Index--)
            {
                (ulong Entry, ModuleInfo Info) = Added[Index];
                ReadEntries.Add(Entry);
                LastSnapshot[Info.DllBase] = Info;
                ApplyLoaded(Info);
            }

            return true;
        }

        private bool TrySnapshotAndApply()
        {
            if (TryApplyNewModules())
                return true;

            if (!TryReadSnapshot(out var Snapshot))
                return false;

            foreach (var kv in Snapshot)
            {
                if (!LastSnapshot.ContainsKey(kv.Key))
                    ApplyLoaded(kv.Value);
            }

            foreach (var kv in LastSnapshot)
            {
                if (Snapshot.ContainsKey(kv.Key))
                    continue;

                var info = kv.Value;
                LogUnloaded(info);

                var existing = WinHelper.WinModules.FirstOrDefault(m => m != null && m.MappedBase == info.DllBase);
                if (existing != null)
                    existing.Initialized = false;
            }

            LastSnapshot.Clear();
            foreach (var kv in Snapshot)
                LastSnapshot[kv.Key] = kv.Value;

            return true;
        }

        private void ApplyLoaded(ModuleInfo info)
        {
            if ((Emulator.Settings.Flags & LogFlags.General) != 0)
                Emulator.TriggerEventMessage($"[+] Loaded {info.BaseName} at 0x{info.DllBase:X}.", LogFlags.General);

            var existing = WinHelper.WinModules.FirstOrDefault(m => m != null && m.MappedBase == info.DllBase);
            if (existing == null)
            {
                WinImageView? MappedView = WinHelper.FindMappedImageViewByAddress(info.DllBase);
                if (MappedView != null && MappedView.Base == info.DllBase)
                    existing = MappedView.Module;
            }

            if (existing == null)
            {
                existing = new WinModule
                {
                    Architecture = Emulator._binary.Architecture,
                    MappedBase = info.DllBase,
                    SizeOfImage = info.SizeOfImage,
                    Name = info.BaseName,
                    Path = string.IsNullOrEmpty(info.FullName) ? null : info.FullName,
                    Initialized = true
                };
            }
            else
            {
                existing.SizeOfImage = info.SizeOfImage;
                existing.Name = info.BaseName;
                if (!string.IsNullOrEmpty(info.FullName))
                    existing.Path = info.FullName;
                existing.Initialized = true;
            }

            existing.IsSectionView = false;
            existing.CanonicalImagePath = WinHelper.CanonicalizeImagePath(!string.IsNullOrEmpty(existing.Path) ? existing.Path : existing.Name);
            if (existing.ImageSectionId == 0 && !string.IsNullOrEmpty(existing.CanonicalImagePath))
                WinHelper.AttachImageSectionIdentity(existing, existing.CanonicalImagePath);

            if (!WinHelper.WinModules.Any(m => m != null && m.MappedBase == existing.MappedBase))
                WinHelper.WinModules.Add(existing);
        }

        private bool TryReadSnapshot(out Dictionary<ulong, ModuleInfo> Snapshot)
        {
            Snapshot = new Dictionary<ulong, ModuleInfo>();

            ulong LdrData = SafeReadPointer(Emulator.PEB + (ulong)PebOffsetLdr);
            if (LdrData == 0)
                return false;

            ulong Head = LdrData + (ulong)PebLdrOffsetInLoadOrder;
            if (!Emulator.IsRegionMapped(Head, (uint)(PointerSize * 2)))
                return false;

            ulong Cursor = SafeReadPointer(Head + (ulong)ListEntryOffsetFlink);
            if (Cursor == 0)
                return false;

            ReadEntries.Clear();
            WholeListDue = false;
            int Guard = 0;
            while (Cursor != Head && Cursor != 0 && Guard++ < MaxListEntries)
            {
                if (!TryReadEntry(Cursor, out ModuleInfo Info))
                {
                    WholeListDue = true;
                    return false;
                }

                if (Info.IsComplete)
                {
                    Snapshot[Info.DllBase] = Info;
                    ReadEntries.Add(Cursor);
                }
                else
                {
                    WholeListDue = true;
                }

                Cursor = SafeReadPointer(Cursor + (ulong)ListEntryOffsetFlink);
            }

            return true;
        }

        private bool TryReadEntry(ulong Links, out ModuleInfo Info)
        {
            Info = default;
            ulong Entry = Links - (ulong)LdrEntryOffsetInLoadOrderLinks;
            if (!Emulator.IsRegionMapped(Entry, (uint)LdrEntrySize) || !TryReadUnicodeString(Entry + (ulong)LdrEntryOffsetBaseDllName, out string BaseName))
                return false;

            TryReadUnicodeString(Entry + (ulong)LdrEntryOffsetFullDllName, out string FullName);
            Info = new ModuleInfo
            {
                DllBase = SafeReadPointer(Entry + (ulong)LdrEntryOffsetDllBase),
                SizeOfImage = SafeReadUInt(Entry + (ulong)LdrEntryOffsetSizeOfImage),
                BaseName = BaseName.TrimEnd('\0'),
                FullName = FullName?.TrimEnd('\0')
            };
            return true;
        }

        private bool TryReadUnicodeString(ulong unicodeStringAddress, out string Value)
        {
            Value = null;

            try
            {
                if (!Emulator.IsRegionMapped(unicodeStringAddress, (uint)UnicodeStringSize))
                    return false;

                ushort Length = Emulator._emulator.ReadMemoryUShort(unicodeStringAddress + (ulong)UnicodeStringOffsetLength);
                ulong Buffer = SafeReadPointer(unicodeStringAddress + (ulong)UnicodeStringOffsetBuffer);

                if (Length == 0 || Buffer == 0)
                {
                    Value = string.Empty;
                    return true;
                }

                if ((Length & 1) != 0)
                    return false;

                if (Length > MaxUnicodeStringBytes)
                    return false;

                if (!Emulator.IsRegionMapped(Buffer, Length))
                    return false;

                byte[] Data = Emulator.ReadMemory(Buffer, Length);
                Value = Encoding.Unicode.GetString(Data);
                return true;
            }
            catch
            {
                return false;
            }
        }

        // PEB_LDR_DATA stays mapped for the life of the process, so the range check made when the head was
        // resolved still holds.
        private bool TryReadHeadLinks(ulong Head, out ulong Flink, out ulong Blink)
        {
            Flink = 0;
            Blink = 0;

            Span<byte> Links = stackalloc byte[16];
            try
            {
                Emulator.ReadMemory(Head, Links.Slice(0, PointerSize * 2));
            }
            catch
            {
                return false;
            }

            if (PointerSize == 8)
            {
                Flink = BitConverter.ToUInt64(Links.Slice(0, 8));
                Blink = BitConverter.ToUInt64(Links.Slice(8, 8));
                return true;
            }

            Flink = BitConverter.ToUInt32(Links.Slice(0, 4));
            Blink = BitConverter.ToUInt32(Links.Slice(4, 4));
            return true;
        }

        private ulong SafeReadPointer(ulong address)
        {
            try
            {
                if (address == 0 || !Emulator.IsRegionMapped(address, (uint)PointerSize))
                    return 0;
                return PointerSize == 8 ? Emulator.ReadMemoryULong(address) : Emulator.ReadMemoryUInt(address);
            }
            catch
            {
                return 0;
            }
        }

        private uint SafeReadUInt(ulong address)
        {
            try
            {
                if (address == 0 || !Emulator.IsRegionMapped(address, 4))
                    return 0;
                return Emulator.ReadMemoryUInt(address);
            }
            catch
            {
                return 0;
            }
        }
    }

    internal static class Win32kMessageOnlyParent
    {
        public const ulong HwndMessage = 0xFFFFFFFFFFFFFFFDUL;
        private const ulong HwndMessage32 = 0xFFFFFFFDUL;

        public static bool IsHwndMessage(ulong Hwnd) => Hwnd == HwndMessage || Hwnd == HwndMessage32;

        public static WinWindow Ensure(BinaryEmulator Instance)
        {
            if (Instance == null)
                return null;

            if (Instance.WinHelper.GetWindow(HwndMessage) is WinWindow Existing)
                return Existing;

            WinWindow Window = new WinWindow
            {
                Hwnd = HwndMessage,
                ClassName = "#HWND_MESSAGE_PARENT",
                DpiContext = Win32k.Win32kDpi.ContextPerMonitor,
                Title = string.Empty,
                Visible = false,
                Destroyed = false,
                Minimized = false,
                Maximized = false,
                Style = 0,
                ExStyle = 0,
                X = 0,
                Y = 0,
                Width = 0,
                Height = 0,
                OwnerThreadId = 0,
                ParentHwnd = 0,
                OwnerHwnd = 0,
                InstanceHandle = 0,
                MenuHandle = 0,
                CreateParam = 0,
                UserData = 0,
                ClientWindowAddress = 0,
                ClientClassAddress = 0,
                ClientTextAddress = 0,
                ClientTextBytes = 0,
                WndProc = 0,
                Dirty = false,
            };

            Instance.WinHelper.WinWindows[HwndMessage] = Window;
            Window.CountPaintCandidateIn(Instance.WinHelper.PaintCandidates);
            return Window;
        }
    }

    internal static class HandleIndex
    {
        public static void Add(Dictionary<string, List<ulong>> Index, string ObjectId, ulong Handle)
        {
            ref List<ulong> Handles = ref CollectionsMarshal.GetValueRefOrAddDefault(Index, ObjectId, out _);
            Handles ??= new List<ulong>();
            Handles.Add(Handle);
        }

        // True when no handle left in Table names Object.
        public static bool Remove(Dictionary<string, List<ulong>> Index, Dictionary<ulong, HandleEntry> Table, IHandleObject Object, string ObjectId, ulong Key)
        {
            if (!Index.TryGetValue(ObjectId, out List<ulong> Handles))
                return true;

            Handles.Remove(Key);
            if (Handles.Count == 0)
            {
                Index.Remove(ObjectId);
                return true;
            }

            for (int i = 0; i < Handles.Count; i++)
            {
                if (Table.TryGetValue(Handles[i], out HandleEntry Entry) && ReferenceEquals(Entry.Object, Object))
                    return false;
            }

            return true;
        }
    }

    internal static class ModuleExports
    {
        public static void Fill(BinaryFunction[] Table, Dictionary<ulong, string> Exports, Dictionary<string, ulong> ExportsByName)
        {
            ReadOnlySpan<BinaryFunction> Functions = Table.AsSpan(0, Table.Length);
            int Named = 0;
            foreach (ref readonly BinaryFunction Export in Functions)
            {
                if (!string.IsNullOrEmpty(Export.FunctionName))
                    Named++;
            }

            Exports.EnsureCapacity(Exports.Count + Functions.Length);
            ExportsByName.EnsureCapacity(ExportsByName.Count + Named);

            foreach (ref readonly BinaryFunction Export in Functions)
            {
                Exports.TryAdd(Export.Address, Export.FunctionName);

                if (!string.IsNullOrEmpty(Export.FunctionName))
                    ExportsByName[Export.FunctionName] = Export.Address;
            }
        }
    }
}
