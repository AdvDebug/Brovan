using System;
using System.Collections.Generic;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // NT: CScmRot in rpcss. ole32 keeps the pointers of its own process, and rpcss the table that all processes see.
    internal static class RunningObjectTable
    {
        internal static readonly Guid Interface = new Guid("b9e79e60-3d52-11ce-aaa1-00006901293f");

        // Opnums from this build's combase IROT format strings.
        private const uint ProcRegister = 0;
        private const uint ProcRevoke = 1;
        private const uint ProcIsRunning = 2;
        private const uint ProcGetObject = 3;
        private const uint ProcNoteChangeTime = 4;
        private const uint ProcGetTimeOfLastChange = 5;
        private const uint ProcEnumRunning = 6;

        // The bounds of _MnkEqBuf and tagInterfaceData in the same format strings.
        private const uint MaxComparisonBytes = 0x80000;
        private const uint MaxInterfaceBytes = 1024;

        private const uint RegisterAllowAnyClient = 2;
        private const uint AppIdRotFlagsAllowAnyClient = 1;
        private const uint HighIntegrityRid = 0x3000;
        private const uint BucketCount = 251;
        private const uint TableId = 1;

        private const uint SFalse = 1;
        private const uint MkSMonikerAlreadyRegistered = 0x000401E7;
        private const uint MkEUnavailable = 0x800401E3;
        private const uint EInvalidArg = 0x80070057;
        private const uint EAccessDenied = 0x80070005;

        internal sealed record Principal(string Desktop, byte[] UserSid, uint IntegrityRid, bool Elevated, byte[] ContainerSid);

        // Id rises with each registration of the session, so it also orders the entries.
        internal sealed record Entry(ulong Id, ulong ChangeTime, uint ProcessId, bool AnyClient, Principal Owner, byte[] Comparison, byte[] Object, byte[] Name)
        {
            internal uint Bucket { get; } = BucketOf(Comparison);

            internal int Bytes => Comparison.Length + Object.Length + Name.Length;
        }

        private static readonly Dictionary<ulong, Entry> Own = new Dictionary<ulong, Entry>();
        private static long OwnBytes;

        private const string HintTableName = @"\BaseNamedObjects\RotHintTable";
        private const ulong HintTableBytes = 0x1000;
        private const uint PageReadOnly = 0x02;
        private const uint SecCommit = 0x08000000;

        internal static bool IsHintTable(string FullName) => string.Equals(FullName, HintTableName, StringComparison.OrdinalIgnoreCase);

        // ole32 asks rpcss about a moniker only when the byte of its bucket is set. rpcss sets one at a registration, and here all are
        // set, so an object of another process needs no write to this one.
        internal static unsafe WinSection OpenHintTable(BinaryEmulator Instance)
        {
            IntPtr Storage = Instance._emulator.AllocateSharedStorage(HintTableBytes);
            if (Storage == IntPtr.Zero)
                return null;

            new Span<byte>((void*)Storage, (int)BucketCount).Fill(1);
            return Instance.WinHelper.CreateUnopenedSection(HintTableName, HintTableBytes, PageReadOnly, SecCommit, null, 0, Storage, null, null);
        }

        internal static byte[] Handle(uint ProcNumber, ReadOnlySpan<byte> Stub, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Stub);
            if (!Reader.TryReadContextHandle(out _))
                return null;

            switch (ProcNumber)
            {
                case ProcRegister:
                    return Register(ref Reader, Instance);

                case ProcRevoke:
                    return Revoke(ref Reader);

                case ProcNoteChangeTime:
                    return NoteChangeTime(ref Reader);
            }

            if (ProcNumber > ProcEnumRunning || !Reader.TryReadUniqueWideString(out string Desktop))
                return null;

            Principal Caller = DescribeCaller(Instance, Desktop);
            switch (ProcNumber)
            {
                case ProcIsRunning:
                    return IsRunning(ref Reader, Caller);

                case ProcGetObject:
                    return GetObject(ref Reader, Caller);

                case ProcGetTimeOfLastChange:
                    return GetTimeOfLastChange(ref Reader, Caller);

                default:
                    return EnumRunning(ref Reader, Caller);
            }
        }

        private static byte[] Register(ref Ndr20Reader Reader, BinaryEmulator Instance)
        {
            if (!Reader.TryReadUniqueWideString(out string Desktop) || !TryReadComparison(ref Reader, out byte[] Comparison) || !TryReadInterface(ref Reader, out byte[] Object)
                || !TryReadInterface(ref Reader, out byte[] Name) || !TryReadFileTime(ref Reader, out ulong ChangeTime) || !Reader.TryReadUInt32(out uint ProcessId)
                || !Reader.TryReadUInt32(out uint Flags))
                return null;

            if (Desktop == null)
                return BuildRegisterReply(null, EAccessDenied);

            bool AnyClient = (Flags & RegisterAllowAnyClient) != 0;
            if (AnyClient && !MayAllowAnyClient(Instance.WinHelper))
                return BuildRegisterReply(null, RpcssPortHandler.CoEWrongServerIdentity);

            Principal Owner = DescribeCaller(Instance, Desktop);
            Entry Added = new Entry(SessionIds.Next(SessionIdKind.ObjectExporter), ChangeTime, ProcessId, AnyClient, Owner, Comparison, Object, Name);
            if (Own.Count >= MemoryBudget.RpcssRegistrations || OwnBytes + Added.Bytes > MemoryBudget.RunningObjectBytes)
            {
                Utils.LogError($"[-] RPCSS: a process has {Own.Count} running objects of {OwnBytes} bytes, and the table takes no more.");
                return BuildRegisterReply(null, Orpc.EOutOfMemory);
            }

            bool Known = FindMatches(Comparison).Exists(Each => AnyClient || Each.AnyClient || IsAccessible(Each, Owner));
            Own.Add(Added.Id, Added);
            OwnBytes += Added.Bytes;
            RpcssSessionTable.PublishRunningObject(Added);
            return BuildRegisterReply(Added, Known ? MkSMonikerAlreadyRegistered : Orpc.SOk);
        }

        private static byte[] BuildRegisterReply(Entry Added, uint Result)
        {
            Ndr20Writer Writer = new Ndr20Writer(24);
            WriteKey(ref Writer, Added);
            return Finish(ref Writer, Result);
        }

        // NT: only the process that registered an object revokes it.
        private static byte[] Revoke(ref Ndr20Reader Reader)
        {
            if (!TryReadKey(ref Reader, out ulong Id))
                return null;

            bool Found = Own.Remove(Id, out Entry Removed);
            if (Found)
            {
                OwnBytes -= Removed.Bytes;
                RpcssSessionTable.WithdrawRunningObject(Id);
            }

            Ndr20Writer Writer = new Ndr20Writer(64);
            WriteInterface(ref Writer, Removed?.Object);
            WriteInterface(ref Writer, Removed?.Name);
            Writer.WriteUInt32(IsContained(Removed));
            return Finish(ref Writer, Found ? Orpc.SOk : EInvalidArg);
        }

        private static byte[] NoteChangeTime(ref Ndr20Reader Reader)
        {
            if (!TryReadKey(ref Reader, out ulong Id) || !TryReadFileTime(ref Reader, out ulong ChangeTime))
                return null;

            bool Found = Own.TryGetValue(Id, out Entry Changed);
            if (Found)
            {
                Own[Id] = Changed with { ChangeTime = ChangeTime };
                RpcssSessionTable.PublishRunningObject(Own[Id]);
            }

            Ndr20Writer Writer = new Ndr20Writer(8);
            return Finish(ref Writer, Found ? Orpc.SOk : EInvalidArg);
        }

        private static byte[] IsRunning(ref Ndr20Reader Reader, Principal Caller)
        {
            if (!TryReadComparison(ref Reader, out byte[] Comparison) || !Reader.TryReadUInt32(out uint TrustedOnly))
                return null;

            Ndr20Writer Writer = new Ndr20Writer(8);
            return Finish(ref Writer, Find(Comparison, 0, Caller, TrustedOnly != 0) == null ? SFalse : Orpc.SOk);
        }

        private static byte[] GetObject(ref Ndr20Reader Reader, Principal Caller)
        {
            if (!Reader.TryReadUInt32(out uint ProcessId) || !TryReadComparison(ref Reader, out byte[] Comparison) || !Reader.TryReadUInt32(out uint TrustedOnly))
                return null;

            Entry Found = Find(Comparison, ProcessId, Caller, TrustedOnly != 0);
            Ndr20Writer Writer = new Ndr20Writer(64);
            WriteKey(ref Writer, Found);
            WriteInterface(ref Writer, Found?.Object);
            Writer.WriteUInt32(IsContained(Found));
            Writer.WriteUInt32(Found?.ProcessId ?? 0);
            return Finish(ref Writer, Found == null ? MkEUnavailable : Orpc.SOk);
        }

        private static byte[] GetTimeOfLastChange(ref Ndr20Reader Reader, Principal Caller)
        {
            if (!TryReadComparison(ref Reader, out byte[] Comparison) || !Reader.TryReadUInt32(out uint TrustedOnly))
                return null;

            Entry Found = Find(Comparison, 0, Caller, TrustedOnly != 0);
            Ndr20Writer Writer = new Ndr20Writer(16);
            Writer.WriteUInt64(Found?.ChangeTime ?? 0);
            return Finish(ref Writer, Found == null ? MkEUnavailable : Orpc.SOk);
        }

        private static byte[] EnumRunning(ref Ndr20Reader Reader, Principal Caller)
        {
            if (!Reader.TryReadUInt32(out uint TrustedOnly))
                return null;

            List<Entry> Running = new List<Entry>(Own.Values);
            RpcssSessionTable.CopyRunningObjects(null, Running);
            Running.RemoveAll(Each => !IsAccessible(Each, Caller) || (TrustedOnly != 0 && !IsTrusted(Each, Caller)));
            Running.Sort(static (Left, Right) => Left.Bucket != Right.Bucket ? Left.Bucket.CompareTo(Right.Bucket) : Left.Id.CompareTo(Right.Id));

            Ndr20Writer Writer = new Ndr20Writer(64);
            Writer.WriteUniqueReferent();
            Writer.WriteUInt32((uint)Running.Count);
            Writer.WriteUInt32((uint)Running.Count);
            foreach (Entry Each in Running)
            {
                Writer.WriteUniqueReferent();
                Writer.WriteUInt32(IsContained(Each));
            }

            foreach (Entry Each in Running)
                WriteInterfaceData(ref Writer, Each.Name);
            return Finish(ref Writer, Orpc.SOk);
        }

        private static List<Entry> FindMatches(byte[] Comparison)
        {
            uint Bucket = BucketOf(Comparison);
            List<Entry> Matches = new List<Entry>();
            foreach (Entry Each in Own.Values)
            {
                if (Each.Bucket == Bucket)
                    Matches.Add(Each);
            }

            RpcssSessionTable.CopyRunningObjects(Bucket, Matches);
            Matches.RemoveAll(Each => !Each.Comparison.AsSpan().SequenceEqual(Comparison));
            Matches.Sort(static (Left, Right) => Left.Id.CompareTo(Right.Id));
            return Matches;
        }

        // NT: an entry for any client goes first, the one with the highest integrity, then the oldest the caller may see.
        private static Entry Find(byte[] Comparison, uint ProcessId, Principal Caller, bool TrustedOnly)
        {
            Entry Open = null;
            Entry Seen = null;
            foreach (Entry Each in FindMatches(Comparison))
            {
                if ((ProcessId != 0 && Each.ProcessId != ProcessId) || (TrustedOnly && !IsTrusted(Each, Caller)))
                    continue;

                if (Each.AnyClient)
                {
                    if (Open == null || Open.Owner.IntegrityRid < Each.Owner.IntegrityRid)
                        Open = Each;
                }
                else if (Seen == null && IsAccessible(Each, Caller))
                {
                    Seen = Each;
                }
            }

            return Open ?? Seen;
        }

        // NT: RotMgotEntryIsAccessible.
        private static bool IsAccessible(Entry Each, Principal Caller)
            => Each.AnyClient || (string.Equals(Each.Owner.Desktop, Caller.Desktop, StringComparison.Ordinal) && IsSameUser(Each, Caller)
                && Each.Owner.Elevated == Caller.Elevated && Each.Owner.IntegrityRid == Caller.IntegrityRid
                && Each.Owner.ContainerSid.AsSpan().SequenceEqual(Caller.ContainerSid));

        // NT: RotEntryIsTrusted.
        private static bool IsTrusted(Entry Each, Principal Caller)
            => IsSameUser(Each, Caller) ? Each.Owner.IntegrityRid >= Caller.IntegrityRid : Each.Owner.Elevated && Each.Owner.IntegrityRid >= HighIntegrityRid;

        private static bool IsSameUser(Entry Each, Principal Caller) => Each.Owner.UserSid.AsSpan().SequenceEqual(Caller.UserSid);

        private static uint IsContained(Entry Each) => Each != null && Each.Owner.ContainerSid.Length != 0 ? 1u : 0u;

        private static Principal DescribeCaller(BinaryEmulator Instance, string Desktop)
        {
            WinToken Token = Instance.WinHelper.OwnProcess.GetPrimaryToken();
            return new Principal(Desktop ?? string.Empty, NtQueryInformationToken.UserSidOf(Token), NtQueryInformationToken.IntegrityRidOf(Token),
                NtQueryInformationToken.HoldsElevation(Token), Token.IsAppContainer ? Token.AppContainerSid.AsSpan().ToArray() : Array.Empty<byte>());
        }

        // NT: CScmRot::Register looks for the AppID of the image. Gap: an AppID that names another user is refused unread.
        private static bool MayAllowAnyClient(WinSysHelper Helper)
        {
            WinRegKey AppId = RpcssLaunch.ReadImageAppIdKey(Helper);
            if (AppId == null)
                return false;

            if (Helper.TryGetRegistryValue(AppId, "RunAs", out _) || Helper.TryGetRegistryValue(AppId, "LocalService", out _))
            {
                Utils.LogError("[-] RPCSS: a running object for any client of a server that runs as another user is refused.");
                return false;
            }

            return (Helper.ReadRegistryDword(AppId, "ROTFlags") & AppIdRotFlagsAllowAnyClient) != 0;
        }

        // NT: ScmRotHash. EnumRunning answers in the order of its buckets.
        private static uint BucketOf(ReadOnlySpan<byte> Comparison)
        {
            uint Bucket = 0;
            foreach (byte Each in Comparison)
                Bucket = ((3 * Bucket) ^ Each) % BucketCount;
            return Bucket;
        }

        private static bool TryReadComparison(ref Ndr20Reader Reader, out byte[] Comparison)
        {
            Comparison = null;
            if (!Reader.TryReadUInt32(out uint Conformance) || !Reader.TryReadUInt32(out uint Count) || Count != Conformance || Count > MaxComparisonBytes
                || !Reader.TryReadBytes((int)Count, out ReadOnlySpan<byte> Bytes))
                return false;

            Comparison = Bytes.ToArray();
            return true;
        }

        private static bool TryReadInterface(ref Ndr20Reader Reader, out byte[] Data)
        {
            Data = null;
            if (!Reader.TryReadUInt32(out uint Count) || !Reader.TryReadUInt32(out uint Offset) || !Reader.TryReadUInt32(out uint Actual)
                || Offset != 0 || Actual != Count || Count > MaxInterfaceBytes || !Reader.TryReadBytes((int)Count, out ReadOnlySpan<byte> Bytes))
                return false;

            Data = Bytes.ToArray();
            return true;
        }

        private static bool TryReadFileTime(ref Ndr20Reader Reader, out ulong Time)
        {
            Time = 0;
            if (!Reader.TryReadUInt32(out uint Low) || !Reader.TryReadUInt32(out uint High))
                return false;

            Time = ((ulong)High << 32) | Low;
            return true;
        }

        private static bool TryReadKey(ref Ndr20Reader Reader, out ulong Id)
            => Reader.TryReadUInt64(out Id) && Reader.TryReadUInt32(out _) && Reader.TryReadUInt32(out uint Table) && Table == TableId;

        private static void WriteKey(ref Ndr20Writer Writer, Entry Named)
        {
            Writer.WriteUInt64(Named?.Id ?? 0);
            Writer.WriteUInt32(Named?.Bucket ?? 0);
            Writer.WriteUInt32(Named == null ? 0 : TableId);
        }

        private static void WriteInterface(ref Ndr20Writer Writer, byte[] Data)
        {
            if (Data == null)
            {
                Writer.WriteUInt32(0);
                return;
            }

            Writer.WriteUniqueReferent();
            WriteInterfaceData(ref Writer, Data);
        }

        private static void WriteInterfaceData(ref Ndr20Writer Writer, byte[] Data)
        {
            Writer.WriteUInt32((uint)Data.Length);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32((uint)Data.Length);
            Writer.WriteBytes(Data);
            Writer.AlignTo(4);
        }

        private static byte[] Finish(ref Ndr20Writer Writer, uint Result)
        {
            Writer.WriteUInt32(0);
            Writer.WriteUInt32(Result);
            return Writer.ToArray();
        }
    }
}
