using System;
using System.Buffers.Binary;
using System.Text;
using System.Threading.Tasks;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class BrovVulkDevice : IWinDevice
    {
        private const uint IOCTL_BROVVULK_GEN = 0x80002004;
        internal const uint MaxGenPayload = 1u << 20;
        internal const uint BatchId = 0xFFFFFFFE;
        private const uint MaxBatchCommands = 1u << 20;
        private const int VK_ERROR_INITIALIZATION_FAILED = -3;

        private const int RetirePollSite = 0;

        private static readonly byte[] SuccessAnswer = new byte[4];

        // One device serves the whole process, so its lock has no emulator to gate it.
        private readonly RankedLock Lock = new RankedLock("BrovVulk", RankedLock.DeviceRank, CountsCalls: true);
        internal readonly GenState GenState = new GenState();
        private readonly GenReader Reader = new GenReader();
        private readonly GenReader PostedReader = new GenReader();
        private readonly GenBuf Writer = new GenBuf();
        private readonly bool[] MissingReported = new bool[BrovVulkApi.CommandCount];
        private readonly BrovVulkReplay Replay;

        public BrovVulkDevice() => Replay = new BrovVulkReplay(RunQueuedBatch);

        public string DeviceName => "\\Device\\BrovVulk";

        internal bool ReleaseHostMemory()
        {
            using (Lock.EnterScope())
            {
                Replay.Stop();
                return GenState.TryDispose();
            }
        }

        internal void Report()
        {
            Lock.Report();
            BrovVulkParks.ReportStats();
            BrovVulkReplay.ReportStats();
        }

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            InternalPath = DevicePath;
            Handler = HandleIoctl;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS HandleIoctl(uint Ioctl, ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Ioctl != IOCTL_BROVVULK_GEN)
                return HandleIoctl(Ioctl, ref Data, (IGuestMemory)Instance);

            Task Rerun = Instance.WinHelper.TakeRetriedHostWork<Task<BrovVulkParks.Call>>();
            // NT captures a buffered request once, so a parked host call ends with its own command, whatever the guest
            // wrote into its buffers since.
            if (Rerun is Task<BrovVulkParks.Call> { IsCompletedSuccessfully: true, Result: BrovVulkParks.HostCall Host })
                return FinishHostCall(Host, ref Data, Instance);

            if (Rerun == null && TryReplayLater(ref Data, Instance))
                return NTSTATUS.STATUS_SUCCESS;

            bool CanPark = Instance.CurrentThread != null && Data.File != null && Data.File.Synchronous;

            NTSTATUS Status = HandleGenIoctl(ref Data, Instance, CanPark, Rerun, out BrovVulkParks.Call Parked);
            if (Parked == null)
                return Status;

            WinPendingIo Io = Instance.WinHelper.SynchronousIo(Data.File, Data.Event, Data.ApcRoutine, Data.ApcContext, Data.IoStatusBlock,
                NotCancellable: Parked.HasResult);
            if (!Instance.WinHelper.TryRetrySyscallWhenDone(Parked.Done.Task, Io))
            {
                GenState.Parks.Release(Parked);
                return Parked is BrovVulkParks.HostCall ? Answer(ref Data, VK_ERROR_INITIALIZATION_FAILED) : Status;
            }

            GenState.Parks.Start(Parked, Instance.WakeSignal);
            Data.OutputBuffer = null;
            Data.Information = 0;
            return NTSTATUS.STATUS_PENDING;
        }

        private NTSTATUS FinishHostCall(BrovVulkParks.HostCall Host, ref DeviceData Data, IGuestMemory Instance)
        {
            byte[] OutBytes;
            using (Lock.EnterScope())
            {
                Writer.Reset();
                long HeldBefore = Lock.CountsHolds ? Lock.HeldTicks() : 0;
                int Result;
                try
                {
                    Result = GenState.Parks.TakeHostCall(Host, GenState, Writer, Instance);
                }
                catch (Exception Ex)
                {
                    LogFailure(Host.Command, Ex.Message, Instance);
                    Writer.Reset();
                    Result = VK_ERROR_INITIALIZATION_FAILED;
                }
                finally
                {
                    GenState.FreeCallAllocs();
                }

                if (Lock.CountsHolds)
                    Lock.NoteCall(Host.Command, CommandName(Host.Command), HeldBefore);
                OutBytes = Writer.Finish(Result);
            }

            Data.OutputBuffer = OutBytes;
            Data.Information = (ulong)OutBytes.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS Answer(ref DeviceData Data, int Result)
        {
            byte[] OutBytes;
            using (Lock.EnterScope())
            {
                Writer.Reset();
                OutBytes = Writer.Finish(Result);
            }

            Data.OutputBuffer = OutBytes;
            Data.Information = (ulong)OutBytes.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A batch answers success before it runs, so the submit is the first call that can refuse a failed recording.
        internal bool TryReplayLater(ref DeviceData Data, IGuestMemory Instance)
        {
            byte[] Input = Data.InputBuffer;
            uint InputLength = Input == null ? 0 : Math.Min(Data.InputLength, (uint)Input.Length);
            if (InputLength < 8)
                return false;

            uint Id = BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(0, 4));
            uint PayloadLen = BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(4, 4));
            if (!IsBatch(Id) || PayloadLen > InputLength - 8 || PayloadLen > MaxGenPayload)
                return false;

            if (!Replay.TryAdd(new BrovVulkReplay.Batch(Id, Input, (int)PayloadLen, Instance), GenState.ReplaysBesideGuest))
                return false;

            Data.InputTaken = true;
            Data.OutputBuffer = SuccessAnswer;
            Data.Information = (ulong)SuccessAnswer.Length;
            return true;
        }

        private static bool IsBatch(uint Id) => Id is BatchId or BrovVulkGenDispatch.PostedBatchId;

        private void RunQueuedBatch()
        {
            using (Lock.EnterScope())
            {
                if (Replay.TryTake(true, out BrovVulkReplay.Batch Next))
                    RunQueued(Next);
            }
        }

        private void RunQueued(in BrovVulkReplay.Batch Next)
        {
            try
            {
                Execute(Next.Id, Next.Input, Next.PayloadLength, Next.Guest, true, false, null, out _);
            }
            finally
            {
                NtDeviceIoControlFile.ReleaseInput(Next.Input);
            }
        }

        // The caller holds the device lock. A queued command can run on a thread without KernelLock.
        private int Execute(uint Id, byte[] Input, int PayloadLength, IGuestMemory Instance, bool Queued, bool CanPark, Task Rerun, out BrovVulkParks.Call Parked)
        {
            Parked = null;
            Reader.Reset(Input, 8, PayloadLength);
            Writer.Reset();
            GenState.Parks.ApplyFinished(GenState);
            uint Failing = Id;
            try
            {
                if (IsBatch(Id))
                    return RunBatch(Input, Id == BrovVulkGenDispatch.PostedBatchId, Queued, Instance, ref Failing);

                if (GenState.HasLostDevice && BrovVulkGenDispatch.MayLoseDevice.Contains(Id) && PayloadLength >= 4
                    && GenState.IsDeviceLost(BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(8, 4))))
                    return BrovVulkConstants.VK_ERROR_DEVICE_LOST;

                if (BrovVulkGenDispatch.CreatesGuestIds.Contains(Id))
                    PostStats.SentNow();
                GenState.Parks.BeginCommand(CanPark, Rerun);
                int Result;
                try { Result = Dispatch(Id, Reader, Instance); }
                catch { GenState.FailCall(); throw; }
                finally { GenState.FreeCallAllocs(); }
                Parked = GenState.Parks.TakeParked();
                return Result;
            }
            catch (Exception Ex)
            {
                // Each command of a recording names its command buffer first.
                if (Id == BatchId && PayloadLength >= 12)
                    GenState.RefuseRecording(BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(16, 4)));
                LogFailure(Failing, Ex.Message, Instance);
                Writer.Reset();
                return VK_ERROR_INITIALIZATION_FAILED;
            }
            finally
            {
                GenState.Parks.EndCommand();
                GenState.LeaveWindowDpi();
            }
        }

        internal NTSTATUS HandleIoctl(uint Ioctl, ref DeviceData Data, IGuestMemory Instance)
        {
            if (Ioctl == IOCTL_BROVVULK_GEN)
                return HandleGenIoctl(ref Data, Instance, false, null, out _);

            if ((Instance.GuestLogFlags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[BrovVulk] unknown IOCTL 0x{Ioctl:X}.", LogFlags.Issues);

            return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
        }

        private NTSTATUS HandleGenIoctl(ref DeviceData Data, IGuestMemory Instance, bool CanPark, Task Rerun, out BrovVulkParks.Call Parked)
        {
            Parked = null;
            byte[] Input = Data.InputBuffer;
            // InputBuffer can be pooled, so only InputLength bounds the guest data.
            uint InputLength = Input == null ? 0 : Math.Min(Data.InputLength, (uint)Input.Length);
            if (Input == null || InputLength < 8)
            {
                if ((Instance.GuestLogFlags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[BrovVulk] rejected IOCTL with a {(Input == null ? -1 : (int)InputLength)} byte input buffer.", LogFlags.Issues);

                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            uint Id = BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(0, 4));
            uint PayloadLen = BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(4, 4));
            if (PayloadLen > InputLength - 8 || PayloadLen > MaxGenPayload)
            {
                if ((Instance.GuestLogFlags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[BrovVulk] rejected command {Id} with payload length {PayloadLen} in a {InputLength} byte input buffer.", LogFlags.Issues);

                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            byte[] OutBytes;
            using (Lock.EnterScope())
            {
                while (Replay.TryTake(false, out BrovVulkReplay.Batch Earlier))
                    RunQueued(Earlier);

                if (GenState.Retire.HasPending)
                    PollRetire();
                if (!GenState.ProgramChecked)
                    GenState.AttachProgram(Instance as BinaryEmulator);
                else if (GenState.PipelineCacheCount != 0)
                    PersistentPipelineCache.Poll(GenState);
                int Result = Execute(Id, Input, (int)PayloadLen, Instance, false, CanPark, Rerun, out Parked);

                // A park that fails answers as a poll does, so the guest keeps polling.
                if (Parked != null)
                {
                    Writer.Reset();
                    Result = BrovVulkConstants.VK_NOT_READY;
                }

                OutBytes = Writer.Finish(Result);
            }

            Data.OutputBuffer = OutBytes;
            Data.Information = (ulong)OutBytes.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The guest took success for a posted creation, so one that fails here loses its device. Vulkan still allows
        // the commands that end a handle on a lost device, so only those of its posted commands run.
        private int RunBatch(byte[] Input, bool Posted, bool Queued, IGuestMemory Instance, ref uint Failing)
        {
            uint Count = Reader.ReadU32();
            if (Count > MaxBatchCommands)
                throw new InvalidOperationException($"BrovVulk generic: batch count {Count} exceeds cap.");

            int Result = 0;
            for (uint k = 0; k < Count; k++)
            {
                uint SubId = Reader.ReadU32();
                Failing = SubId;
                if (Queued && BrovVulkGenDispatch.TouchesGuest(SubId))
                    throw new InvalidOperationException("BrovVulk generic: a recorded command that uses a guest object needs its extension enabled.");

                GenReader SubReader = Reader;
                uint Handle = 0;
                if (Posted)
                {
                    if (!BrovVulkGenDispatch.MayPost.Contains(SubId))
                        throw new InvalidOperationException($"BrovVulk posted: {CommandName(SubId)} is not a posted command.");

                    uint SubLen = Reader.ReadU32();
                    if (SubLen > (uint)Reader.Remaining)
                        throw new InvalidOperationException($"BrovVulk posted: sub-command length {SubLen} exceeds the batch.");

                    int Start = Reader.Offset;
                    Reader.Skip((int)SubLen);
                    if (SubLen >= 4)
                        Handle = BinaryPrimitives.ReadUInt32LittleEndian(Input.AsSpan(Start, 4));
                    if (GenState.HasLostDevice && !BrovVulkGenDispatch.ReleasesHandles.Contains(SubId) && GenState.IsDeviceLost(Handle))
                    {
                        PostStats.Dropped();
                        continue;
                    }

                    PostedReader.Reset(Input, Start, (int)SubLen);
                    SubReader = PostedReader;
                }

                try
                {
                    Result = Dispatch(SubId, SubReader, Instance);
                }
                catch (EntryPointNotFoundException Ex)
                {
                    GenState.FailCall();
                    ReportMissingEntryPoint(SubId, Ex, Instance);
                    if (Posted)
                        Result = VK_ERROR_INITIALIZATION_FAILED;
                }
                catch (Exception Ex) when (Posted)
                {
                    GenState.FailCall();
                    LogFailure(SubId, Ex.Message, Instance);
                    Result = VK_ERROR_INITIALIZATION_FAILED;
                }
                catch
                {
                    GenState.FailCall();
                    throw;
                }
                finally
                {
                    GenState.FreeCallAllocs();
                    if (Posted)
                        Writer.Reset();
                }

                if (!Posted)
                    continue;

                PostStats.Posted(Result < 0);
                if (Result < 0 && BrovVulkGenDispatch.CreatesGuestIds.Contains(SubId))
                {
                    GenState.MarkDeviceLost(Handle);
                    PostStats.DeviceLost();
                    Utils.LogError($"[!] BrovVulk(gen): posted {CommandName(SubId)} failed with {Result}, so its device is lost.");
                }
            }

            return Posted ? 0 : Result;
        }

        // Under BROVAN_LOCK_STATS=1 each command's hold of the device lock is counted by command.
        private int Dispatch(uint Id, GenReader CommandReader, IGuestMemory Instance)
        {
            GenState.Parks.EnterCommand(Id);
            if (!Lock.CountsHolds)
                return BrovVulkGenDispatch.Dispatch(Id, CommandReader, Writer, GenState, Instance);

            long HeldBefore = Lock.HeldTicks();
            try
            {
                return BrovVulkGenDispatch.Dispatch(Id, CommandReader, Writer, GenState, Instance);
            }
            finally
            {
                Lock.NoteCall(Id, CommandName(Id), HeldBefore);
            }
        }

        private void PollRetire()
        {
            if (!Lock.CountsHolds)
            {
                GenState.Retire.Poll(GenState);
                return;
            }

            long HeldBefore = Lock.HeldTicks();
            GenState.Retire.Poll(GenState);
            Lock.NoteSite(RetirePollSite, "retire poll", HeldBefore);
        }

        private static string CommandName(uint Id) => Id < (uint)BrovVulkApi.CommandNames.Length ? BrovVulkApi.CommandNames[Id] : Id.ToString();

        private static void LogFailure(uint Id, string Message, IGuestMemory Instance)
        {
            Utils.LogError($"[!] BrovVulk(gen): {CommandName(Id)}: {Message}");
            if ((Instance.GuestLogFlags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[!] BrovVulk(gen): {CommandName(Id)}: {Message}", LogFlags.Issues);
        }

        private static class PostStats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVVULK_POST_STATS", "BrovVulk post stats:", Describe);

            private static long _posted;
            private static long _failed;
            private static long _sentNow;
            private static long _lost;
            private static long _dropped;

            internal static void Posted(bool failed)
            {
                if (!Log.Enabled)
                    return;

                _posted++;
                if (failed)
                    _failed++;
                Log.Tick();
            }

            internal static void SentNow()
            {
                if (!Log.Enabled)
                    return;

                _sentNow++;
                Log.Tick();
            }

            internal static void DeviceLost()
            {
                if (!Log.Enabled)
                    return;

                _lost++;
                Log.Tick();
            }

            internal static void Dropped()
            {
                if (!Log.Enabled)
                    return;

                _dropped++;
                Log.Tick();
            }

            private static void Describe(StringBuilder sb) =>
                sb.Append(" posted=").Append(_posted).Append(" failed=").Append(_failed).Append(" guestIdsSentNow=").Append(_sentNow)
                  .Append(" devicesLost=").Append(_lost).Append(" droppedOnLostDevice=").Append(_dropped);
        }

        // Raised at the call, after the sub-command's input was read, so the next sub-command still parses.
        private void ReportMissingEntryPoint(uint Id, EntryPointNotFoundException Ex, IGuestMemory Instance)
        {
            if (Id >= (uint)MissingReported.Length || MissingReported[Id])
                return;

            MissingReported[Id] = true;
            if ((Instance.GuestLogFlags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[!] BrovVulk(gen): batch skipped {BrovVulkApi.CommandNames[Id]}. {Ex.Message}", LogFlags.Issues);
        }
    }
}
