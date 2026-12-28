using System;
using System.Buffers.Binary;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtSetInformationThread : IWinSyscall
    {
        internal const uint IoPriorityNormal = 2;
        private const uint IoPriorityHigh = 3;
        internal const uint PagePriorityNormal = 5;
        internal const uint PowerThrottlingVersion = 1;
        internal const int PowerThrottlingBytes = 3 * sizeof(uint);
        private const uint ThrottleExecutionSpeed = 1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
                return Handle64(Instance);

            return Handle32(Instance);
        }

        private NTSTATUS Handle64(BinaryEmulator Instance)
        {
            ulong ThreadHandle = Instance.WinHelper.GetArg64(0);
            int ThreadInformationClassValue = (int)Instance.WinHelper.GetArg64(1);
            ulong ThreadInformationPtr = Instance.WinHelper.GetArg64(2);
            uint ThreadInformationLength = (uint)Instance.WinHelper.GetArg64(3);

            return HandleCommon(Instance, ThreadHandle, ThreadInformationClassValue, ThreadInformationPtr, ThreadInformationLength);
        }

        private NTSTATUS Handle32(BinaryEmulator Instance)
        {

            uint ThreadHandle = (uint)Instance.WinHelper.GetArg(0);
            int ThreadInformationClassValue = (int)Instance.WinHelper.GetArg(1);
            uint ThreadInformationPtr = (uint)Instance.WinHelper.GetArg(2);
            uint ThreadInformationLength = (uint)Instance.WinHelper.GetArg(3);

            return HandleCommon(Instance, ThreadHandle, ThreadInformationClassValue, ThreadInformationPtr, ThreadInformationLength);
        }

        private NTSTATUS HandleCommon(BinaryEmulator Instance, ulong ThreadHandle, int ThreadInformationClassValue, ulong ThreadInformationPtr, uint ThreadInformationLength)
        {
            THREADINFOCLASS InfoClass = (THREADINFOCLASS)ThreadInformationClassValue;
            if (InfoClass == THREADINFOCLASS.ThreadImpersonationToken)
                return SetImpersonationToken(Instance, ThreadHandle, ThreadInformationPtr, ThreadInformationLength);

            EmulatedThread Thread = ResolveThreadFromHandle(Instance, ThreadHandle);
            if (Thread == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            switch (InfoClass)
            {
                case THREADINFOCLASS.ThreadPriority:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength < 4)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        // An absolute priority. Real-time values need SeIncreaseBasePriorityPrivilege.
                        int Priority = (int)Instance._emulator.ReadMemoryUInt(ThreadInformationPtr);
                        if (Priority < 1 || Priority > 31)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (Priority > 15)
                            return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

                        Thread.DynamicBoost = Math.Clamp(Priority - Thread.BasePriority, -16, 16);
                        Instance.GuestThreads?.NoteLevel(Thread);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadAffinityMask:
                    {
                        uint PointerSize = (uint)Instance.WinHelper.PointerSize;

                        if (ThreadInformationPtr == 0 || ThreadInformationLength < PointerSize)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, PointerSize))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        ulong AffinityMask = Instance.WinHelper.ReadPointer(ThreadInformationPtr);

                        if (AffinityMask == 0 || (AffinityMask & ~Instance.WinHelper.ProcessAffinityMask) != 0)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        Instance.SetThreadAffinity(Thread, AffinityMask);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadGroupInformation:
                    {
                        uint PointerSize = (uint)Instance.WinHelper.PointerSize;
                        uint GroupSize = PointerSize == 8 ? 0x10u : 0x0Cu;

                        if (ThreadInformationPtr == 0 || ThreadInformationLength != GroupSize)
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, GroupSize))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        ulong AffinityMask = Instance.WinHelper.ReadPointer(ThreadInformationPtr);
                        ushort Group = (ushort)Instance._emulator.ReadMemoryUInt(ThreadInformationPtr + PointerSize);

                        if (Group != 0 || AffinityMask == 0 || (AffinityMask & ~Instance.WinHelper.ProcessAffinityMask) != 0)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        Instance.SetThreadAffinity(Thread, AffinityMask);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadIdealProcessorEx:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength != 4)
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        // NT writes the previous ideal processor back into the same buffer.
                        uint Requested = Instance._emulator.ReadMemoryUInt(ThreadInformationPtr);
                        ushort Group = (ushort)Requested;
                        byte Number = (byte)(Requested >> 16);
                        if (Group != 0 || Number >= Instance.WinHelper.ProcessorCount)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        uint Previous = (uint)SetIdealProcessor(Instance, Thread, Number) << 16;
                        return Instance.WinHelper.WriteUInt32(ThreadInformationPtr, Previous) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
                    }

                case THREADINFOCLASS.ThreadIdealProcessor:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength != 4)
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        // MAXIMUM_PROCESSORS only queries. NT returns the ideal processor in place of a status.
                        uint Number = Instance._emulator.ReadMemoryUInt(ThreadInformationPtr);
                        if (Number == (uint)(Instance.WinHelper.PointerSize * 8))
                            return (NTSTATUS)WinEmulatedThread.GetState(Thread).IdealProcessor;

                        if (Number >= Instance.WinHelper.ProcessorCount)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        return (NTSTATUS)SetIdealProcessor(Instance, Thread, (byte)Number);
                    }

                case THREADINFOCLASS.ThreadBasePriority:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength < 4)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        int Increment = (int)Instance._emulator.ReadMemoryUInt(ThreadInformationPtr);
                        bool Saturated = Increment == 16 || Increment == -16;
                        if (!Saturated && (Increment < -2 || Increment > 2))
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        WindowsThreadState PriorityState = WinEmulatedThread.GetState(Thread);
                        PriorityState.PrioritySaturation = Saturated ? Math.Sign(Increment) : 0;
                        PriorityState.PriorityIncrement = Saturated ? 0 : Increment;
                        Instance.WinHelper.ApplyThreadBasePriority(Thread);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadHideFromDebugger:
                    {
                        if (ThreadInformationLength != 0)
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        WinEmulatedThread.GetState(Thread).HiddenFromDebugger = true;
                        if ((Instance.Settings.Flags & LogFlags.Suspicious) != 0)
                            Instance.TriggerEventMessage($"[{Thread.ThreadId}] Thread Hide From Debugger.", LogFlags.Suspicious);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadBreakOnTermination:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength < 4)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        uint Value = Instance._emulator.ReadMemoryUInt(ThreadInformationPtr);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadPriorityBoost:
                    {
                        if (ThreadInformationPtr == 0 || ThreadInformationLength < 4)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        uint DisablePriorityBoost = Instance.ReadMemoryUInt(ThreadInformationPtr);
                        Thread.DisablePriorityBoost = DisablePriorityBoost != 0;
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case THREADINFOCLASS.ThreadIoPriority:
                case THREADINFOCLASS.ThreadPagePriority:
                case THREADINFOCLASS.ThreadPowerThrottlingState:
                    return SetResourcePriority(Instance, ThreadHandle, Thread, InfoClass, ThreadInformationPtr, ThreadInformationLength);

                case THREADINFOCLASS.ThreadNameInformation:
                    {
                        uint UsSize = (uint)(Instance.WinHelper.PointerSize * 2);
                        if (ThreadInformationPtr == 0 || ThreadInformationLength < UsSize)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        if (!Instance.WinHelper.TryReadUnicodeString(ThreadInformationPtr, out string Name, out NTSTATUS NameStatus))
                            return NameStatus;

                        Thread.Name = Name;
                        WinEmulatedThread.GetState(Thread).Description = Name;
                        return NTSTATUS.STATUS_SUCCESS;
                    }
                case THREADINFOCLASS.ThreadZeroTlsCell:
                    {
                        return HandleThreadZeroTlsCell(Instance, ThreadInformationPtr, ThreadInformationLength);
                    }

                case THREADINFOCLASS.ThreadSetTlsArrayAddress:
                    {
                        return HandleThreadSetTlsArrayAddress(Instance, Thread, ThreadInformationPtr, ThreadInformationLength);
                    }

                case THREADINFOCLASS.ThreadSchedulerSharedDataSlot:
                    {
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                default:
                    if ((Instance.Settings.Flags & LogFlags.Important) != 0)
                        Instance.TriggerEventMessage($"[!] NtSetInformationThread called with unsupported info class: 0x{InfoClass:X}", LogFlags.Important);
                    return NTSTATUS.STATUS_INVALID_INFO_CLASS;
            }
        }

        private static NTSTATUS SetResourcePriority(BinaryEmulator Instance, ulong ThreadHandle, EmulatedThread Thread, THREADINFOCLASS InfoClass,
            ulong Information, uint Length)
        {
            // NT takes a second value with the I/O priority and reports only the first one.
            bool LengthFits = InfoClass == THREADINFOCLASS.ThreadPowerThrottlingState ? Length == PowerThrottlingBytes
                : Length == sizeof(uint) || (InfoClass == THREADINFOCLASS.ThreadIoPriority && Length == 2 * sizeof(uint));
            if (!LengthFits)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if ((Information & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            Span<byte> Values = stackalloc byte[PowerThrottlingBytes];
            Values = Values.Slice(0, (int)Length);
            if (!Instance.ReadMemory(Information, Values))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Value = BinaryPrimitives.ReadUInt32LittleEndian(Values);
            uint Controls = 0;
            uint Throttled = 0;
            switch (InfoClass)
            {
                case THREADINFOCLASS.ThreadIoPriority:
                    if (Value > IoPriorityHigh)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    // Needs SeIncreaseBasePriorityPrivilege.
                    if (Value == IoPriorityHigh)
                        return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;
                    break;

                case THREADINFOCLASS.ThreadPagePriority:
                    if (Value is 0 or > PagePriorityNormal)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    break;

                default:
                    Controls = BinaryPrimitives.ReadUInt32LittleEndian(Values.Slice(4));
                    Throttled = BinaryPrimitives.ReadUInt32LittleEndian(Values.Slice(8));
                    if (Value != PowerThrottlingVersion || (Controls & ~ThrottleExecutionSpeed) != 0 || (Throttled & ~Controls) != 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    break;
            }

            if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadSetInformation))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (InfoClass == THREADINFOCLASS.ThreadIoPriority)
                State.IoPriority = Value;
            else if (InfoClass == THREADINFOCLASS.ThreadPagePriority)
                State.PagePriority = Value;
            else
                (State.ThrottledControls, State.ThrottledState) = (Controls, Throttled);

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: NtSetInformationThread and PsAssignImpersonationToken, build 26300, in the order of their checks.
        private static NTSTATUS SetImpersonationToken(BinaryEmulator Instance, ulong ThreadHandle, ulong InformationPtr, uint Length)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (Length != (uint)Helper.PointerSize)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Helper.TryReadPointer(InformationPtr, out ulong TokenHandle))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            EmulatedThread Thread = Instance.CurrentThread;
            WinRemoteThread Remote = null;
            bool Self = ThreadHandle == HandleManager.CurrentThread || (ThreadHandle == HandleManager.CurrentThread32 && Helper.PointerSize == 4);
            if (!Self)
            {
                NTSTATUS ThreadStatus = Helper.ReferenceObjectByHandle(ThreadHandle, AccessMask.ThreadSetThreadToken, out Thread);
                if (ThreadStatus == NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH)
                    ThreadStatus = Helper.ReferenceObjectByHandle(ThreadHandle, AccessMask.ThreadSetThreadToken, out Remote);

                if (ThreadStatus != NTSTATUS.STATUS_SUCCESS)
                    return ThreadStatus;
            }

            WinToken Token = null;
            if (TokenHandle != 0)
            {
                NTSTATUS TokenStatus = Helper.ReferenceObjectByHandle(TokenHandle, AccessMask.TokenImpersonate, out Token);
                if (TokenStatus != NTSTATUS.STATUS_SUCCESS)
                    return TokenStatus;

                if (Token.Type != TokenType.Impersonation)
                    return NTSTATUS.STATUS_BAD_TOKEN_TYPE;
            }

            if (Remote != null)
                return SendImpersonationToken(Instance, Remote, Token);

            AssignImpersonationToken(Instance, Thread, Token);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: the thread holds the token object, not the handle, at the level its process may hold it.
        private static void AssignImpersonationToken(BinaryEmulator Instance, EmulatedThread Thread, WinToken Token)
        {
            if (Token != null)
            {
                SecurityImpersonationLevel Level = NtQueryInformationToken.LevelOnThread(Instance.WinHelper.OwnProcess.GetPrimaryToken(), Token);
                if (Level != Token.ImpersonationLevel)
                {
                    Token.CopiedToThread = true;
                    if (!Token.LoweredOnThread)
                    {
                        Token.LoweredOnThread = true;
                        Utils.LogError($"[Issues] Thread {Thread.ThreadId} holds a token at identification level, and Brovan does not refuse what it opens under one.");
                    }

                    Token = Token.Duplicate(TokenType.Impersonation, Level, Token.EffectiveOnly);
                }
            }

            WinEmulatedThread.GetState(Thread).ImpersonationToken = Token;
        }

        // NT: a thread that has ended answers success, with a token and with NULL.
        private static NTSTATUS SendImpersonationToken(BinaryEmulator Instance, WinRemoteThread Thread, WinToken Token)
        {
            if (Thread.Process == null || Thread.Process.HasExited)
                return NTSTATUS.STATUS_SUCCESS;

            byte[] Form = Array.Empty<byte>();
            if (Token != null)
            {
                Form = TokenTransfer.Write(Token);
                if (Form == null || Form.Length > GuestSessionMailbox.MaxPayloadBytes)
                {
                    Utils.LogError("[-] NtSetInformationThread: a token is not set on a thread of another process, because it does not fit the token form.");
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }
            }

            return RemoteCalls.Start(Instance, new TokenDelivery(Thread, Token, Form));
        }

        // An empty form removes the thread's token. Form is the sender's lane, which another process can still write.
        internal static NTSTATUS ReceiveImpersonationToken(BinaryEmulator Instance, ulong ThreadId, ulong OwningProcessId, ReadOnlySpan<byte> Form,
            out bool Kept)
        {
            Kept = false;
            if (ThreadId > uint.MaxValue || !Instance.Threads.TryGetValue((uint)ThreadId, out EmulatedThread Thread) || Thread == null
                || Thread.State == EmulatedThreadState.Terminated)
                return NTSTATUS.STATUS_SUCCESS;

            WinToken Token = null;
            if (!Form.IsEmpty)
            {
                if (!TokenTransfer.TryRead(Form.ToArray(), OwningProcessId, out Token))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (Token.Type != TokenType.Impersonation)
                    return NTSTATUS.STATUS_BAD_TOKEN_TYPE;
            }

            AssignImpersonationToken(Instance, Thread, Token);
            Kept = Token != null;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class TokenDelivery : RemoteCall
        {
            private readonly WinToken Token;

            internal TokenDelivery(WinRemoteThread Thread, WinToken Token, byte[] Form)
                : base(Thread.Process, SessionOperation.SetThreadToken, Thread.ThreadId, Token?.OwningProcessId ?? 0, Form, 0)
            {
                this.Token = Token;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_SUCCESS;

            // Result is 1 when the target's thread keeps the token.
            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                if (Token != null && Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS && Result != 0)
                    Token.CopiedToThread = true;

                return StatusOf(Outcome, Status);
            }
        }

        private static NTSTATUS HandleThreadZeroTlsCell(BinaryEmulator Instance, ulong ThreadInformationPtr, uint ThreadInformationLength)
        {
            if (ThreadInformationPtr == 0 || ThreadInformationLength < 4)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsRegionMapped(ThreadInformationPtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint TlsCell = Instance.ReadMemoryUInt(ThreadInformationPtr);

            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Thread == null)
                    continue;

                if (!ZeroTlsCell(Instance, Thread, TlsCell))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS HandleThreadSetTlsArrayAddress(BinaryEmulator Instance, EmulatedThread Thread, ulong ThreadInformationPtr, uint ThreadInformationLength)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            if (ThreadInformationPtr == 0 || ThreadInformationLength < PointerSize)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsRegionMapped(ThreadInformationPtr, PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong TlsArrayAddress = Instance.WinHelper.ReadPointer(ThreadInformationPtr);

            ulong Teb = WinEmulatedThread.GetState(Thread).Teb;
            ulong TlsPointerAddress = Teb + (PointerSize == 8 ? 0x58UL : 0x2CUL);

            if (!Instance.IsRegionMapped(TlsPointerAddress, PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return Instance.WinHelper.WritePointer(TlsPointerAddress, TlsArrayAddress)
                ? NTSTATUS.STATUS_SUCCESS
                : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static bool ZeroTlsCell(BinaryEmulator Instance, EmulatedThread Thread, uint TlsCell)
        {
            ulong Teb = WinEmulatedThread.GetState(Thread).Teb;
            if (Teb == 0)
                return true;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                const uint TlsMinimumAvailable = 64;
                const uint TlsExpansionSlots = 1024;
                const ulong TlsSlotsOffset = 0x1480;
                const ulong TlsExpansionSlotsOffset = 0x1780;

                if (TlsCell < TlsMinimumAvailable)
                {
                    ulong SlotAddress = Teb + TlsSlotsOffset + ((ulong)TlsCell * 8UL);
                    return !Instance.IsRegionMapped(SlotAddress, 8) || Instance._emulator.WriteMemory(SlotAddress, 0UL);
                }

                if (TlsCell >= TlsMinimumAvailable + TlsExpansionSlots)
                    return true;

                ulong ExpansionSlotsAddress = Teb + TlsExpansionSlotsOffset;
                if (!Instance.IsRegionMapped(ExpansionSlotsAddress, 8))
                    return true;

                ulong ExpansionSlots = Instance.ReadMemoryULong(ExpansionSlotsAddress);
                if (ExpansionSlots == 0)
                    return true;

                ulong SlotAddress2 = ExpansionSlots + (((ulong)TlsCell - TlsMinimumAvailable) * 8UL);
                return !Instance.IsRegionMapped(SlotAddress2, 8) || Instance._emulator.WriteMemory(SlotAddress2, 0UL);
            }

            if (Instance._binary.Architecture == BinaryArchitecture.x86)
            {
                const uint TlsMinimumAvailable = 64;
                const uint TlsExpansionSlots = 1024;
                const ulong TlsSlotsOffset = 0xE10;
                const ulong TlsExpansionSlotsOffset = 0xF94;

                if (TlsCell < TlsMinimumAvailable)
                {
                    ulong SlotAddress = Teb + TlsSlotsOffset + ((ulong)TlsCell * 4UL);
                    return !Instance.IsRegionMapped(SlotAddress, 4) || Instance._emulator.WriteMemory(SlotAddress, 0u);
                }

                if (TlsCell >= TlsMinimumAvailable + TlsExpansionSlots)
                    return true;

                ulong ExpansionSlotsAddress = Teb + TlsExpansionSlotsOffset;
                if (!Instance.IsRegionMapped(ExpansionSlotsAddress, 4))
                    return true;

                uint ExpansionSlots = Instance.ReadMemoryUInt(ExpansionSlotsAddress);
                if (ExpansionSlots == 0)
                    return true;

                ulong SlotAddress2 = ExpansionSlots + (((ulong)TlsCell - TlsMinimumAvailable) * 4UL);
                return !Instance.IsRegionMapped(SlotAddress2, 4) || Instance._emulator.WriteMemory(SlotAddress2, 0u);
            }

            return true;
        }

        // GetThreadIdealProcessorEx on the calling thread reads TEB.CurrentIdealProcessor.
        private static byte SetIdealProcessor(BinaryEmulator Instance, EmulatedThread Thread, byte Number)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            byte Previous = State.IdealProcessor;
            State.IdealProcessor = Number;

            if (State.Teb != 0)
                Instance.WinHelper.WriteUInt32(State.Teb + (Instance.WinHelper.PointerSize == 8 ? 0x1744UL : 0xF74UL), (uint)Number << 16);

            return Previous;
        }

        private static EmulatedThread ResolveThreadFromHandle(BinaryEmulator Instance, ulong ThreadHandle)
        {
            if (HandleManager.IsCurrentThreadPseudoHandle(ThreadHandle))
                return Instance.CurrentThread;

            EmulatedThread WinThreadObj = Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(ThreadHandle);
            if (WinThreadObj == null)
                return null;

            return WinThreadObj;
        }
    }
}