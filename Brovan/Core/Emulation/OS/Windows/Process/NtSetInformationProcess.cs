using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtSetInformationProcess : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            PROCESSINFOCLASS InfoClass = (PROCESSINFOCLASS)Instance.WinHelper.GetArg(1);
            ulong ProcessInformation = Instance.WinHelper.GetArg(2);
            uint ProcessInformationLength = (uint)Instance.WinHelper.GetArg(3);

            // NT does not look up the handle for these classes.
            if (InfoClass == PROCESSINFOCLASS.ProcessThreadStackAllocation)
                return AllocateThreadStack(Instance, ProcessHandle, ProcessInformation, ProcessInformationLength);
            if (InfoClass == PROCESSINFOCLASS.ProcessTlsInformation)
                return ReplaceThreadTls(Instance, ProcessHandle, ProcessInformation, ProcessInformationLength);
            if (InfoClass == PROCESSINFOCLASS.ProcessExecuteFlags)
                return SetExecuteOptions(Instance, ProcessHandle, ProcessInformation, ProcessInformationLength);

            NTSTATUS Status = Instance.WinHelper.ResolveProcessHandle(ProcessHandle, AccessMask.ProcessSetInformation, out WinProcess Target);
            if (Status == NTSTATUS.STATUS_ACCESS_DENIED)
                Status = Instance.WinHelper.ResolveProcessHandle(ProcessHandle, AccessMask.ProcessSetLimitedInformation, out Target);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // kernelbase treats a failure here as fatal. Only the priority class of another process is modelled.
            if (!Instance.WinHelper.IsOwnProcess(Target))
            {
                if (InfoClass == PROCESSINFOCLASS.ProcessPriorityClass || InfoClass == PROCESSINFOCLASS.ProcessPriorityClassEx)
                    return SetPriorityClass(Instance, Target, ProcessInformation, ProcessInformationLength, InfoClass == PROCESSINFOCLASS.ProcessPriorityClassEx);

                return NTSTATUS.STATUS_SUCCESS;
            }

            switch (InfoClass)
            {
                case PROCESSINFOCLASS.ProcessDefaultHardErrorMode:
                    if (ProcessInformationLength >= sizeof(uint) && Instance.IsRegionMapped(ProcessInformation, sizeof(uint)))
                        Instance.WinHelper.DefaultHardErrorMode = Instance.ReadMemoryUInt(ProcessInformation);

                    return NTSTATUS.STATUS_SUCCESS;

                case PROCESSINFOCLASS.ProcessPriorityClass:
                    return SetPriorityClass(Instance, Target, ProcessInformation, ProcessInformationLength, false);

                case PROCESSINFOCLASS.ProcessPriorityClassEx:
                    return SetPriorityClass(Instance, Target, ProcessInformation, ProcessInformationLength, true);

                // Needs SeDebugPrivilege.
                case PROCESSINFOCLASS.ProcessBreakOnTermination:
                    if (ProcessInformationLength != sizeof(uint))
                        return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
                    return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

                case PROCESSINFOCLASS.ProcessDebugFlags:
                    if (ProcessInformationLength != sizeof(uint))
                        return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                    if (!Instance.IsRegionMapped(ProcessInformation, sizeof(uint)))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    Instance.WinHelper.ProcessDebugFlags = Instance.ReadMemoryUInt(ProcessInformation) & 1;
                    return NTSTATUS.STATUS_SUCCESS;

                case PROCESSINFOCLASS.ProcessAffinityMask:
                    return SetAffinityMask(Instance, ProcessInformation, ProcessInformationLength);

                case PROCESSINFOCLASS.ProcessDebugPort:
                case PROCESSINFOCLASS.ProcessPriorityBoost:
                case PROCESSINFOCLASS.ProcessIoPriority:
                case PROCESSINFOCLASS.ProcessAffinityUpdateMode:
                case PROCESSINFOCLASS.ProcessTokenVirtualizationEnabled:
                case PROCESSINFOCLASS.ProcessConsoleHostProcess:
                case PROCESSINFOCLASS.ProcessFaultInformation:
                case PROCESSINFOCLASS.ProcessHandleCheckingMode:
                case PROCESSINFOCLASS.ProcessRaiseUMExceptionOnInvalidHandleClose:
                    return NTSTATUS.STATUS_SUCCESS;

                case PROCESSINFOCLASS.ProcessInstrumentationCallback:
                    return HandleProcessInstrumentationCallback(Instance, ProcessInformation, ProcessInformationLength);

                default:
                    if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                        Instance.TriggerEventMessage($"[!] NtSetInformationProcess: {InfoClass} (0x{(uint)InfoClass:X}) not implemented.", LogFlags.Syscall);
                    return NTSTATUS.STATUS_SUCCESS;
            }
        }

        // KeSetExecuteOptions.
        private static NTSTATUS SetExecuteOptions(BinaryEmulator Instance, ulong ProcessHandle, ulong Information, uint Length)
        {
            const uint Permanent = 0x8;
            const uint AtlThunkAndImageDispatchEnable = 0x30;
            const uint Valid = 0x7F;
            const uint Mode = WinSysHelper.ExecuteOptionDisable | WinSysHelper.ExecuteOptionEnable;

            if (Length != sizeof(uint))
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            Span<byte> Captured = stackalloc byte[sizeof(uint)];
            if (!Instance.ReadMemory(Information, Captured))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            uint Options = BinaryPrimitives.ReadUInt32LittleEndian(Captured);

            if (!HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle) || (Options & ~Valid) != 0
                || Instance._binary.Architecture != BinaryArchitecture.x86)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Current = Instance.WinHelper.ExecuteOptions;
            if ((Current & Permanent) != 0)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Current &= (Options & WinSysHelper.ExecuteOptionDisable) != 0 ? ~Mode : ~WinSysHelper.ExecuteOptionDisable;
            Current |= Options;
            if ((Current & WinSysHelper.ExecuteOptionEnable) != 0)
                Current |= AtlThunkAndImageDispatchEnable;
            Instance.WinHelper.ExecuteOptions = Current;

            if ((Options & Mode) == WinSysHelper.ExecuteOptionDisable)
                Instance.RevokeExecuteGrants();
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The _EX form puts a node and three reserved ULONGs in front (MmAllocateUserStack).
        private static NTSTATUS AllocateThreadStack(BinaryEmulator Instance, ulong ProcessHandle, ulong Information, uint Length)
        {
            const uint ExtendedHeaderSize = 16;
            const uint HighestNode = 0x40;

            if (!HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Width = (uint)Instance.WinHelper.PointerSize;
            uint InfoSize = 3 * Width;
            bool Extended = Length == ExtendedHeaderSize + InfoSize;
            if (!Extended && Length != InfoSize)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            Span<byte> Captured = stackalloc byte[(int)(ExtendedHeaderSize + 3 * sizeof(ulong))];
            Captured = Captured.Slice(0, (int)Length);
            if (!Instance.IsAccessible(Information, Length, false) || !Instance.ReadMemory(Information, Captured))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Extended)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(Captured) > HighestNode
                    || BinaryPrimitives.ReadUInt32LittleEndian(Captured.Slice(4)) != 0
                    || BinaryPrimitives.ReadUInt64LittleEndian(Captured.Slice(8)) != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Captured = Captured.Slice((int)ExtendedHeaderSize);
                Information += ExtendedHeaderSize;
            }

            ulong ReserveSize = Width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Captured) : BinaryPrimitives.ReadUInt32LittleEndian(Captured);
            ulong ZeroBits = Width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Captured.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Captured.Slice(4));
            if (ReserveSize == 0 || !NtAllocateVirtualMemory.TryGetZeroBitsLimit(ZeroBits, out ulong Highest))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NtAllocateVirtualMemory.AddressRequirements Requirements = NtAllocateVirtualMemory.AddressRequirements.None;
            Requirements.Highest = Highest;
            ulong StackBase = 0;
            NTSTATUS Status = NtAllocateVirtualMemory.Allocate(Instance, ref StackBase, ref ReserveSize, NtAllocateVirtualMemory.MemReserve, WinSysHelper.PAGE_READWRITE, Requirements);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // NT keeps the reservation when StackBase cannot be written.
            ulong StackBasePtr = Information + 2 * Width;
            if (!Instance.IsAccessible(StackBasePtr, Width, true) || !Instance.WinHelper.WritePointer(StackBasePtr, StackBase))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // PROCESS_PRIORITY_CLASS is Foreground, PriorityClass. PROCESS_PRIORITY_CLASS_EX is a USHORT of valid bits,
        // PriorityClass, Foreground.
        private static NTSTATUS SetPriorityClass(BinaryEmulator Instance, WinProcess Process, ulong ProcessInformation, uint ProcessInformationLength, bool Extended)
        {
            const byte PriorityClassRealtime = 4;
            const uint PriorityClassValid = 0x2;
            uint Length = Extended ? 4u : 2u;

            if (ProcessInformationLength != Length)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsRegionMapped(ProcessInformation, Length))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            byte PriorityClass;
            if (Extended)
            {
                uint Value = Instance.ReadMemoryUInt(ProcessInformation);
                if ((Value & PriorityClassValid) == 0)
                    return NTSTATUS.STATUS_SUCCESS;

                PriorityClass = (byte)(Value >> 16);
            }
            else
            {
                PriorityClass = (byte)(Instance._emulator.ReadMemoryUShort(ProcessInformation) >> 8);
            }

            if (PriorityClass < 1 || PriorityClass > 6)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // Needs SeIncreaseBasePriorityPrivilege. kernelbase then falls back to HIGH.
            if (PriorityClass == PriorityClassRealtime)
                return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

            Process.PriorityClass = PriorityClass;
            if (!Instance.WinHelper.IsOwnProcess(Process))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.WinHelper.CurrentPriority = WinSysHelper.PriorityClassBase(PriorityClass);

            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Thread != null && Thread.State != EmulatedThreadState.Terminated)
                    Instance.WinHelper.ApplyThreadBasePriority(Thread);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS SetAffinityMask(BinaryEmulator Instance, ulong ProcessInformation, uint ProcessInformationLength)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if (ProcessInformationLength != PointerSize)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsRegionMapped(ProcessInformation, PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Mask = Instance.WinHelper.ReadPointer(ProcessInformation);
            if (Mask == 0 || (Mask & ~Instance.WinHelper.ActiveProcessorMask) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Instance.WinHelper.ProcessAffinityMask = Mask;
            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Thread != null)
                    Instance.SetThreadAffinity(Thread, Mask);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS HandleProcessInstrumentationCallback(BinaryEmulator Instance, ulong ProcessInformation, uint ProcessInformationLength)
        {
            ulong Callback;

            // The legacy form passes a pointer to the callback address.
            if (ProcessInformationLength == 8)
            {
                if (!Instance.IsRegionMapped(ProcessInformation, 8))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Callback = Instance.ReadMemoryULong(ProcessInformation);
            }
            else if (ProcessInformationLength == 16)
            {
                if (!Instance.IsRegionMapped(ProcessInformation, 16))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                uint Version = Instance.ReadMemoryUInt(ProcessInformation + 0x00);
                uint Reserved = Instance.ReadMemoryUInt(ProcessInformation + 0x04);
                if (Version != 0 || Reserved != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Callback = Instance.ReadMemoryULong(ProcessInformation + 0x08);
            }
            else
            {
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;
            }

            WinProcess CurrentProcess = Instance.WinHelper.OwnProcess;
            if (CurrentProcess != null)
                CurrentProcess.InstrumentationCallback = Callback;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[!] NtSetInformationProcess: ProcessInstrumentationCallback=0x{Callback:X}.", LogFlags.Syscall);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS ReplaceThreadTls(BinaryEmulator Instance, ulong ProcessHandle, ulong Information, uint Length)
        {
            const uint ReplaceIndex = 0;
            const uint ReplaceVector = 1;
            const uint EntryAssigned = 2;
            const uint HeaderSize = 0x10;
            WinSysHelper Helper = Instance.WinHelper;
            uint PointerSize = (uint)Helper.PointerSize;
            uint EntrySize = PointerSize * 3;
            bool Wow64 = PointerSize == 4;

            if (!HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Wow64 && (Length < HeaderSize + EntrySize || (Length - HeaderSize) % EntrySize != 0))
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            Span<byte> Header = stackalloc byte[(int)HeaderSize];
            if (!Instance.ReadMemory(Information, Header))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Header);
            uint Operation = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(4));
            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(8));
            uint Index = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(12));

            // wow64.dll checks the operation itself and takes the length from the count.
            if (Wow64 && Operation > ReplaceVector)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Operation > ReplaceVector || Flags > 1 || Count == 0 || (!Wow64 && Count != (Length - HeaderSize) / EntrySize))
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            // Flag 1 marks a WOW64 process.
            if (Flags != 0 && !Wow64)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Entry = Information + HeaderSize;
            ulong EntryBytes = (ulong)Count * EntrySize;
            if (EntryBytes > uint.MaxValue || Helper.ProbeForWrite(Entry, (uint)EntryBytes) != NTSTATUS.STATUS_SUCCESS)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            for (uint i = 0; i < Count; i++)
            {
                if (!Instance.ReadMemory(Entry + (ulong)i * EntrySize, Header.Slice(0, sizeof(uint))))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                if (BinaryPrimitives.ReadUInt32LittleEndian(Header) != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            foreach (EmulatedThread Thread in GetProcessTlsThreads(Instance))
            {
                if (Count == 0)
                    break;

                ulong VectorField = WinEmulatedThread.GetState(Thread).Teb + (Wow64 ? 0x2CUL : 0x58UL);
                if (!Helper.TryReadPointer(VectorField, out ulong Vector) || Vector == 0)
                    continue;

                if (!Helper.TryReadPointer(Entry + PointerSize, out ulong Data))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                ulong Old;
                if (Operation == ReplaceIndex)
                {
                    ulong Slot = Vector + (ulong)Index * PointerSize;
                    if (Helper.ProbeForWrite(Slot, PointerSize) != NTSTATUS.STATUS_SUCCESS || !Helper.TryReadPointer(Slot, out Old) || !Helper.WritePointer(Slot, Data))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }
                else
                {
                    // ntdll points the field at itself until the thread has a vector.
                    Old = Vector == VectorField ? 0 : Vector;
                    ulong CopyBytes = Old == 0 ? 0 : (ulong)Index * PointerSize;
                    if (CopyBytes > uint.MaxValue || Helper.ProbeForWrite(Data, (uint)CopyBytes) != NTSTATUS.STATUS_SUCCESS)
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    for (ulong Offset = 0; Offset < CopyBytes; Offset += PointerSize)
                    {
                        if (!Helper.TryReadPointer(Vector + Offset, out ulong Value) || !Helper.WritePointer(Data + Offset, Value))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;
                    }

                    if (!Helper.WritePointer(VectorField, Data) || !Helper.WritePointer(Entry + PointerSize * 2, Thread.ThreadId))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }

                if (!Helper.WritePointer(Entry + PointerSize, Old) || !Instance._emulator.WriteMemory(Entry, EntryAssigned))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Entry += EntrySize;
                Count--;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private List<EmulatedThread> GetProcessTlsThreads(BinaryEmulator Instance)
        {
            List<EmulatedThread> Threads = new List<EmulatedThread>();

            if (Instance.CurrentThreadId >= 0 && Instance.Threads.TryGetValue((uint)Instance.CurrentThreadId, out EmulatedThread CurrentThread) &&
                CurrentThread != null && CurrentThread.State != EmulatedThreadState.Terminated)
            {
                Threads.Add(CurrentThread);
            }

            foreach (KeyValuePair<uint, EmulatedThread> Pair in Instance.Threads.OrderBy(Thread => Thread.Key))
            {
                EmulatedThread Thread = Pair.Value;
                if (Thread == null || Thread.State == EmulatedThreadState.Terminated)
                    continue;

                if (Instance.CurrentThreadId >= 0 && Thread.ThreadId == (uint)Instance.CurrentThreadId)
                    continue;

                Threads.Add(Thread);
            }

            return Threads;
        }
    }
}
