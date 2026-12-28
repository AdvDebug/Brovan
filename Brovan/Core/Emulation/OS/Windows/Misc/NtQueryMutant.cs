using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryMutant : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                ulong MutantHandle = Instance.WinHelper.GetArg(0);
                MUTANT_INFORMATION_CLASS MutantInformationClass = (MUTANT_INFORMATION_CLASS)(uint)Instance.WinHelper.GetArg(1);
                ulong MutantInformation = Instance.WinHelper.GetArg(2);
                uint MutantInformationLength = (uint)Instance.WinHelper.GetArg(3);
                ulong ReturnLength = Instance.WinHelper.GetArg(4);

                return HandleQueryMutant(Instance, MutantHandle, MutantInformationClass, MutantInformation, MutantInformationLength, ReturnLength, true);
            }


            uint MutantHandle32 = (uint)Instance.WinHelper.GetArg(0);
            MUTANT_INFORMATION_CLASS MutantInformationClass32 = (MUTANT_INFORMATION_CLASS)Instance.WinHelper.GetArg(1);
            uint MutantInformation32 = (uint)Instance.WinHelper.GetArg(2);
            uint MutantInformationLength32 = (uint)Instance.WinHelper.GetArg(3);
            uint ReturnLength32 = (uint)Instance.WinHelper.GetArg(4);

            return HandleQueryMutant(Instance, MutantHandle32, MutantInformationClass32, MutantInformation32, MutantInformationLength32, ReturnLength32, false);
        }

        private static NTSTATUS HandleQueryMutant(BinaryEmulator Instance, ulong MutantHandle, MUTANT_INFORMATION_CLASS MutantInformationClass, ulong MutantInformation, uint MutantInformationLength, ulong ReturnLength, bool Is64Bit)
        {
            if (ReturnLength != 0 && !Instance.IsRegionMapped(ReturnLength, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(MutantHandle, AccessMask.MutantQueryState, out WinMutex Mutex);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            uint RequiredSize;
            if (MutantInformationClass == MUTANT_INFORMATION_CLASS.MutantBasicInformation)
                RequiredSize = (uint)Marshal.SizeOf<MUTANT_BASIC_INFORMATION>();
            else if (MutantInformationClass == MUTANT_INFORMATION_CLASS.MutantOwnerInformation)
                RequiredSize = Is64Bit ? 16u : 8u;
            else
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            // A shared mutex writes its outputs once the home answered, so a lost home leaves them alone.
            WinSharedMutex? Proxy = Mutex as WinSharedMutex;
            if (Proxy == null && ReturnLength != 0 && !Instance._emulator.WriteMemory(ReturnLength, RequiredSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (MutantInformationLength < RequiredSize)
                return Proxy != null && ReturnLength != 0 && !Instance._emulator.WriteMemory(ReturnLength, RequiredSize)
                    ? NTSTATUS.STATUS_ACCESS_VIOLATION
                    : NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (MutantInformation == 0 || !Instance.IsRegionMapped(MutantInformation, RequiredSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Proxy != null)
            {
                return SharedObjectClient.Call(Instance, SessionOperation.ObjectQuery, Proxy, 16, (Instance, Call, Status, _, Answer) =>
                {
                    if (Status != NTSTATUS.STATUS_SUCCESS || Call.CallerGone)
                        return Status;

                    if (!SharedObjectHome.TryDecodeMutexState(Answer, out SharedMutexState Shared))
                        return NTSTATUS.STATUS_UNSUCCESSFUL;

                    if (ReturnLength != 0 && !Instance._emulator.WriteMemory(ReturnLength, RequiredSize))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    return Write(Instance, MutantInformationClass, Shared, MutantInformation, Is64Bit);
                });
            }

            uint CurrentThreadId = Instance.CurrentThread?.ThreadId ?? 0;
            SharedMutexState State = new SharedMutexState(Mutex.SignalState, CurrentThreadId != 0 && Mutex.OwnerThreadId == CurrentThreadId, Mutex.Abandoned,
                Mutex.OwnerThreadId != 0 ? Instance.WinHelper.PID : 0, Mutex.OwnerThreadId);
            return Write(Instance, MutantInformationClass, State, MutantInformation, Is64Bit);
        }

        private static NTSTATUS Write(BinaryEmulator Instance, MUTANT_INFORMATION_CLASS MutantInformationClass, in SharedMutexState State, ulong MutantInformation, bool Is64Bit)
        {
            if (MutantInformationClass == MUTANT_INFORMATION_CLASS.MutantBasicInformation)
            {
                MUTANT_BASIC_INFORMATION Information = new MUTANT_BASIC_INFORMATION
                {
                    CurrentCount = State.CurrentCount,
                    OwnedByCaller = State.OwnedByCaller ? (byte)1 : (byte)0,
                    AbandonedState = State.Abandoned ? (byte)1 : (byte)0
                };

                return StructSerializer.WriteStruct(Instance, MutantInformation, Information).Success ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if (Is64Bit)
            {
                if (!Instance._emulator.WriteMemory(MutantInformation, (ulong)State.OwnerProcessId))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if (!Instance._emulator.WriteMemory(MutantInformation + 8, (ulong)State.OwnerThreadId))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }
            else
            {
                if (!Instance._emulator.WriteMemory(MutantInformation, State.OwnerProcessId))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if (!Instance._emulator.WriteMemory(MutantInformation + 4, State.OwnerThreadId))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
