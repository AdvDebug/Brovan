using System.Buffers.Binary;
using Brovan.Core.Emulation.Guests;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// Serves what other members ask this one to run in its own address space. Driven from the scheduler, so a
    /// request lands between thread slices rather than inside one.
    /// </summary>
    internal static class RemoteProcessRequests
    {
        internal static void Drain(BinaryEmulator Instance)
        {
            while (GuestSessionMailbox.TryReceive(out MemberIncarnation Sender, out SessionOperation Operation, out ulong Address, out ulong Argument, out int Length, out Span<byte> Payload))
            {
                NTSTATUS Status;
                ulong Result = 0;
                int OutputLength = 0;
                Made Made = default;

                try
                {
                    Status = Execute(Instance, Sender, Operation, Address, Argument, Length, Payload.Slice(0, Length), Payload, out Result, out OutputLength, out Made);
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"[RemoteProcessRequests] {Operation} failed: {Ex.Message}");
                    Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                }

                if (GuestSessionMailbox.Complete(Status, Result, OutputLength))
                    continue;

                try
                {
                    if (Made.Kind != MadeKind.None)
                        Undo(Instance, Made);
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"[RemoteProcessRequests] Undoing {Operation} failed: {Ex.Message}");
                }
                finally
                {
                    GuestSessionMailbox.EndAbandoned();
                }
            }
        }

        private enum MadeKind : byte
        {
            None,
            Reservation,
            Thread,
            Handle,
            TakenHandle,
        }

        private readonly record struct Made(MadeKind Kind, ulong Value);

        private static void Undo(BinaryEmulator Instance, Made Made)
        {
            switch (Made.Kind)
            {
                // The thread has not run yet, because Execute, Complete and Undo run in one KernelLock hold.
                case MadeKind.Thread:
                    if (Instance.Threads.TryGetValue((uint)Made.Value, out EmulatedThread? Thread))
                        NtTerminateThread.TerminateOther(Instance, Thread, (uint)NTSTATUS.STATUS_CANCELLED);
                    return;

                case MadeKind.Handle:
                    Instance.WinHelper.CloseHandle(Made.Value);
                    return;

                case MadeKind.TakenHandle:
                    Instance.WinHelper.Taken.Release(Instance, Made.Value);
                    return;

                case MadeKind.Reservation:
                {
                    ulong BaseAddress = Made.Value;
                    ulong RegionSize = 0;
                    NTSTATUS Status = NtFreeVirtualMemory.Free(Instance, ref BaseAddress, ref RegionSize, NtFreeVirtualMemory.MemRelease);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        Utils.LogError($"[RemoteProcessRequests] Releasing a reservation at 0x{Made.Value:X} nobody took failed: {Status}.");
                    return;
                }
            }
        }

        /// <param name="Input">Shares memory with <paramref name="Output"/>. Read all of it before writing Output.</param>
        private static NTSTATUS Execute(
            BinaryEmulator Instance,
            in MemberIncarnation Sender,
            SessionOperation Operation,
            ulong Address,
            ulong Argument,
            int Length,
            ReadOnlySpan<byte> Input,
            Span<byte> Output,
            out ulong Result,
            out int OutputLength,
            out Made Made)
        {
            Result = 0;
            OutputLength = 0;
            Made = default;

            switch (Operation)
            {
                // One NtReadVirtualMemory source chunk, copied whole or not at all.
                case SessionOperation.ReadMemory:
                {
                    if (Length <= 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    if (Instance.AccessibleLength(Address, (ulong)Length, false) < (ulong)Length)
                        return NTSTATUS.STATUS_PARTIAL_COPY;

                    if (!Instance.ReadMemory(Address, Output.Slice(0, Length)))
                        return NTSTATUS.STATUS_PARTIAL_COPY;

                    OutputLength = Length;
                    Result = (ulong)Length;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.WriteMemory:
                {
                    if (Input.IsEmpty)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    ulong Writable = Instance.AccessibleLength(Address, (ulong)Input.Length, true);
                    if (Writable != 0 && !Instance._emulator.WriteMemory(Address, Input.Slice(0, (int)Writable)))
                        return NTSTATUS.STATUS_PARTIAL_COPY;

                    Result = Writable;
                    return Writable < (ulong)Input.Length ? NTSTATUS.STATUS_PARTIAL_COPY : NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.QueryMemory:
                {
                    NTSTATUS Status = NtQueryVirtualMemory.BuildBasicInformation(Instance, Address, out MEMORY_BASIC_INFORMATION Info);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    OutputLength = NtQueryVirtualMemory.CanonicalBasicInformationBytes;
                    Output.Slice(0, OutputLength).Clear();
                    NtQueryVirtualMemory.Serialize(Info, true, Output.Slice(0, OutputLength));
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.AllocateMemory:
                {
                    if (Input.Length < 32)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    ulong BaseAddress = Address;
                    ulong RegionSize = Argument;

                    NtAllocateVirtualMemory.AddressRequirements Requirements = new NtAllocateVirtualMemory.AddressRequirements
                    {
                        Lowest = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(8)),
                        Highest = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(16)),
                        Alignment = BinaryPrimitives.ReadUInt64LittleEndian(Input.Slice(24)),
                    };

                    NTSTATUS Status = NtAllocateVirtualMemory.Allocate(
                        Instance,
                        ref BaseAddress,
                        ref RegionSize,
                        BinaryPrimitives.ReadUInt32LittleEndian(Input),
                        BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(4)),
                        Requirements);

                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    // A commit inside an older reservation cannot be undone without the commit state it replaced.
                    if (NtAllocateVirtualMemory.MakesReservation(BinaryPrimitives.ReadUInt32LittleEndian(Input), Address))
                        Made = new Made(MadeKind.Reservation, BaseAddress);

                    OutputLength = sizeof(ulong);
                    BinaryPrimitives.WriteUInt64LittleEndian(Output, RegionSize);
                    Result = BaseAddress;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.FreeMemory:
                {
                    if (Input.Length < 4)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    ulong BaseAddress = Address;
                    ulong RegionSize = Argument;

                    NTSTATUS Status = NtFreeVirtualMemory.Free(Instance, ref BaseAddress, ref RegionSize, BinaryPrimitives.ReadUInt32LittleEndian(Input));
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    OutputLength = sizeof(ulong);
                    BinaryPrimitives.WriteUInt64LittleEndian(Output, RegionSize);
                    Result = BaseAddress;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ProtectMemory:
                {
                    if (Input.Length < 4)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    ulong BaseAddress = Address;
                    ulong RegionSize = Argument;

                    NTSTATUS Status = NtProtectVirtualMemory.Protect(Instance, ref BaseAddress, ref RegionSize, BinaryPrimitives.ReadUInt32LittleEndian(Input), out uint OldProtect);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    OutputLength = sizeof(ulong) + sizeof(uint);
                    BinaryPrimitives.WriteUInt64LittleEndian(Output, RegionSize);
                    BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(8), OldProtect);
                    Result = BaseAddress;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.CreateThread:
                {
                    if (Address == 0 || !Instance.IsRegionMapped(Address, 1))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    if (Instance.WinHelper?.OwnProcess?.Exiting == true)
                        return NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

                    ThreadTicket Ticket = ThreadTicket.Read(Input);
                    if (Instance.WinHelper?.RemoteThreads.TryAttach(Ticket) == false)
                        return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                    EmulatedThread Thread = Instance.Guest is WindowsGuest Guest
                        ? Guest.CreateEmulatedThread(Instance, Address, null, Argument, null, 8, 0, false)
                        : Instance.CreateEmulatedThread(Address, null, Argument, null);

                    if (Thread == null)
                        return NTSTATUS.STATUS_NO_MEMORY;

                    WinEmulatedThread.GetState(Thread).StarterTicket = Ticket;
                    Instance.WinHelper?.ApplyThreadBasePriority(Thread);
                    Made = new Made(MadeKind.Thread, Thread.ThreadId);
                    Result = Thread.ThreadId;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ReceiveHandle:
                {
                    if (Instance.WinHelper == null)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    NTSTATUS Applied = HandleTransfer.ApplyRecord(Instance, Input, HandleTransfer.Placement.NewValue, out ulong Handle);
                    if (Applied != NTSTATUS.STATUS_SUCCESS)
                        return Applied;

                    Made = new Made(MadeKind.Handle, Handle);
                    Result = Handle;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.TakeHandle:
                {
                    if (Instance.WinHelper == null)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    NTSTATUS Status = Instance.WinHelper.Taken.Take(Instance, Sender, Address, Argument, Output, out OutputLength, out Result);
                    if (Result != 0)
                        Made = new Made(MadeKind.TakenHandle, Result);
                    return Status;
                }

                case SessionOperation.QueryThread:
                {
                    if (Instance.WinHelper == null || !Instance.Threads.TryGetValue((uint)Address, out EmulatedThread Queried))
                        return NTSTATUS.STATUS_INVALID_CID;

                    OutputLength = NtQueryInformationThread.BasicInformation.Of(Instance, Queried).Pack(Output);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                // Argument is 1 for the whole window and 0 for its client area.
                case SessionOperation.QueryWindowArea:
                    return Instance.WinHelper == null ? NTSTATUS.STATUS_INVALID_HANDLE
                        : ForeignWindows.QueryArea(Instance, Address, Argument != 0, Output, out OutputLength);

                case SessionOperation.DrawWindow:
                    return Instance.WinHelper == null ? NTSTATUS.STATUS_INVALID_HANDLE
                        : Instance.WinHelper.ForeignWindows.Draw(Instance, Sender, Address, Argument != 0, Input);

                case SessionOperation.ChangeWindow:
                    return RemoteWindowChange.Receive(Instance, Address, (WindowChangeKind)Argument, Input, Output, out Result, out OutputLength);

                case SessionOperation.ShowFrame:
                    return Instance.WinHelper == null ? NTSTATUS.STATUS_INVALID_HANDLE : Instance.WinHelper.ForeignFrames.Receive(Sender, Address, (long)Argument, Input);

                case SessionOperation.FrameShown:
                    return Instance.WinHelper == null ? NTSTATUS.STATUS_INVALID_HANDLE : Instance.WinHelper.ForeignFrames.FrameShown(Sender, Address, (long)Argument);

                case SessionOperation.QueryConsole:
                    return Instance.WinHelper == null ? NTSTATUS.STATUS_NOT_SUPPORTED : ConsoleAttach.Answer(Instance, Output, out Result, out OutputLength);

                case SessionOperation.ReleaseTakenHandle:
                    Instance.WinHelper?.Taken.Release(Instance, Sender, Address);
                    return NTSTATUS.STATUS_SUCCESS;

                case SessionOperation.SetThreadToken:
                {
                    if (Instance.WinHelper == null)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    NTSTATUS Status = NtSetInformationThread.ReceiveImpersonationToken(Instance, Address, Argument, Input, out bool Kept);
                    Result = Kept ? 1UL : 0;
                    return Status;
                }

                case SessionOperation.OpenThreadToken:
                {
                    if (Instance.WinHelper == null)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    return NtOpenThreadToken.AnswerThreadToken(Instance, Address, Output, out OutputLength);
                }

                case SessionOperation.SendWindowMessage:
                    return RemoteWindowSend.Receive(Instance, Sender, Address, Argument, Input);

                case SessionOperation.AnswerWindowMessage:
                    return RemoteWindowSend.Answered(Instance, Sender, Address, Argument, Input);

                case SessionOperation.PostWindowMessages:
                    return RemoteWindowPost.Receive(Instance, Input, out Result);

                case SessionOperation.ResumeProcess:
                {
                    if (Instance.WinHelper == null || Address != Instance.WinHelper.InitialThreadId)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    Instance.ResumeSuspendedStart();
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ListEndpoints:
                {
                    if (Instance.WinHelper == null)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;

                    return SessionEndpoints.Serve(Instance, Address, Argument, Output, out Result, out OutputLength);
                }
            }

            if (SharedObjectHome.Serves(Operation))
                return SharedObjectHome.Serve(Instance, Sender, Operation, Address, Argument, Input, Output, out Result, out OutputLength);

            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }
    }
}
