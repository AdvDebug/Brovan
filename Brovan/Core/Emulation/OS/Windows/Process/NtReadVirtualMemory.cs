using System;
using System.Buffers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtReadVirtualMemory : IWinSyscall
    {
        // MmCopyVirtualMemory copies nothing from a source chunk of this size it cannot lock whole.
        internal const uint CopyChunkBytes = 0xE000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Read(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2), Instance.WinHelper.GetArg(3), Instance.WinHelper.GetArg(4), (uint)Instance.WinHelper.PointerSize);
        }

        internal static NTSTATUS Read(BinaryEmulator Instance, ulong ProcessHandle, ulong BaseAddress, ulong Buffer, ulong NumberOfBytesToRead, ulong BytesReadPtr, uint BytesReadSize)
        {
            if (!IsValidRequest(Instance, BaseAddress, Buffer, NumberOfBytesToRead, BytesReadPtr, BytesReadSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT does not check the handle for an empty request.
            ulong Copied = 0;
            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            if (NumberOfBytesToRead != 0)
            {
                // NT wants PROCESS_VM_READ for a read. PROCESS_VM_OPERATION belongs to write and protect.
                Status = Instance.WinHelper.ResolveProcessHandle(ProcessHandle, AccessMask.ProcessVMRead, out WinProcess Process);
                if (Status == NTSTATUS.STATUS_SUCCESS && !Instance.WinHelper.IsOwnProcess(Process))
                    return ReadRemote(Instance, Process, BaseAddress, new CopyRequest(Buffer, NumberOfBytesToRead, BytesReadPtr, BytesReadSize));

                if (Status == NTSTATUS.STATUS_SUCCESS)
                    Status = CopyLocal(Instance, BaseAddress, Buffer, NumberOfBytesToRead, out Copied);
            }

            WriteCount(Instance, BytesReadPtr, Copied, BytesReadSize);
            return Status;
        }

        internal readonly record struct CopyRequest(ulong Buffer, ulong Length, ulong CountPtr, uint CountSize);

        // NT rejects these before it looks at the handle (MiReadWriteVirtualMemory).
        internal static bool IsValidRequest(BinaryEmulator Instance, ulong BaseAddress, ulong Buffer, ulong Length, ulong CountPtr, uint CountSize)
        {
            const ulong HighestUserAddress = NtWow64GetNativeSystemInformation.NativeMaximumUserModeAddress;
            ulong LastOffset = Length == 0 ? 0 : Length - 1;
            if (BaseAddress + LastOffset < BaseAddress || BaseAddress + LastOffset > HighestUserAddress)
                return false;
            if (Buffer + LastOffset < Buffer || Buffer + LastOffset > HighestUserAddress)
                return false;
            return CountPtr == 0 || Instance.IsAccessible(CountPtr, CountSize, true);
        }

        internal static NTSTATUS CopyLocal(BinaryEmulator Instance, ulong Source, ulong Destination, ulong Length, out ulong Copied)
        {
            Copied = 0;
            byte[] Rented = ArrayPool<byte>.Shared.Rent((int)Math.Min(Length, CopyChunkBytes));

            try
            {
                while (Copied < Length)
                {
                    uint Chunk = (uint)Math.Min(Length - Copied, CopyChunkBytes);
                    Span<byte> Data = Rented.AsSpan(0, (int)Chunk);

                    if (Instance.AccessibleLength(Source + Copied, Chunk, false) < Chunk || !Instance._emulator.ReadMemory(Source + Copied, Data))
                        return NTSTATUS.STATUS_PARTIAL_COPY;

                    ulong Writable = Instance.AccessibleLength(Destination + Copied, Chunk, true);
                    if (Writable != 0 && !Instance._emulator.WriteMemory(Destination + Copied, Data.Slice(0, (int)Writable)))
                        return NTSTATUS.STATUS_PARTIAL_COPY;

                    Copied += Writable;
                    if (Writable < Chunk)
                        return NTSTATUS.STATUS_PARTIAL_COPY;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS ReadRemote(BinaryEmulator Instance, WinProcess Process, ulong BaseAddress, in CopyRequest Request)
        {
            if (Process.Remote != null)
                return RemoteCalls.Start(Instance, new RemoteRead(Process.Remote, BaseAddress, Request));

            WriteCount(Instance, Request.CountPtr, 0, Request.CountSize);
            return NTSTATUS.STATUS_INVALID_CID;
        }

        private sealed class RemoteRead : RemoteCall
        {
            private readonly ulong BaseAddress;
            private readonly CopyRequest Request;
            private ulong Copied;

            internal RemoteRead(RemoteGuestProcess Target, ulong BaseAddress, in CopyRequest Request)
                : base(Target, SessionOperation.ReadMemory, BaseAddress, 0, Array.Empty<byte>(), (int)Math.Min(Request.Length, CopyChunkBytes))
            {
                this.BaseAddress = BaseAddress;
                this.Request = Request;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PARTIAL_COPY;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                if (LostThread)
                    return NTSTATUS.STATUS_CANCELLED;

                NTSTATUS Final = TakeChunk(Instance, StatusOf(Outcome, Status), Answer);
                if (Final == NTSTATUS.STATUS_SUCCESS && Copied < Request.Length)
                {
                    AskAgain(BaseAddress + Copied, Array.Empty<byte>(), (int)Math.Min(Request.Length - Copied, CopyChunkBytes));
                    return Final;
                }

                WriteCount(Instance, Request.CountPtr, Copied, Request.CountSize);
                return Final;
            }

            private NTSTATUS TakeChunk(BinaryEmulator Instance, NTSTATUS Status, ReadOnlySpan<byte> Answer)
            {
                if (Status != NTSTATUS.STATUS_SUCCESS || Answer.Length < Output.Length)
                    return Copied == 0 && Status != NTSTATUS.STATUS_SUCCESS ? Status : NTSTATUS.STATUS_PARTIAL_COPY;

                ulong Writable = Instance.AccessibleLength(Request.Buffer + Copied, (ulong)Answer.Length, true);
                if (Writable != 0 && !Instance._emulator.WriteMemory(Request.Buffer + Copied, Answer.Slice(0, (int)Writable)))
                    return NTSTATUS.STATUS_PARTIAL_COPY;

                Copied += Writable;
                return Writable < (ulong)Answer.Length ? NTSTATUS.STATUS_PARTIAL_COPY : NTSTATUS.STATUS_SUCCESS;
            }
        }

        internal static void WriteCount(BinaryEmulator Instance, ulong CountPtr, ulong Count, uint CountSize)
        {
            if (CountPtr != 0)
                Instance._emulator.WriteMemory(CountPtr, Count, CountSize);
        }
    }
}
