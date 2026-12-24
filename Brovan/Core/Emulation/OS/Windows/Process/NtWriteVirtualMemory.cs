using System;
using System.Buffers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtWriteVirtualMemory : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Write(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2), Instance.WinHelper.GetArg(3), Instance.WinHelper.GetArg(4), (uint)Instance.WinHelper.PointerSize);
        }

        internal static NTSTATUS Write(BinaryEmulator Instance, ulong ProcessHandle, ulong BaseAddress, ulong Buffer, ulong NumberOfBytesToWrite, ulong BytesWrittenPtr, uint BytesWrittenSize)
        {
            if (!NtReadVirtualMemory.IsValidRequest(Instance, BaseAddress, Buffer, NumberOfBytesToWrite, BytesWrittenPtr, BytesWrittenSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT does not check the handle for an empty request.
            ulong Copied = 0;
            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            if (NumberOfBytesToWrite != 0)
            {
                Status = Instance.WinHelper.ResolveProcessHandle(ProcessHandle, AccessMask.ProcessVMWrite, out WinProcess Process);
                if (Status == NTSTATUS.STATUS_SUCCESS && !Instance.WinHelper.IsOwnProcess(Process))
                    return WriteRemote(Instance, Process, BaseAddress, new NtReadVirtualMemory.CopyRequest(Buffer, NumberOfBytesToWrite, BytesWrittenPtr, BytesWrittenSize));

                if (Status == NTSTATUS.STATUS_SUCCESS)
                    Status = NtReadVirtualMemory.CopyLocal(Instance, Buffer, BaseAddress, NumberOfBytesToWrite, out Copied);
            }

            NtReadVirtualMemory.WriteCount(Instance, BytesWrittenPtr, Copied, BytesWrittenSize);
            return Status;
        }

        private static NTSTATUS WriteRemote(BinaryEmulator Instance, WinProcess Process, ulong BaseAddress, in NtReadVirtualMemory.CopyRequest Request)
        {
            NTSTATUS Status = NTSTATUS.STATUS_INVALID_CID;
            if (Process.Remote != null)
            {
                Status = NTSTATUS.STATUS_PARTIAL_COPY;
                if (TryReadChunk(Instance, Request, 0, out byte[] First))
                    return RemoteCalls.Start(Instance, new RemoteWrite(Process.Remote, BaseAddress, Request, First));
            }

            NtReadVirtualMemory.WriteCount(Instance, Request.CountPtr, 0, Request.CountSize);
            return Status;
        }

        private static bool TryReadChunk(BinaryEmulator Instance, in NtReadVirtualMemory.CopyRequest Request, ulong Copied, out byte[] Chunk)
        {
            Chunk = new byte[(int)Math.Min(Request.Length - Copied, NtReadVirtualMemory.CopyChunkBytes)];
            ulong Source = Request.Buffer + Copied;
            return Instance.AccessibleLength(Source, (ulong)Chunk.Length, false) == (ulong)Chunk.Length && Instance._emulator.ReadMemory(Source, Chunk.AsSpan());
        }

        // The source is read again for each chunk, when the chunk goes out.
        private sealed class RemoteWrite : RemoteCall
        {
            private readonly ulong BaseAddress;
            private readonly NtReadVirtualMemory.CopyRequest Request;
            private ulong Copied;

            internal RemoteWrite(RemoteGuestProcess Target, ulong BaseAddress, in NtReadVirtualMemory.CopyRequest Request, byte[] First)
                : base(Target, SessionOperation.WriteMemory, BaseAddress, 0, First, 0)
            {
                this.BaseAddress = BaseAddress;
                this.Request = Request;
            }

            internal override NTSTATUS ExitedStatus => NTSTATUS.STATUS_PARTIAL_COPY;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                if (LostThread)
                    return NTSTATUS.STATUS_CANCELLED;

                NTSTATUS Final = StatusOf(Outcome, Status);
                ulong Written = Outcome == MailboxOutcome.Answered ? Math.Min(Result, (ulong)Input.Length) : 0;
                Copied += Written;
                if (Final != NTSTATUS.STATUS_SUCCESS || Written < (ulong)Input.Length)
                    Final = Copied == 0 && Final != NTSTATUS.STATUS_SUCCESS ? Final : NTSTATUS.STATUS_PARTIAL_COPY;

                if (Final == NTSTATUS.STATUS_SUCCESS && Copied < Request.Length)
                {
                    if (TryReadChunk(Instance, Request, Copied, out byte[] Next))
                    {
                        AskAgain(BaseAddress + Copied, Next, 0);
                        return Final;
                    }

                    Final = NTSTATUS.STATUS_PARTIAL_COPY;
                }

                NtReadVirtualMemory.WriteCount(Instance, Request.CountPtr, Copied, Request.CountSize);
                return Final;
            }
        }
    }
}
