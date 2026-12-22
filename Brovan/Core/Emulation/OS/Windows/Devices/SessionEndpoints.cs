using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // One TCP or UDP endpoint of a guest process, in the form it crosses to another process of the session.
    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct SessionEndpoint
    {
        internal const int NameBytes = 28;

        [InlineArray(2 * NameBytes)]
        internal struct NamePair
        {
            private byte First;
        }

        // The local and the remote SOCKADDR_INET.
        internal NamePair Names;

        // MIB_TCP_STATE, 0 for UDP.
        internal uint State;

        // The process that asked fills it in.
        internal uint ProcessId;
        internal long CreatedAt;
        internal bool DualStack;
        internal bool ChosenPort;

        [UnscopedRef]
        internal readonly ReadOnlySpan<byte> Local => ((ReadOnlySpan<byte>)Names).Slice(0, NameBytes);

        [UnscopedRef]
        internal readonly ReadOnlySpan<byte> Remote => ((ReadOnlySpan<byte>)Names).Slice(NameBytes, NameBytes);
    }

    // The endpoints of the whole session. Each process knows its own (AfdDevice.ListEndpoints), and the others are asked.
    internal static class SessionEndpoints
    {
        private static readonly int RecordBytes = Unsafe.SizeOf<SessionEndpoint>();

        // Call it before any output, because a parked call starts again from the top.
        internal static bool TryCollect(BinaryEmulator Instance, ProtocolType Protocol, out List<SessionEndpoint> Endpoints, out NTSTATUS Parked)
        {
            Parked = NTSTATUS.STATUS_SUCCESS;
            Task<List<SessionEndpoint>> Others = Instance.WinHelper.TakeRetriedHostWork<Task<List<SessionEndpoint>>>();
            if (Others == null)
            {
                Query Asked = new Query(Protocol);
                Asked.Start(Instance);
                Others = Asked.Answered;
                if (!Others.IsCompleted && Instance.WinHelper.TryRetrySyscallWhenDone(Others))
                {
                    Endpoints = null;
                    Parked = NTSTATUS.STATUS_PENDING;
                    return false;
                }
            }

            Endpoints = Others.IsCompletedSuccessfully ? Others.Result : new List<SessionEndpoint>();
            int Own = Endpoints.Count;
            AfdDevice.ListEndpoints(Instance, Protocol, 0, int.MaxValue, Endpoints);
            foreach (ref SessionEndpoint Endpoint in CollectionsMarshal.AsSpan(Endpoints).Slice(Own))
                Endpoint.ProcessId = Instance.WinHelper.OwnProcess.PID;

            return true;
        }

        // Serves SessionOperation.ListEndpoints. The result is the first endpoint of the next page, or 0 at the end.
        internal static NTSTATUS Serve(BinaryEmulator Instance, ulong Protocol, ulong First, Span<byte> Output, out ulong Next, out int Length)
        {
            Next = 0;
            Length = 0;
            if (Protocol is not ((ulong)ProtocolType.Tcp or (ulong)ProtocolType.Udp) || First > int.MaxValue)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            List<SessionEndpoint> Page = new();
            Next = (ulong)AfdDevice.ListEndpoints(Instance, (ProtocolType)Protocol, (int)First, Output.Length / RecordBytes, Page);
            ReadOnlySpan<byte> Records = MemoryMarshal.AsBytes(CollectionsMarshal.AsSpan(Page));
            Records.CopyTo(Output);
            Length = Records.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class Query : SessionQuery<SessionEndpoint>
        {
            private readonly ProtocolType Protocol;

            internal Query(ProtocolType Protocol)
            {
                this.Protocol = Protocol;
            }

            protected override SessionOperation Operation => SessionOperation.ListEndpoints;

            protected override ulong Subject => (ulong)Protocol;

            protected override ulong Take(uint ProcessId, ulong Result, ReadOnlySpan<byte> Page)
            {
                foreach (SessionEndpoint Record in MemoryMarshal.Cast<byte, SessionEndpoint>(Page))
                {
                    if (Answers.Count == MemoryBudget.SessionEndpoints)
                        return 0;

                    Answers.Add(Record with { ProcessId = ProcessId });
                }

                return Result;
            }
        }
    }
}
