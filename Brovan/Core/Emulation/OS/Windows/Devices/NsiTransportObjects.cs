using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net.Sockets;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The sizes match tcpip.sys 26100.1742, 26100.9711 and 26100.10248.
    internal sealed partial class NsiDevice
    {
        private const uint ObjectTransportStatistics = 0;
        private const uint ObjectTcpAll = 3;
        private const uint ObjectTcpConnections = 4;
        private const uint ObjectTcpListeners = 5;
        private const uint ObjectUdpEndpoints = 1;

        private const int TcpRowDynamicSize = 24;
        private const int TcpRowStaticSize = 32;
        private const int UdpRowDynamicSize = 32;
        private const int UdpRowStaticSize = 32;
        private const int TcpStatisticsDynamicSize = 104;
        private const int UdpStatisticsRwSize = 2;
        private const int UdpStatisticsDynamicSize = 48;

        private const uint TcpStateListen = 2;
        private const uint TcpStateEstablished = 5;
        private const uint TcpStateCloseWait = 8;

        // The settings of the TCP module, such as the keep-alive time at 8 and its interval at 12.
        private static readonly uint[] TcpSettings = { 0x01000001, 0x05000000, 7200000, 1000, 30, 5000, 120, 512, 3, 0xFFFFFFFE, 0, 0 };

        // The timeout algorithm, its least and its largest value, then the largest number of connections.
        private static readonly uint[] TcpLimits = { 4, 5, uint.MaxValue, uint.MaxValue, 0 };

        private static NsiObject TcpTableObject(uint Object) => new NsiObject
        {
            Module = TcpModuleGuid,
            Object = Object,
            KeySize = 2 * SessionEndpoint.NameBytes,
            DynamicSize = TcpRowDynamicSize,
            StaticSize = TcpRowStaticSize,
            ServesAll = true,
            Parameter = ParameterSupport.ThroughGetAll,
            KeyOrder = CompareKeyBytes,
            Transport = ProtocolType.Tcp,
            EndpointRows = (Endpoints, Now) => BuildTcpRows(Endpoints, Now, Object),
            Lookup = LookupTcpConnection,
        };

        private static NsiObject UdpTableObject() => new NsiObject
        {
            Module = UdpModuleGuid,
            Object = ObjectUdpEndpoints,
            KeySize = SessionEndpoint.NameBytes,
            DynamicSize = UdpRowDynamicSize,
            StaticSize = UdpRowStaticSize,
            ServesAll = true,
            EnumerateOnly = true,
            Parameter = ParameterSupport.ThroughGetAll,
            KeyOrder = CompareKeyBytes,
            Transport = ProtocolType.Udp,
            EndpointRows = BuildUdpRows,
        };

        private static NsiObject TcpStatisticsObject() => new NsiObject
        {
            Module = TcpModuleGuid,
            Object = ObjectTransportStatistics,
            KeySize = sizeof(ushort),
            RwSize = TcpSettings.Length * sizeof(uint),
            DynamicSize = TcpStatisticsDynamicSize,
            StaticSize = TcpLimits.Length * sizeof(uint),
            ServesAll = true,
            Parameter = ParameterSupport.ThroughGetAll,
            Transport = ProtocolType.Tcp,
            Lookup = LookupTcpStatistics,
        };

        private static NsiObject UdpStatisticsObject() => new NsiObject
        {
            Module = UdpModuleGuid,
            Object = ObjectTransportStatistics,
            KeySize = sizeof(ushort),
            RwSize = UdpStatisticsRwSize,
            DynamicSize = UdpStatisticsDynamicSize,
            ServesAll = true,
            Parameter = ParameterSupport.ThroughGetAll,
            Transport = ProtocolType.Udp,
            Rows = static (_, _) => Array.Empty<NsiRow>(),
            Lookup = LookupUdpStatistics,
        };

        private static NsiRow[] BuildTcpRows(List<SessionEndpoint> Endpoints, long Now, uint Object)
        {
            List<NsiRow> Rows = new List<NsiRow>(Endpoints.Count);
            foreach (SessionEndpoint Endpoint in Endpoints)
            {
                bool Listener = Endpoint.State == TcpStateListen;
                if (Object == ObjectTcpAll || Listener == (Object == ObjectTcpListeners))
                    Rows.Add(BuildTcpRow(Endpoint, Now));
            }

            return Rows.ToArray();
        }

        // The other fields of both blocks stay 0. They hold the window scales and values that iphlpapi does not read.
        private static NsiRow BuildTcpRow(SessionEndpoint Endpoint, long Now)
        {
            const long TicksPerMillisecond = 10000;

            bool Listener = Endpoint.State == TcpStateListen;
            byte[] Dynamic = new byte[TcpRowDynamicSize];
            Put(Dynamic, 0, Endpoint.State);
            if (!Listener)
                Put(Dynamic, 16, (uint)Math.Clamp((Now - Endpoint.CreatedAt) / TicksPerMillisecond, 0, uint.MaxValue));

            byte[] Static = new byte[TcpRowStaticSize];
            Static[0] = Listener ? (byte)0 : (byte)1;
            Static[3] = Listener && Endpoint.DualStack ? (byte)1 : (byte)0;
            Put(Static, 12, Endpoint.ProcessId);
            BinaryPrimitives.WriteInt64LittleEndian(Static.AsSpan(16), Endpoint.CreatedAt);
            return new NsiRow { Key = ((ReadOnlySpan<byte>)Endpoint.Names).ToArray(), Dynamic = Dynamic, Static = Static };
        }

        private static NsiRow[] BuildUdpRows(List<SessionEndpoint> Endpoints, long Now)
        {
            NsiRow[] Rows = new NsiRow[Endpoints.Count];
            for (int i = 0; i < Rows.Length; i++)
            {
                SessionEndpoint Endpoint = Endpoints[i];
                byte[] Dynamic = new byte[UdpRowDynamicSize];
                Endpoint.Remote.CopyTo(Dynamic);

                byte[] Static = new byte[UdpRowStaticSize];
                Put(Static, 0, Endpoint.ProcessId);
                Put(Static, 4, Endpoint.DualStack ? 1u : 0u);
                BinaryPrimitives.WriteInt64LittleEndian(Static.AsSpan(8), Endpoint.CreatedAt);
                Put(Static, 16, Endpoint.ChosenPort ? 1u : 0u);
                Rows[i] = new NsiRow { Key = Endpoint.Local.ToArray(), Dynamic = Dynamic, Static = Static };
            }

            return Rows;
        }

        // Every table finds every connection by its key, and none finds a listener.
        private static NTSTATUS LookupTcpConnection(NsiObject Object, BinaryEmulator Instance, in NsiSource Source, uint Action, ReadOnlySpan<byte> Key, out NsiRow Row)
        {
            Row = null;
            if (Action != ActionGetExact)
                return NTSTATUS.STATUS_NOT_IMPLEMENTED;

            foreach (SessionEndpoint Endpoint in Source.Endpoints)
            {
                if (Endpoint.State != TcpStateListen && Key.SequenceEqual(Endpoint.Names))
                {
                    Row = BuildTcpRow(Endpoint, Instance.GetEmulatedSystemTimeFileTimeUtc());
                    return NTSTATUS.STATUS_SUCCESS;
                }
            }

            return Object.MissStatus;
        }

        // Brovan counts the endpoints and no traffic, so the other counters stay 0.
        private static NTSTATUS LookupTcpStatistics(NsiObject Object, BinaryEmulator Instance, in NsiSource Source, uint Action, ReadOnlySpan<byte> Key, out NsiRow Row)
        {
            Row = null;
            if (Action != ActionGetExact)
                return NTSTATUS.STATUS_NOT_IMPLEMENTED;

            if (!TryCountFamily(Source.Endpoints, Key, out uint Total, out uint Established))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            byte[] Dynamic = new byte[TcpStatisticsDynamicSize];
            Put(Dynamic, 16, Established);
            Put(Dynamic, 52, Total);
            Row = new NsiRow { Key = Key.ToArray(), Rw = PackWords(TcpSettings), Dynamic = Dynamic, Static = PackWords(TcpLimits) };
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS LookupUdpStatistics(NsiObject Object, BinaryEmulator Instance, in NsiSource Source, uint Action, ReadOnlySpan<byte> Key, out NsiRow Row)
        {
            Row = null;
            if (Action != ActionGetExact)
                return NTSTATUS.STATUS_NO_MORE_ENTRIES;

            if (!TryCountFamily(Source.Endpoints, Key, out uint Total, out _))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            byte[] Dynamic = new byte[UdpStatisticsDynamicSize];
            Put(Dynamic, 24, Total);
            Row = new NsiRow { Key = Key.ToArray(), Rw = new byte[UdpStatisticsRwSize], Dynamic = Dynamic };
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool TryCountFamily(List<SessionEndpoint> Endpoints, ReadOnlySpan<byte> Family, out uint Total, out uint Established)
        {
            Total = 0;
            Established = 0;
            if (BinaryPrimitives.ReadUInt16LittleEndian(Family) is not ((ushort)AddressFamily.InterNetwork or (ushort)AddressFamily.InterNetworkV6))
                return false;

            foreach (SessionEndpoint Endpoint in Endpoints)
            {
                if (!Endpoint.Local.Slice(0, sizeof(ushort)).SequenceEqual(Family))
                    continue;

                Total++;
                if (Endpoint.State is TcpStateEstablished or TcpStateCloseWait)
                    Established++;
            }

            return true;
        }

        private static byte[] PackWords(uint[] Words)
        {
            byte[] Block = new byte[Words.Length * sizeof(uint)];
            for (int i = 0; i < Words.Length; i++)
                Put(Block, i * sizeof(uint), Words[i]);
            return Block;
        }
    }
}
