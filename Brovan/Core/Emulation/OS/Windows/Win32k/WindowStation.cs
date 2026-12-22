using System;
using System.Collections.Generic;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class WinWindowStation : IHandleObject
    {
        internal const string TypeName = "WindowStation";
        internal const string DirectoryName = "\\Windows\\WindowStations";
        internal const AccessMask AllAccess = (AccessMask)0xF037F;
        internal const AccessMask ReadAttributes = (AccessMask)0x2;
        internal const AccessMask AccessSystemSecurity = (AccessMask)0x01000000;

        // NT: the type's mapping, as NtQueryObject reports it.
        internal static readonly GENERIC_MAPPING GenericMapping = new GENERIC_MAPPING
        {
            GenericRead = 0x00020303,
            GenericWrite = 0x0002001C,
            GenericExecute = 0x00020060,
            GenericAll = (uint)AllAccess
        };

        internal readonly string Name;
        internal readonly string Directory;
        internal readonly string FullName;
        // NT: a window station without WSF_NOIO is the visible one that takes input.
        internal readonly bool Interactive;
        internal readonly byte[] UserSid;
        internal readonly WinDesktop DefaultDesktop;
        internal readonly WinAtomTable Atoms = new WinAtomTable();

        private readonly uint DesktopHeapKilobytes;
        private readonly Dictionary<string, WinDesktop> Desktops = new Dictionary<string, WinDesktop>(StringComparer.OrdinalIgnoreCase);

        public string ObjectId => FullName;

        public HandleType ObjectType => HandleType.WindowStationHandle;

        private WinWindowStation(string Name, string Directory, bool Interactive, byte[] UserSid, uint DesktopHeapKilobytes, bool HasDefaultDesktop)
        {
            this.Name = Name;
            this.Directory = Directory;
            FullName = Directory + "\\" + Name;
            this.Interactive = Interactive;
            this.UserSid = UserSid;
            this.DesktopHeapKilobytes = DesktopHeapKilobytes;
            if (HasDefaultDesktop)
            {
                DefaultDesktop = new WinDesktop(this, WinDesktop.DefaultName, DesktopHeapKilobytes);
                Desktops.Add(DefaultDesktop.Name, DefaultDesktop);
            }
        }

        // An interactive logon gets WinSta0 in its session. A service logon gets its own window station in session 0,
        // named after its logon id.
        internal static WinWindowStation ForLogon(ulong LogonId, ReadOnlySpan<uint> SharedSection)
        {
            if (LogonId == WinToken.InteractiveLogonId)
                return new WinWindowStation("WinSta0", WinToken.InteractiveSessionDirectory + DirectoryName, true,
                    NtQueryInformationToken.InteractiveLogonSid, SharedSection[1], true);

            return new WinWindowStation(ServiceName(LogonId), DirectoryName, false, null, SharedSection[2], true);
        }

        // NT: win32k gives this name to a window station created with no name.
        internal static string ServiceName(ulong LogonId) => $"Service-0x{LogonId >> 32:x}-{(uint)LogonId:x}$";

        // NT: only WinSta0 takes input, and a new window station has no desktop.
        internal static WinWindowStation Create(string Name, string Directory, uint DesktopHeapKilobytes)
        {
            return new WinWindowStation(Name, Directory, false, null, DesktopHeapKilobytes, false);
        }

        // NT: a heap size of 0 takes the size for this kind of window station.
        internal WinDesktop CreateOrOpenDesktop(string Name, bool OpenIf, uint HeapKilobytes = 0)
        {
            if (Desktops.TryGetValue(Name, out WinDesktop Existing))
                return OpenIf ? Existing : null;

            WinDesktop Created = new WinDesktop(this, Name, HeapKilobytes != 0 ? HeapKilobytes : DesktopHeapKilobytes);
            Desktops.Add(Name, Created);
            return Created;
        }

        // A desktop goes with its last handle. The Default desktop of a logon stays, because its threads use it.
        internal void DesktopClosed(WinDesktop Desktop)
        {
            if (!ReferenceEquals(Desktop, DefaultDesktop) && Desktops.TryGetValue(Desktop.Name, out WinDesktop Listed) && ReferenceEquals(Listed, Desktop))
                Desktops.Remove(Desktop.Name);
        }

        // One user owns every window station, so the maximum is every right. NT: a create that asks for a right the
        // type does not have, as SYNCHRONIZE, is refused.
        internal static bool TryMapAccess(AccessMask Desired, out AccessMask Granted)
        {
            Granted = MapAccess(Desired, GenericMapping, AllAccess);
            return (Granted & ~AllAccess) == 0;
        }

        internal static AccessMask MapAccess(AccessMask Desired, in GENERIC_MAPPING Mapping, AccessMask All)
        {
            uint Mapped = NtAccessCheck.ApplyGenericMapping((uint)(Desired & ~AccessMask.MaximumAllowed), Mapping.GenericRead, Mapping.GenericWrite,
                Mapping.GenericExecute, Mapping.GenericAll);
            return (AccessMask)Mapped | ((Desired & AccessMask.MaximumAllowed) != 0 ? All : AccessMask.None);
        }
    }

    internal sealed class WinDesktop : IHandleObject
    {
        internal const string TypeName = "Desktop";
        internal const string DefaultName = "Default";
        internal const AccessMask AllAccess = (AccessMask)0xF01FF;
        internal const AccessMask ReadObjects = (AccessMask)0x1;

        // NT: the type's mapping, as NtQueryObject reports it.
        internal static readonly GENERIC_MAPPING GenericMapping = new GENERIC_MAPPING
        {
            GenericRead = 0x00020041,
            GenericWrite = 0x000200BE,
            GenericExecute = 0x00020100,
            GenericAll = (uint)AllAccess
        };

        internal readonly string Name;
        internal readonly WinWindowStation Station;
        internal readonly uint HeapKilobytes;

        // The window station is part of the id, so two desktops of one name stay two ids.
        public string ObjectId { get; }

        public HandleType ObjectType => HandleType.DesktopHandle;

        internal WinDesktop(WinWindowStation Station, string Name, uint HeapKilobytes)
        {
            this.Station = Station;
            this.Name = Name;
            this.HeapKilobytes = HeapKilobytes;
            ObjectId = Station.FullName + "\\" + Name;
        }

        internal bool IsInputDesktop => Station.Interactive && ReferenceEquals(Station.DefaultDesktop, this);

        // NT: a desktop create drops a right the type does not have, where a window station create refuses it.
        internal static AccessMask MapAccess(AccessMask Desired) => WinWindowStation.MapAccess(Desired, GenericMapping, AllAccess) & AllAccess;
    }
}
