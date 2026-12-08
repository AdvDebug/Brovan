using System;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class WinWindowStation : IHandleObject
    {
        internal const string TypeName = "WindowStation";
        internal const AccessMask AllAccess = (AccessMask)0xF037F;
        internal const AccessMask ReadAttributes = (AccessMask)0x2;

        internal readonly string Name;
        internal readonly string FullName;
        // NT: a window station without WSF_NOIO is the visible one that takes input.
        internal readonly bool Interactive;
        internal readonly byte[] UserSid;
        internal readonly WinDesktop DefaultDesktop;

        public string ObjectId => FullName;

        public HandleType ObjectType => HandleType.WindowStationHandle;

        private WinWindowStation(string Name, string FullName, bool Interactive, byte[] UserSid, uint DesktopHeapKilobytes)
        {
            this.Name = Name;
            this.FullName = FullName;
            this.Interactive = Interactive;
            this.UserSid = UserSid;
            DefaultDesktop = new WinDesktop(this, DesktopHeapKilobytes);
        }

        // An interactive logon gets WinSta0 in its session. A service logon gets its own window station in session 0,
        // named after its logon id.
        internal static WinWindowStation ForLogon(ulong LogonId, ReadOnlySpan<uint> SharedSection)
        {
            if (LogonId == WinToken.InteractiveLogonId)
                return new WinWindowStation("WinSta0", WinToken.InteractiveSessionDirectory + "\\Windows\\WindowStations\\WinSta0", true,
                    NtQueryInformationToken.InteractiveLogonSid, SharedSection[1]);

            string Name = $"Service-0x{LogonId >> 32:x}-{(uint)LogonId:x}$";
            return new WinWindowStation(Name, "\\Windows\\WindowStations\\" + Name, false, null, SharedSection[2]);
        }
    }

    internal sealed class WinDesktop : IHandleObject
    {
        internal const string TypeName = "Desktop";
        internal const AccessMask AllAccess = (AccessMask)0xF01FF;
        internal const AccessMask ReadObjects = (AccessMask)0x1;

        internal readonly string Name = "Default";
        internal readonly WinWindowStation Station;
        internal readonly uint HeapKilobytes;

        public string ObjectId => "\\" + Name;

        public HandleType ObjectType => HandleType.DesktopHandle;

        internal WinDesktop(WinWindowStation Station, uint HeapKilobytes)
        {
            this.Station = Station;
            this.HeapKilobytes = HeapKilobytes;
        }

        internal bool IsInputDesktop => Station.Interactive;
    }
}
