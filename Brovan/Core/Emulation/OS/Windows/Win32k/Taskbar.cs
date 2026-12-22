using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    /// <summary>
    /// The taskbar, a window of explorer that shell32 finds by its class and sends a record to for each request. This one
    /// serves the icons of the notification area (Shell_NotifyIcon) and shows them in the one of the host. The rules are
    /// those of NotificationAreaIconManager2 and NotificationAreaIcon2 in taskbar.dll. All of it runs under KernelLock.
    /// </summary>
    internal sealed class Taskbar
    {
        internal const string ClassName = "Shell_TrayWnd";

        private const ulong IconRequest = 1;
        private const int RequestBytes = 0x5CC;
        private const uint RequestSignature = 0x34753423;
        private const int IconDataOffset = 0x08;
        private const uint MinIconData = 0x3BC;

        // The offsets of the NOTIFYICONDATA fields in the request, with 32-bit handles for every program.
        private const int OperationOffset = 0x04;
        private const int WindowOffset = 0x0C;
        private const int IdOffset = 0x10;
        private const int FlagsOffset = 0x14;
        private const int CallbackOffset = 0x18;
        private const int IconOffset = 0x1C;
        private const int TipOffset = 0x20;
        private const int TipBytes = 128 * 2;
        private const int StateOffset = 0x120;
        private const int StateMaskOffset = 0x124;
        private const int InfoOffset = 0x128;
        private const int InfoBytes = 256 * 2;
        private const int VersionOffset = 0x328;
        private const int InfoTitleOffset = 0x32C;
        private const int InfoTitleBytes = 64 * 2;
        private const int InfoFlagsOffset = 0x3AC;
        private const int ItemOffset = 0x3B0;

        private const uint NimAdd = 0;
        private const uint NimModify = 1;
        private const uint NimDelete = 2;
        private const uint NimSetFocus = 3;
        private const uint NimSetVersion = 4;

        private const uint NifMessage = 0x01;
        private const uint NifIcon = 0x02;
        private const uint NifTip = 0x04;
        private const uint NifState = 0x08;
        private const uint NifInfo = 0x10;
        private const uint NifGuid = 0x20;
        private const uint NifShowTip = 0x80;
        private const uint NisHidden = 0x1;
        private const uint StateBits = 0x3;

        // NIIF_USER names an icon of the program, which a balloon goes without here.
        private const uint InfoIconMask = 0xF;
        private const uint InfoUserIcon = 0x4;

        private const uint NinSelect = 0x400;
        private const uint NinKeySelect = 0x401;
        private const uint NinBalloonUserClick = 0x405;
        private const uint NinPopupOpen = 0x406;
        private const uint NinPopupClose = 0x407;

        private const uint SelectVersion = 3;
        private const uint PointVersion = 4;
        private const int MaxIconSide = 256;

        private sealed class TrayIcon
        {
            internal ulong Window;
            internal uint Id;
            internal Guid Item;
            internal uint HostId;
            internal uint Callback;
            internal uint Version;
            internal bool ShowsTip = true;
            internal HostTrayIcon Shown = new HostTrayIcon();

            // NT shows the tip of the icon itself, unless the program asked for the point and did not ask for the tip.
            internal bool OwnsTip => Version == PointVersion && !ShowsTip;
        }

        private readonly BinaryEmulator Instance;
        private readonly List<TrayIcon> Icons = new();

        internal Taskbar(BinaryEmulator Instance)
        {
            this.Instance = Instance;
        }

        internal ulong Receive(uint Message, ulong LParam)
        {
            if (Message != Win32kHelper.WM_COPYDATA)
                return 0;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> CopyData = stackalloc byte[24];
            CopyData = CopyData.Slice(0, (int)PointerSize * 3);
            if (!Instance.ReadMemory(LParam, CopyData) || WinSysHelper.ReadPointerField(CopyData, 0, PointerSize) != IconRequest
                || BinaryPrimitives.ReadUInt32LittleEndian(CopyData.Slice((int)PointerSize)) < RequestBytes)
            {
                return 0;
            }

            Span<byte> Request = Instance.WinHelper.Shared.GetSpan(RequestBytes);
            if (!Instance.ReadMemory(WinSysHelper.ReadPointerField(CopyData, 2, PointerSize), Request)
                || ReadField(Request, 0) != RequestSignature || ReadField(Request, IconDataOffset) < MinIconData)
            {
                return 0;
            }

            return TryServe(Request) ? 1UL : 0;
        }

        private static uint ReadField(ReadOnlySpan<byte> Request, int Offset) => BinaryPrimitives.ReadUInt32LittleEndian(Request.Slice(Offset));

        private bool TryServe(ReadOnlySpan<byte> Request)
        {
            uint Flags = ReadField(Request, FlagsOffset);
            ulong Window = ReadField(Request, WindowOffset);
            uint Id = ReadField(Request, IdOffset);
            Guid Item = (Flags & NifGuid) != 0 ? new Guid(Request.Slice(ItemOffset, 16)) : Guid.Empty;
            TrayIcon Icon = Icons.Find(Each => Each.Item != Guid.Empty || Item != Guid.Empty ? Each.Item == Item : Window != 0 && Each.Window == Window && Each.Id == Id);
            bool StateKnown = (Flags & NifState) == 0 || (ReadField(Request, StateMaskOffset) & ~StateBits) == 0;

            switch (ReadField(Request, OperationOffset))
            {
                case NimAdd:
                    if (Icon != null || !StateKnown || Instance.WinHelper.GetWindow(Window) == null)
                        return false;

                    if (Icons.Count >= MemoryBudget.TrayIcons)
                    {
                        Utils.LogError($"[-] Taskbar: this process has {Icons.Count} icons in the notification area already, so one more is refused.");
                        return false;
                    }

                    Icon = new TrayIcon { Window = Window, Id = Id, Item = Item };
                    Change(Icon, Request, Flags);
                    Icon.HostId = HostTray.Add(Icon.Shown);
                    if (Icon.HostId == 0)
                        return false;

                    Icons.Add(Icon);
                    ShowBalloon(Icon, Request, Flags);
                    return true;

                case NimModify:
                    if (Icon == null || !StateKnown)
                        return false;

                    Change(Icon, Request, Flags);
                    HostTray.Change(Icon.HostId, Icon.Shown);
                    ShowBalloon(Icon, Request, Flags);
                    return true;

                case NimDelete:
                    if (Icon == null)
                        return false;

                    Icons.Remove(Icon);
                    HostTray.Remove(Icon.HostId);
                    return true;

                case NimSetFocus:
                    if (Icon == null)
                        return false;

                    HostTray.Focus(Icon.HostId);
                    return true;

                case NimSetVersion:
                    uint Version = ReadField(Request, VersionOffset);
                    if (Icon == null || Version is not (0 or SelectVersion or PointVersion))
                        return false;

                    Icon.Version = Version;
                    Icon.Shown = Icon.Shown with { ShowsTip = !Icon.OwnsTip };
                    HostTray.Change(Icon.HostId, Icon.Shown);
                    return true;

                default:
                    return false;
            }
        }

        private void Change(TrayIcon Icon, ReadOnlySpan<byte> Request, uint Flags)
        {
            if ((Flags & NifMessage) != 0)
                Icon.Callback = ReadField(Request, CallbackOffset);

            Icon.ShowsTip = (Flags & NifShowTip) != 0;
            HostTrayIcon Shown = Icon.Shown with { ShowsTip = !Icon.OwnsTip };
            if ((Flags & NifTip) != 0)
                Shown = Shown with { Tip = ReadText(Request, TipOffset, TipBytes) };
            if ((Flags & NifState) != 0 && (ReadField(Request, StateMaskOffset) & NisHidden) != 0)
                Shown = Shown with { Hidden = (ReadField(Request, StateOffset) & NisHidden) != 0 };
            if ((Flags & NifIcon) != 0)
            {
                uint[] Pixels = Win32kHelper.ReadIconImage(Instance, ReadField(Request, IconOffset), MaxIconSide, out int Width, out int Height);
                Shown = Shown with { Pixels = Pixels, Width = Width, Height = Height };
            }

            Icon.Shown = Shown;
        }

        private static void ShowBalloon(TrayIcon Icon, ReadOnlySpan<byte> Request, uint Flags)
        {
            if ((Flags & NifInfo) == 0)
                return;

            uint InfoFlags = ReadField(Request, InfoFlagsOffset);
            if ((InfoFlags & InfoIconMask) == InfoUserIcon)
                InfoFlags &= ~InfoIconMask;

            HostTray.ShowBalloon(Icon.HostId, new HostTrayBalloon(ReadText(Request, InfoTitleOffset, InfoTitleBytes), ReadText(Request, InfoOffset, InfoBytes), InfoFlags));
        }

        private static string ReadText(ReadOnlySpan<byte> Request, int Offset, int Bytes)
        {
            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(Request.Slice(Offset, Bytes));
            int End = Text.IndexOf('\0');
            return (End >= 0 ? Text.Slice(0, End) : Text).ToString();
        }

        internal void DeliverHostEvents()
        {
            while (HostEventQueue.TryTakeTray(out HostTrayEvent Event))
                Deliver(Event);
        }

        private void Deliver(in HostTrayEvent Event)
        {
            uint HostId = Event.IconId;
            TrayIcon Icon = Icons.Find(Each => Each.HostId == HostId);
            if (Icon == null || !Hears(Icon, Event.Message))
                return;

            // NT: the taskbar lets the program take the foreground before it tells it of a click.
            if (Event.Message is (> Win32kHelper.WM_MOUSEMOVE and < NinSelect) or NinSelect or NinKeySelect or NinBalloonUserClick or Win32kHelper.WM_CONTEXTMENU)
                Win32kHelper.GrantForeground(Instance, Event.Tick);

            if (Icon.Callback == 0)
                return;

            ulong WParam = Icon.Id;
            ulong LParam = Event.Message;
            if (Icon.Version == PointVersion)
            {
                // NT: physical pixels, also for a program that is not aware of the DPI.
                WParam = HostEventQueue.MakeLParam(Event.X, Event.Y);
                LParam |= (ulong)(ushort)Icon.Id << 16;
            }

            Win32kHelper.PostEventNotification(Instance, Icon.Window, Icon.Callback, WParam, LParam);
        }

        private static bool Hears(TrayIcon Icon, uint Message) => Message switch
        {
            NinSelect or NinKeySelect or Win32kHelper.WM_CONTEXTMENU => Icon.Version >= SelectVersion,
            NinPopupOpen or NinPopupClose => Icon.OwnsTip,
            _ => true,
        };

        // NT takes these icons away when the thread of the window ends, or with the next icon that is added.
        internal void WindowReleased(ulong Hwnd)
        {
            for (int i = Icons.Count - 1; i >= 0; i--)
            {
                if (Icons[i].Window != Hwnd)
                    continue;

                HostTray.Remove(Icons[i].HostId);
                Icons.RemoveAt(i);
            }
        }
    }
}
