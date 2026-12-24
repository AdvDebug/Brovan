using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static partial class Win32kHelper
    {
        private const uint MaxAccelerators = 0x7FFF;
        private const int AcceleratorSize = 6;
        private const int AcceleratorKeyOffset = 2;
        private const int AcceleratorCommandOffset = 4;

        private const int AcceleratorVirtualKey = 0x01;
        private const int AcceleratorShift = 0x04;
        private const int AcceleratorControl = 0x08;
        private const int AcceleratorAlt = 0x10;
        private const int AcceleratorLast = 0x80;

        private const uint AcceleratorCode = 0x00010000;
        private const uint SystemCommandMask = 0xF000;

        private const uint WM_COMMAND = 0x0111;
        private const uint WM_INITMENU = 0x0116;
        private const uint WM_INITMENUPOPUP = 0x0117;
        private const uint WM_UNINITMENUPOPUP = 0x0125;

        private readonly record struct AcceleratorSend(uint Message, ulong WParam, ulong LParam)
        {
            internal static readonly AcceleratorSend LoadSystemMenu = default;
        }

        internal static NTSTATUS CreateAcceleratorTable(BinaryEmulator Instance, ulong Address, uint Count)
        {
            if (Count - 1 >= MaxAccelerators)
                return FailWithError(Instance, ERROR_INVALID_PARAMETER);

            byte[] Table = new byte[Count * AcceleratorSize];
            if (!Instance.ReadMemory(Address, Table, (uint)Table.Length))
                return FailWithError(Instance, ERROR_NOACCESS);

            Table[^AcceleratorSize] |= AcceleratorLast;
            ulong Handle = Instance.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeAccelerator);
            if (Handle != 0)
                GetState(Instance).AcceleratorTables[(ushort)Handle] = Table;

            Instance.SetRawSyscallReturn(Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool TryGetAcceleratorTable(BinaryEmulator Instance, ulong Handle, out ushort Index, out byte[] Table)
        {
            Table = null;
            if (Instance.WinHelper.TryGetUserHandleIndex(Handle, WinSysHelper.UserHandleTypeAccelerator, out Index)
                && GetState(Instance).AcceleratorTables.TryGetValue(Index, out Table))
                return true;

            Instance.SetLastWinError(ERROR_INVALID_ACCEL_HANDLE);
            return false;
        }

        internal static bool DestroyAcceleratorTable(BinaryEmulator Instance, ulong Handle)
        {
            if (!TryGetAcceleratorTable(Instance, Handle, out ushort Index, out _))
                return false;

            GetState(Instance).AcceleratorTables.Remove(Index);
            Instance.WinHelper.ReleaseUserHandle(Handle);
            return true;
        }

        internal static NTSTATUS CopyAcceleratorTable(BinaryEmulator Instance, ulong Handle, ulong Address, int Count)
        {
            if (!TryGetAcceleratorTable(Instance, Handle, out _, out byte[] Table))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            int Copied = Table.Length / AcceleratorSize;
            if (Address != 0)
            {
                if (Count < 0)
                    return FailWithError(Instance, ERROR_NOACCESS);

                Copied = Math.Min(Copied, Count);
                Span<byte> Entries = Instance.WinHelper.Shared.GetSpan((uint)(Copied * AcceleratorSize)).Slice(0, Copied * AcceleratorSize);
                Table.AsSpan(0, Entries.Length).CopyTo(Entries);
                for (int Offset = 0; Offset < Entries.Length; Offset += AcceleratorSize)
                {
                    Entries[Offset] &= unchecked((byte)~AcceleratorLast);
                    Entries[Offset + 1] = 0;
                }

                if (Entries.Length != 0 && !Instance.WriteMemory(Address, Entries))
                    return FailWithError(Instance, ERROR_NOACCESS);
            }

            Instance.SetRawSyscallReturn((uint)Copied);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: xxxTranslateAccelerator.
        internal static NTSTATUS TranslateAccelerator(BinaryEmulator Instance, ulong Hwnd, ulong Handle, ulong MessagePtr)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            IEnumerator<AcceleratorSend> Sends;
            if (IsSendRerun(Instance))
            {
                if (TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status) == SendProgress.Running)
                    return Status;

                Sends = (IEnumerator<AcceleratorSend>)Send.Context;
            }
            else
            {
                if (!TryReadMessage(Instance, MessagePtr, out Win32kMessage Message))
                    return FailWithError(Instance, ERROR_NOACCESS);

                if (Window == null)
                    return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

                if (!TryGetAcceleratorTable(Instance, Handle, out _, out byte[] Table) || !TryFindAccelerator(Instance, Table, Message, out uint Command))
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Sends = RunAccelerator(Instance, Window, Command);
            }

            // A sent message can destroy the window.
            while (Window is { Destroyed: false } && Sends.MoveNext())
            {
                AcceleratorSend Next = Sends.Current;
                if (Next == AcceleratorSend.LoadSystemMenu)
                    StartSystemMenuLoad(Instance, Window, Sends);
                else
                    StartSend(Instance, SessionWindow.Of(Instance, Window), Next.Message, new WindowMessageParameters(Next.WParam, Next.LParam), 0, Sends);

                if (TakeSend(Instance, out _, out NTSTATUS Status) == SendProgress.Running)
                    return Status;
            }

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void StartSystemMenuLoad(BinaryEmulator Instance, WinWindow Window, object Context)
        {
            WinSentMessageReply Load = AddSend(Instance, Window.Hwnd, 0, false, 0, 0);
            Load.Context = Context;
            if (!Win32kMenu.BeginLoadSystemMenu(Instance, Window, Instance.WinHelper.GetSyscallRip(), Load))
                Load.EndDelivery(Instance, 0);
        }

        private static bool TryFindAccelerator(BinaryEmulator Instance, byte[] Table, in Win32kMessage Message, out uint Command)
        {
            Command = 0;
            int VirtualKey;
            switch (Message.Message)
            {
                case WM_KEYDOWN:
                case WM_SYSKEYDOWN:
                    VirtualKey = AcceleratorVirtualKey;
                    break;
                case WM_CHAR:
                case WM_SYSCHAR:
                    VirtualKey = 0;
                    break;
                default:
                    return false;
            }

            Span<byte> Keys = stackalloc byte[KeyStateSize];
            CopyKeyboardState(Instance, Keys);
            int Wanted = VirtualKey | ((Keys[VkMenu] & KeyStateDown) != 0 ? AcceleratorAlt : 0);
            int Compared = AcceleratorVirtualKey | AcceleratorAlt;
            if (VirtualKey != 0)
            {
                Wanted |= ((Keys[VkControl] & KeyStateDown) != 0 ? AcceleratorControl : 0) | ((Keys[VkShift] & KeyStateDown) != 0 ? AcceleratorShift : 0);
                Compared |= AcceleratorControl | AcceleratorShift;
            }

            for (int Offset = 0; Offset < Table.Length; Offset += AcceleratorSize)
            {
                ReadOnlySpan<byte> Entry = Table.AsSpan(Offset, AcceleratorSize);
                if ((Entry[0] & Compared) == Wanted && BinaryPrimitives.ReadUInt16LittleEndian(Entry.Slice(AcceleratorKeyOffset)) == Message.WParam)
                {
                    Command = BinaryPrimitives.ReadUInt16LittleEndian(Entry.Slice(AcceleratorCommandOffset));
                    return true;
                }

                if ((Entry[0] & AcceleratorLast) != 0)
                    break;
            }

            return false;
        }

        // NT: xxxTA_AccelerateMenu for the bar and then for the system menu. Code that runs in a send can change both.
        private static IEnumerator<AcceleratorSend> RunAccelerator(BinaryEmulator Instance, WinWindow Window, uint Command)
        {
            WinMenu Popup = null;
            bool Found = false;
            bool Enabled = false;
            bool FromSystemMenu = false;
            for (int Pass = 0; Pass < 2 && Command != 0 && !Found; Pass++)
            {
                // The menu that user32 loads has system commands only.
                if (Pass == 1 && Window.SystemMenu == null && Win32kMenu.HasSystemMenuStyle(Window) && (Command & SystemCommandMask) == SystemCommandMask)
                    yield return AcceleratorSend.LoadSystemMenu;

                WinMenu Menu = Pass == 1 ? Window.SystemMenu : Win32kMenu.GetBar(Window);
                int Index = Win32kMenu.FindTopLevelItem(Instance, Menu, Command);
                if (Index < 0)
                    continue;

                yield return new AcceleratorSend(WM_INITMENU, Menu.Handle, 0);
                if (Index >= Menu.Items.Count)
                    continue;

                Enabled = true;
                Popup = Menu.Items[Index].SubMenu;
                if (Popup != null)
                {
                    yield return new AcceleratorSend(WM_INITMENUPOPUP, Popup.Handle, (uint)Index);
                    Enabled = Index < Menu.Items.Count && (Menu.Items[Index].State & Win32kMenu.MfsDisabledGrayed) == 0;
                }

                uint State = 0;
                Found = Index < Menu.Items.Count && Win32kMenu.TryGetCommandState(Instance, Menu, Command, out State);
                Enabled &= (State & Win32kMenu.MfsDisabledGrayed) == 0;
                FromSystemMenu = Found && Pass == 1;
                if (!Found)
                    Popup = null;
            }

            if (!Found || (Enabled && (FromSystemMenu || (Window.Style & WindowStyleMinimize) == 0) && GetCaptureWindow(Instance) == 0
                && (Window.Style & WindowStyleDisabled) == 0))
            {
                yield return FromSystemMenu
                    ? new AcceleratorSend(WM_SYSCOMMAND, Command, AcceleratorCode)
                    : new AcceleratorSend(WM_COMMAND, Command | AcceleratorCode, 0);
            }

            if (Popup != null)
                yield return new AcceleratorSend(WM_UNINITMENUPOPUP, Popup.Handle, 0);
        }
    }
}
