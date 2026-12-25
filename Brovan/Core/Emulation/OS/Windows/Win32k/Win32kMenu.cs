using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class WinMenuItem
    {
        public uint Type;
        public uint State;
        public uint Id;
        public WinMenu SubMenu;
        public ulong CheckedBitmap;
        public ulong UncheckedBitmap;
        public ulong ItemData;
        public ulong ItemBitmap;
        public string Text;
        public ulong TextAddress;
        public int X;
        public int Y;
        public int Width;
        public int Height;

        // Of its bitmap, or what WM_MEASUREITEM answered. Below zero before that.
        public int BitmapWidth = -1;
        public int BitmapHeight = -1;
        public int TabWidth;
    }

    internal sealed class WinMenu
    {
        public ulong Handle;
        public uint Flags;
        public ulong MenuData;
        public ulong Background;
        public uint ContextHelpId;
        public uint MaxHeight;
        public ulong Notify;
        public readonly List<WinMenuItem> Items = new();
        public readonly List<WinMenu> Parents = new();
        public int Locks;
        public bool Destroyed;
        public bool Freed;
        public ulong ObjectAddress;
        public ulong Block;
        public uint BlockBytes;
        public uint ItemCapacity;
        public uint StringUsed;
        public int Width;
        public int Height;

        // Where the text of a popup with bitmaps starts, or 0.
        public int TextLeft;
        public bool Scrolls;
        public int TopItem;
        public int MaxTop;
        public ulong Walk;
        public int WalkDepth;
        public int WalkBudget;

        public ushort Index => (ushort)Handle;
    }

    internal readonly struct MenuItemInfo
    {
        public readonly uint Mask;
        public readonly uint Type;
        public readonly uint State;
        public readonly uint Id;
        public readonly ulong SubMenu;
        public readonly ulong CheckedBitmap;
        public readonly ulong UncheckedBitmap;
        public readonly ulong ItemData;
        public readonly ulong ItemBitmap;

        public MenuItemInfo(uint Mask, uint Type, uint State, uint Id, ulong SubMenu, ulong CheckedBitmap, ulong UncheckedBitmap,
            ulong ItemData, ulong ItemBitmap)
        {
            this.Mask = Mask;
            this.Type = Type;
            this.State = State;
            this.Id = Id;
            this.SubMenu = SubMenu;
            this.CheckedBitmap = CheckedBitmap;
            this.UncheckedBitmap = UncheckedBitmap;
            this.ItemData = ItemData;
            this.ItemBitmap = ItemBitmap;
        }
    }

    // NT classic kernel menus: tagMENU and its tagITEM array live in the desktop heap, and user32 reads them there.
    internal static class Win32kMenu
    {
        internal const uint MiimState = 0x0001;
        private const uint MiimId = 0x0002;
        private const uint MiimSubMenu = 0x0004;
        private const uint MiimCheckMarks = 0x0008;
        private const uint MiimData = 0x0020;
        private const uint MiimString = 0x0040;
        private const uint MiimBitmap = 0x0080;
        private const uint MiimFType = 0x0100;

        private const uint MftBitmap = 0x0004;
        internal const uint MftBarBreak = 0x0020;
        private const uint MftBreak = 0x0060;
        internal const uint MftOwnerDraw = 0x0100;
        internal const uint MftRadioCheck = 0x0200;
        internal const uint MftSeparator = 0x0800;
        private const uint MftRightOrder = 0x2000;
        private const uint MftRightJustify = 0x4000;
        internal const uint MfsDefault = 0x1000;
        internal const uint MfsHilite = 0x0080;
        internal const uint MfsHotTrack = 0x0100;
        internal const uint MfsChecked = 0x0008;
        internal const uint MfsDisabledGrayed = 0x0003;
        internal const uint MfByPosition = 0x0400;
        private const uint ItemFlagsInvalid = 0xFFFF0000;

        internal const ulong HbmMenuSystem = 1;
        internal const ulong HbmMenuMbarRestore = 2;
        internal const ulong HbmMenuMbarMinimize = 3;
        internal const ulong HbmMenuMbarClose = 5;
        internal const ulong HbmMenuMbarCloseD = 6;
        internal const ulong HbmMenuMbarMinimizeD = 7;
        internal const ulong HbmMenuPopupClose = 8;
        internal const ulong HbmMenuPopupRestore = 9;
        internal const ulong HbmMenuPopupMaximize = 10;
        internal const ulong HbmMenuPopupMinimize = 11;
        internal const ulong HbmMenuCallback = ulong.MaxValue;

        internal const uint ScTaskList = 0xF130;

        internal const uint MenuFlagPopup = 0x0001;
        internal const uint MenuFlagRightToLeft = 0x0020;
        private const uint MenuFlagSystem = 0x0100;
        private const uint MenuFlagHasDefault = 0x0400;
        private const uint MenuStyleMask = 0xFC000000;

        private const uint ItemTypeKept = 0xFFFC949B;
        private const uint ItemStateSystemBitmap = 0x20000000;

        // NT: SetLPITEMInfoNoRedraw refuses a submenu tree deeper than this.
        private const int MaxMenuDepth = 25;

        private const ulong MenuObjectSize = 0x40;
        private const uint ItemSize = 0x70;
        private const uint MinBlockBytes = 0x1000;
        private const ulong MaxBlockBytes = uint.MaxValue & ~(ulong)(MinBlockBytes - 1);

        private const int MenuHandleOffset = 0x00;
        private const int MenuSelfOffset = 0x08;
        private const int MenuDataOffset = 0x10;
        private const int MenuBackgroundOffset = 0x18;
        private const int MenuItemsOffset = 0x20;
        private const int MenuFlagsOffset = 0x28;
        private const int MenuCountOffset = 0x2C;
        private const int MenuHelpIdOffset = 0x30;
        private const int MenuMaxHeightOffset = 0x34;

        private const int ItemTypeOffset = 0x00;
        private const int ItemStateOffset = 0x04;
        private const int ItemIdOffset = 0x08;
        private const int ItemSubMenuOffset = 0x10;
        private const int ItemCheckedOffset = 0x18;
        private const int ItemUncheckedOffset = 0x20;
        private const int ItemTextOffset = 0x28;
        private const int ItemTextLengthOffset = 0x30;
        private const int ItemDataOffset = 0x38;
        private const int ItemXOffset = 0x40;
        private const int ItemYOffset = 0x44;
        private const int ItemWidthOffset = 0x48;
        private const int ItemHeightOffset = 0x4C;
        private const int ItemBitmapOffset = 0x60;
        private const int ItemUnderlineOffset = 0x68;

        private sealed class MenuState
        {
            public readonly Dictionary<ushort, WinMenu> Menus = new();
            public ulong Pool;
            public readonly List<(ulong Address, uint Bytes)> SpareBlocks = new();
            public ulong HeapCharged;
            public ulong Walks;

            // What the current syscall changed. MenuLoop.Answer empties it.
            public readonly List<MenuPopup> ChangedPopups = new();

            // NT keeps them in the desktop.
            public WinMenu VerticalScrollMenu;
            public WinMenu HorizontalScrollMenu;
        }

        private static readonly ConditionalWeakTable<BinaryEmulator, MenuState> States = new();

        private static MenuState GetState(BinaryEmulator Instance) => States.GetValue(Instance, static _ => new MenuState());

        internal static List<MenuPopup> GetChangedPopups(BinaryEmulator Instance) => GetState(Instance).ChangedPopups;

        internal static WinMenu Get(BinaryEmulator Instance, ulong Handle)
        {
            if (!Instance.WinHelper.TryGetUserHandleIndex(Handle, WinSysHelper.UserHandleTypeMenu, out ushort Index))
                return null;

            return GetState(Instance).Menus.TryGetValue(Index, out WinMenu Menu) ? Menu : null;
        }

        // NT: ValidateHmenu.
        internal static WinMenu Validate(BinaryEmulator Instance, ulong Handle)
        {
            WinMenu Menu = Get(Instance, Handle);
            if (Menu == null)
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_MENU_HANDLE);
            return Menu;
        }

        internal static WinMenu Create(BinaryEmulator Instance, bool Popup)
        {
            MenuState State = GetState(Instance);
            if (State.Pool == 0)
            {
                State.Pool = Instance.MapUniqueAddress(UserHandles.IndexCount * MenuObjectSize, MemoryProtection.ReadWrite);
                if (State.Pool == 0)
                    return null;
            }

            ulong Handle = Instance.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeMenu);
            if (Handle == 0)
                return null;

            WinMenu Menu = new WinMenu
            {
                Handle = Handle,
                Flags = Popup ? MenuFlagPopup : 0,
                ObjectAddress = State.Pool + (ulong)(ushort)Handle * MenuObjectSize,
            };

            if (!PublishHeader(Instance, Menu) || !Instance.WinHelper.PublishUserHandle(Handle, Menu.ObjectAddress, 0))
            {
                Instance.WinHelper.WriteZeroMemory(Menu.ObjectAddress, (uint)MenuObjectSize);
                Instance.WinHelper.ReleaseUserHandle(Handle);
                return null;
            }

            State.Menus[Menu.Index] = Menu;
            return Menu;
        }

        internal static void Hold(WinMenu Menu) => Lock(Menu);

        internal static void LetGo(BinaryEmulator Instance, WinMenu Menu) => Unlock(Instance, Menu);

        private static void Lock(WinMenu Menu)
        {
            Menu.Locks++;
        }

        // NT: HMAssignmentUnlock. True while the menu still exists.
        private static bool Unlock(BinaryEmulator Instance, WinMenu Menu)
        {
            if (--Menu.Locks > 0 || !Menu.Destroyed)
                return !Menu.Freed;

            Free(Instance, Menu);
            return false;
        }

        // NT: _DestroyMenu. Submenus go with it, even those that other menus still hold.
        internal static void Destroy(BinaryEmulator Instance, WinMenu Menu)
        {
            if (Menu == null || Menu.Destroyed)
                return;

            Menu.Destroyed = true;
            Instance.WinHelper.MarkUserHandleDestroyed(Menu.Handle);
            if (Menu.Locks == 0)
                Free(Instance, Menu);
        }

        private static void Free(BinaryEmulator Instance, WinMenu Menu)
        {
            if (Menu.Freed)
                return;

            Menu.Freed = true;
            List<WinMenuItem> Items = Menu.Items;
            for (int i = 0; i < Items.Count; i++)
                ReleaseSubMenu(Instance, Menu, Items[i], true);

            Items.Clear();
            MenuState State = GetState(Instance);
            RetireBlock(Instance, State, Menu);
            Instance.WinHelper.WriteZeroMemory(Menu.ObjectAddress, (uint)MenuObjectSize);
            State.Menus.Remove(Menu.Index);
            Instance.WinHelper.ReleaseUserHandle(Menu.Handle);
        }

        // NT: MNFreeItem.
        private static void ReleaseSubMenu(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, bool DestroySubMenu)
        {
            WinMenu SubMenu = Item.SubMenu;
            if (SubMenu == null)
                return;

            Item.SubMenu = null;
            SubMenu.Parents.Remove(Menu);
            if (Unlock(Instance, SubMenu) && DestroySubMenu)
                Destroy(Instance, SubMenu);
        }

        // A walk visits each menu once, because one menu can be the submenu of many items.
        private static ulong BeginWalk(BinaryEmulator Instance) => ++GetState(Instance).Walks;

        // NT: MNLookUpItem. By command it searches submenus and prefers an item that opens no submenu.
        private static bool TryLookUp(BinaryEmulator Instance, WinMenu Menu, uint Item, bool ByPosition, out WinMenu Owner, out int Index)
        {
            Owner = null;
            Index = -1;
            if (Menu == null || Menu.Items.Count == 0 || Item == uint.MaxValue)
                return false;

            if (ByPosition)
            {
                if (Item >= (uint)Menu.Items.Count)
                    return false;

                Owner = Menu;
                Index = (int)Item;
                return true;
            }

            return LookUpCommand(Menu, Item, BeginWalk(Instance), 0, out Owner, out Index);
        }

        private static bool LookUpCommand(WinMenu Menu, uint Id, ulong Walk, int Depth, out WinMenu Owner, out int Index)
        {
            Owner = null;
            Index = -1;
            if (Depth > MaxMenuDepth || Menu.Walk == Walk)
                return false;

            Menu.Walk = Walk;
            WinMenu PopupOwner = null;
            int PopupIndex = -1;
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                WinMenuItem Item = Menu.Items[i];
                if (Item.SubMenu != null)
                {
                    if (Item.Id == Id)
                    {
                        PopupOwner = Menu;
                        PopupIndex = i;
                    }

                    if (LookUpCommand(Item.SubMenu, Id, Walk, Depth + 1, out Owner, out Index))
                        return true;
                }
                else if (Item.Id == Id)
                {
                    Owner = Menu;
                    Index = i;
                    return true;
                }
            }

            Owner = PopupOwner;
            Index = PopupIndex;
            return PopupOwner != null;
        }

        internal static bool TryGetCommandState(BinaryEmulator Instance, WinMenu Menu, uint Id, out uint State)
        {
            bool Found = TryLookUp(Instance, Menu, Id, false, out WinMenu Owner, out int Index);
            State = Found ? Owner.Items[Index].State : 0;
            return Found;
        }

        // NT: UT_FindTopLevelMenuIndex. An item that opens a submenu is no command.
        internal static int FindTopLevelItem(BinaryEmulator Instance, WinMenu Menu, uint Id)
        {
            if (!TryLookUp(Instance, Menu, Id, false, out WinMenu Owner, out int Index) || Owner.Items[Index].SubMenu != null)
                return -1;

            return ItemContaining(Menu, Owner == Menu ? null : Owner, Id, BeginWalk(Instance), 0);
        }

        // NT: ItemContainingSubMenu, which starts at the last item.
        private static int ItemContaining(WinMenu Menu, WinMenu Wanted, uint Id, ulong Walk, int Depth)
        {
            if (Depth > MaxMenuDepth || Menu.Walk == Walk)
                return -1;

            Menu.Walk = Walk;
            for (int i = Menu.Items.Count - 1; i >= 0; i--)
            {
                WinMenu SubMenu = Menu.Items[i].SubMenu;
                bool Contains = SubMenu == null
                    ? Wanted == null && Menu.Items[i].Id == Id
                    : SubMenu == Wanted || ItemContaining(SubMenu, Wanted, Id, Walk, Depth + 1) >= 0;
                if (Contains)
                    return i;
            }

            return -1;
        }

        // NT: xxxInsertMenuItem.
        internal static bool Insert(BinaryEmulator Instance, WinMenu Menu, uint Item, bool ByPosition, in MenuItemInfo Info, string Text)
        {
            int Position = -1;
            if (Item != uint.MaxValue && TryLookUp(Instance, Menu, Item, ByPosition, out WinMenu Owner, out int Found))
            {
                Menu = Owner;
                Position = Found;
            }

            Position = SkipMdiButtons(Menu, Position, Info);
            if (Position < 0)
                Position = Menu.Items.Count;

            if (!Reserve(Instance, Menu, Menu.Items.Count + 1, (Info.Mask & MiimString) != 0 ? Text : null))
                return false;

            WinMenuItem NewItem = new WinMenuItem();
            Menu.Items.Insert(Position, NewItem);
            if (!SetItemInfo(Instance, Menu, NewItem, Info, Text))
            {
                ReleaseSubMenu(Instance, Menu, NewItem, true);
                Menu.Items.RemoveAt(Position);
                Publish(Instance, Menu);
                return false;
            }

            if ((Menu.Flags & MenuFlagRightToLeft) != 0 || ((NewItem.Type & MftRightOrder) != 0 && (NewItem.Type & MftBitmap) == 0))
                NewItem.Type |= MftRightOrder | MftRightJustify;

            MenuPopup Shown = MenuLoop.FindShown(Instance, Menu);
            if (Position < Menu.Items.Count - 1)
                Shown?.ShiftItems(Position, Inserted: true);
            if (Redraws(Info))
                NoteChange(Instance, Shown);
            return Publish(Instance, Menu);
        }

        // NT: SetLPITEMInfoNoRedraw. A new type alone does not redraw an open menu.
        private static bool Redraws(in MenuItemInfo Info)
            => (Info.Mask & (MiimState | MiimString | MiimBitmap)) != 0 || ((Info.Mask & MiimFType) != 0 && (Info.Type & MftOwnerDraw) != 0);

        private static void NoteChange(BinaryEmulator Instance, MenuPopup Shown)
        {
            if (Shown != null)
                GetChangedPopups(Instance).Add(Shown);
        }

        // NT: a menu bar keeps the MDI child's system icon first and its window buttons last.
        private static int SkipMdiButtons(WinMenu Menu, int Position, in MenuItemInfo Info)
        {
            List<WinMenuItem> Items = Menu.Items;
            if ((Menu.Flags & MenuFlagPopup) != 0 || Items.Count == 0 || ((Info.Mask & MiimBitmap) != 0 && IsBarButtonBitmap(Info.ItemBitmap)))
                return Position;

            if (Position == 0)
                return Items[0].ItemBitmap == HbmMenuSystem ? 1 : 0;

            int Index = Position < 0 ? Items.Count : Position;
            int Result = Position;
            for (int i = Index - 1; i > 0; i--)
            {
                ulong Bitmap = Items[i].ItemBitmap;
                if (Bitmap == 0 || Bitmap >= HbmMenuMbarMinimizeD)
                    break;
                Result = i;
            }

            return Result;
        }

        private static bool IsBarButtonBitmap(ulong Bitmap) => Bitmap - HbmMenuSystem <= HbmMenuMbarMinimizeD - HbmMenuSystem;

        // NT: xxxSetMenuItemInfo.
        internal static bool SetInfo(BinaryEmulator Instance, WinMenu Menu, uint Item, bool ByPosition, in MenuItemInfo Info, string Text)
        {
            if (!TryLookUp(Instance, Menu, Item, ByPosition, out WinMenu Owner, out int Index))
            {
                if (ByPosition || Item != ScTaskList)
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_MENU_ITEM_NOT_FOUND);
                    return false;
                }

                return true;
            }

            if ((Info.Mask & MiimString) != 0 && !Reserve(Instance, Owner, Owner.Items.Count, Text))
                return false;

            bool Result = SetItemInfo(Instance, Owner, Owner.Items[Index], Info, Text);
            if (Result && Redraws(Info))
                NoteChange(Instance, MenuLoop.FindShown(Instance, Owner));
            return Publish(Instance, Owner, Resizes: (Info.Mask & (MiimState | MiimFType | MiimString | MiimBitmap)) != 0) && Result;
        }

        // NT: SetLPITEMInfoNoRedraw.
        private static bool SetItemInfo(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuItemInfo Info, string Text)
        {
            uint Mask = Info.Mask;
            if ((Mask & MiimFType) != 0)
            {
                Item.Type = (Item.Type & ItemTypeKept) | Info.Type;
                if ((Info.Type & MftSeparator) != 0)
                    Item.State |= MfsDisabledGrayed;
            }

            if ((Mask & MiimString) != 0)
            {
                Item.Text = Text;
                Item.TextAddress = 0;
            }

            if ((Mask & MiimBitmap) != 0)
            {
                Item.BitmapWidth = Item.BitmapHeight = -1;
                Item.ItemBitmap = Info.ItemBitmap;
                if (Info.ItemBitmap - HbmMenuSystem <= HbmMenuPopupMinimize - HbmMenuSystem)
                    Item.State |= ItemStateSystemBitmap;
                else
                    Item.State &= ~ItemStateSystemBitmap;
            }

            if ((Mask & MiimId) != 0)
                Item.Id = Info.Id;

            if ((Mask & MiimData) != 0)
                Item.ItemData = Info.ItemData;

            if ((Mask & MiimState) != 0)
            {
                Item.State = (Item.State & ~(MfsDisabledGrayed | MfsChecked)) | Info.State;
                if ((Item.Type & MftSeparator) != 0)
                    Item.State |= MfsDisabledGrayed;

                if ((Info.State & MfsDefault) != 0)
                {
                    if ((Menu.Flags & MenuFlagHasDefault) != 0)
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                        return false;
                    }

                    Menu.Flags |= MenuFlagHasDefault;
                }
            }

            if ((Mask & MiimCheckMarks) != 0)
            {
                Item.CheckedBitmap = Info.CheckedBitmap;
                Item.UncheckedBitmap = Info.UncheckedBitmap;
            }

            if ((Mask & MiimSubMenu) != 0 && !SetSubMenu(Instance, Menu, Item, Info.SubMenu))
                return false;

            if ((Item.Type & (MftSeparator | MftOwnerDraw)) == 0 && Item.Text == null && Item.ItemBitmap == 0)
            {
                Item.Type = MftSeparator;
                Item.State |= MfsDisabledGrayed;
            }

            return true;
        }

        private static bool SetSubMenu(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, ulong Handle)
        {
            WinMenu SubMenu = Handle != 0 ? Validate(Instance, Handle) : null;
            if (SubMenu == Item.SubMenu)
                return true;

            // NT: the new submenu is held while the old one is destroyed, which can destroy the new one with it.
            if (SubMenu != null)
                Lock(SubMenu);

            if (Item.SubMenu != null)
            {
                Destroy(Instance, Item.SubMenu);
                ReleaseSubMenu(Instance, Menu, Item, false);
            }

            if (SubMenu == null)
                return true;

            bool Linked = LinkSubMenu(Instance, Menu, Item, SubMenu);
            Unlock(Instance, SubMenu);
            return Linked;
        }

        private static bool LinkSubMenu(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, WinMenu SubMenu)
        {
            bool Created = false;
            if (SubMenu == Menu)
            {
                SubMenu = Create(Instance, false);
                if (SubMenu == null)
                    return false;
                Created = true;
            }

            Item.SubMenu = SubMenu;
            Lock(SubMenu);
            SubMenu.Flags |= MenuFlagPopup;
            int Depth = GetDepth(SubMenu, MaxMenuDepth, BeginWalk(Instance));
            if (Depth + GetAncestors(Menu, MaxMenuDepth, BeginWalk(Instance)) < MaxMenuDepth)
            {
                SubMenu.Parents.Add(Menu);
                PublishHeader(Instance, SubMenu);
                return true;
            }

            SubMenu.Flags &= ~MenuFlagPopup;
            PublishHeader(Instance, SubMenu);
            Item.SubMenu = null;
            Unlock(Instance, SubMenu);
            if (Created)
                Destroy(Instance, SubMenu);
            return false;
        }

        // NT: GetMenuDepth. A loop in the tree runs out of budget and reads as too deep.
        private static int GetDepth(WinMenu Menu, int Budget, ulong Walk)
        {
            if (Budget == 0)
                return MaxMenuDepth;

            if (TryGetWalkDepth(Menu, Budget, Walk, out int Known))
                return Known;

            int Deepest = 0;
            foreach (WinMenuItem Item in Menu.Items)
            {
                if (Item.SubMenu != null)
                {
                    Deepest = Math.Max(Deepest, GetDepth(Item.SubMenu, Budget - 1, Walk));
                    if (Deepest >= MaxMenuDepth)
                        break;
                }
            }

            return SetWalkDepth(Menu, Budget, Walk, Deepest);
        }

        // NT: GetMenuAncestors.
        private static int GetAncestors(WinMenu Menu, int Budget, ulong Walk)
        {
            if (Budget == 0)
                return MaxMenuDepth;

            if (TryGetWalkDepth(Menu, Budget, Walk, out int Known))
                return Known;

            int Highest = 0;
            foreach (WinMenu Parent in Menu.Parents)
            {
                Highest = Math.Max(Highest, GetAncestors(Parent, Budget - 1, Walk));
                if (Highest >= MaxMenuDepth)
                    break;
            }

            return SetWalkDepth(Menu, Budget, Walk, Highest);
        }

        // A depth under the limit is exact. One at the limit holds only for a budget no larger than the one it came from.
        private static bool TryGetWalkDepth(WinMenu Menu, int Budget, ulong Walk, out int Depth)
        {
            Depth = Menu.WalkDepth <= Budget ? Menu.WalkDepth : MaxMenuDepth;
            return Menu.Walk == Walk && (Menu.WalkDepth < MaxMenuDepth || Menu.WalkBudget >= Budget);
        }

        private static int SetWalkDepth(WinMenu Menu, int Budget, ulong Walk, int Below)
        {
            Menu.Walk = Walk;
            Menu.WalkBudget = Budget;
            Menu.WalkDepth = Below >= MaxMenuDepth ? MaxMenuDepth : Below + 1;
            return Menu.WalkDepth;
        }

        // NT: xxxRemoveDeleteMenuHelper. Delete destroys the submenu, remove only lets go of it.
        internal static bool RemoveItem(BinaryEmulator Instance, ulong Handle, uint Item, uint Flags, bool Delete)
        {
            if (!AreItemFlagsValid(Instance, Flags))
                return false;

            WinMenu Menu = Validate(Instance, Handle);
            return Menu != null && RemoveItem(Instance, Menu, Item, Flags, Delete);
        }

        private static bool RemoveItem(BinaryEmulator Instance, WinMenu Menu, uint Item, uint Flags, bool Delete)
        {
            bool ByPosition = (Flags & MfByPosition) != 0;
            if (!TryLookUp(Instance, Menu, Item, ByPosition, out WinMenu Owner, out int Index))
            {
                if (Item < 0xFFFFF000 || ByPosition || !TryLookUp(Instance, Menu, (ushort)Item, false, out Owner, out Index))
                    return false;
            }

            WinMenuItem Removed = Owner.Items[Index];
            if ((Removed.State & MfsDefault) != 0)
                Owner.Flags &= ~MenuFlagHasDefault;

            ReleaseSubMenu(Instance, Owner, Removed, Delete);
            Owner.Items.RemoveAt(Index);
            MenuPopup Shown = MenuLoop.FindShown(Instance, Owner);
            Shown?.ShiftItems(Index, Inserted: false);
            NoteChange(Instance, Shown);
            Publish(Instance, Owner);
            return true;
        }

        private static bool AreItemFlagsValid(BinaryEmulator Instance, uint Flags)
        {
            if ((Flags & ItemFlagsInvalid) == 0)
                return true;

            Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_FLAGS);
            return false;
        }

        // NT: xxxEnableMenuItem.
        internal static uint EnableItem(BinaryEmulator Instance, ulong Handle, uint Item, uint Flags)
        {
            uint Previous = ChangeItemState(Instance, Handle, Item, Flags, MfsDisabledGrayed, out WinMenu Owner);
            if (Owner != null && Previous != (Flags & MfsDisabledGrayed))
                NoteChange(Instance, MenuLoop.FindShown(Instance, Owner));
            return Previous;
        }

        // NtUserEnableMenuItem and NtUserCheckMenuItem set the state bits in Mask and answer their previous value, or -1.
        internal static uint ChangeItemState(BinaryEmulator Instance, ulong Handle, uint Item, uint Flags, uint Mask, out WinMenu Owner)
        {
            Owner = null;
            if (!AreItemFlagsValid(Instance, Flags))
                return uint.MaxValue;

            WinMenu Menu = Validate(Instance, Handle);
            if (Menu == null || !TryLookUp(Instance, Menu, Item, (Flags & MfByPosition) != 0, out Owner, out int Index))
                return uint.MaxValue;

            WinMenuItem Target = Owner.Items[Index];
            uint Previous = Target.State & Mask;
            Target.State = (Target.State & ~Mask) | (Flags & Mask);
            PublishItem(Instance, Owner, Index);
            return Previous;
        }

        // NT: _SetMenuDefaultItem. Clearing the default leaves the menu's default flag set.
        internal static bool SetDefaultItem(BinaryEmulator Instance, WinMenu Menu, uint Item, bool ByPosition)
        {
            int Chosen = -1;
            if (Item != uint.MaxValue)
            {
                if (!TryLookUp(Instance, Menu, Item, ByPosition, out WinMenu Owner, out Chosen) || Owner != Menu
                    || (Menu.Items[Chosen].Type & MftSeparator) != 0)
                    return false;
            }

            for (int i = 0; i < Menu.Items.Count; i++)
            {
                if (i != Chosen)
                    Menu.Items[i].State &= ~MfsDefault;
            }

            if (Chosen >= 0 && (Menu.Items[Chosen].State & MfsDefault) == 0)
            {
                Menu.Items[Chosen].State |= MfsDefault;
                Menu.Flags |= MenuFlagHasDefault;
            }

            return Publish(Instance, Menu, Resizes: false);
        }

        private const uint MimMaxHeight = 0x01;
        private const uint MimBackground = 0x02;
        private const uint MimHelpId = 0x04;
        private const uint MimMenuData = 0x08;
        private const uint MimStyle = 0x10;
        private const uint MimApplyToSubMenus = 0x80000000;

        // NT: xxxSetMenuInfo.
        internal static void SetMenuInfo(BinaryEmulator Instance, WinMenu Menu, uint Mask, uint Style, uint MaxHeight, ulong Background,
            uint HelpId, ulong MenuData)
        {
            SetMenuInfo(Instance, Menu, Mask, Style, MaxHeight, Background, HelpId, MenuData, BeginWalk(Instance), 0);
        }

        private static void SetMenuInfo(BinaryEmulator Instance, WinMenu Menu, uint Mask, uint Style, uint MaxHeight, ulong Background,
            uint HelpId, ulong MenuData, ulong Walk, int Depth)
        {
            if (Menu.Walk == Walk)
                return;

            Menu.Walk = Walk;
            if ((Mask & MimStyle) != 0)
                Menu.Flags = (Menu.Flags & ~MenuStyleMask) | (Style & MenuStyleMask);
            if ((Mask & MimMaxHeight) != 0)
                Menu.MaxHeight = MaxHeight;
            if ((Mask & MimBackground) != 0)
                Menu.Background = Background;
            if ((Mask & MimHelpId) != 0)
                Menu.ContextHelpId = HelpId;
            if ((Mask & MimMenuData) != 0)
                Menu.MenuData = MenuData;

            if ((Mask & MimApplyToSubMenus) != 0 && Depth < MaxMenuDepth)
            {
                foreach (WinMenuItem Item in Menu.Items)
                {
                    if (Item.SubMenu != null)
                        SetMenuInfo(Instance, Item.SubMenu, Mask, Style, MaxHeight, Background, HelpId, MenuData, Walk, Depth + 1);
                }
            }

            if ((Mask & (MimStyle | MimMaxHeight)) != 0)
                Menu.Width = Menu.Height = 0;
            if ((Mask & (MimStyle | MimMaxHeight | MimBackground)) != 0)
                NoteChange(Instance, MenuLoop.FindShown(Instance, Menu));
            PublishHeader(Instance, Menu);
        }

        internal static void SetFlags(BinaryEmulator Instance, WinMenu Menu, uint Set)
        {
            Menu.Flags |= Set;
            PublishHeader(Instance, Menu);
        }

        internal static void SetContextHelpId(BinaryEmulator Instance, WinMenu Menu, uint HelpId)
        {
            Menu.ContextHelpId = HelpId;
            PublishHeader(Instance, Menu);
        }

        // NT: LockWndMenuWorker. The window holds its bar menu and its system menu.
        internal static void LockWindowMenu(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, bool System)
        {
            WinMenu Old = System ? Window.SystemMenu : Window.BarMenu;
            if (Old == Menu)
                return;

            if (Menu != null)
            {
                Lock(Menu);
                Menu.Notify = Window.Hwnd;
            }

            if (System)
                Window.SystemMenu = Menu;
            else
                Window.BarMenu = Menu;

            if (Old != null)
                ReleaseWindowMenu(Instance, Window, Old);

            Instance.WinHelper.MaterializeUserWindow(Window);
        }

        // True while the menu still exists.
        private static bool ReleaseWindowMenu(BinaryEmulator Instance, WinWindow Window, WinMenu Menu)
        {
            if (Menu.Notify == Window.Hwnd)
                Menu.Notify = 0;
            return Unlock(Instance, Menu);
        }

        // NT: xxxSetWindowData for GWLP_ID on a window that is not a child. No frame change, and 0 for a bad menu.
        internal static ulong ExchangeWindowMenu(BinaryEmulator Instance, WinWindow Window, ulong Handle)
        {
            ulong Previous = Window.BarMenu?.Handle ?? 0;
            WinMenu Menu = null;
            if (Handle != 0)
            {
                Menu = Validate(Instance, Handle);
                if (Menu == null)
                    return 0;
            }

            LockWindowMenu(Instance, Window, Menu, System: false);
            return Previous;
        }

        // NT: FreeWindow_Phase3 lets go of both menus and destroys them.
        internal static void ReleaseWindowMenus(BinaryEmulator Instance, WinWindow Window)
        {
            WinMenu Bar = Window.BarMenu;
            WinMenu System = Window.SystemMenu;
            Window.BarMenu = null;
            Window.SystemMenu = null;
            if (Bar != null && ReleaseWindowMenu(Instance, Window, Bar))
                Destroy(Instance, Bar);

            if (System != null && ReleaseWindowMenu(Instance, Window, System))
                Destroy(Instance, System);
        }

        internal static WinMenu GetBar(WinWindow Window) => Win32kHelper.IsChild(Window) ? null : Window.BarMenu;

        // The client area gives up this much to the bar, its bottom line included, as the last frame calculation found.
        internal static int GetBarHeight(WinWindow Window) => GetBar(Window) == null ? 0 : Window.MenuBarHeight;

        // NT: xxxCalcMenuBar runs while the frame is computed, so a changed item alone does not move the client area.
        internal static void UpdateBar(BinaryEmulator Instance, WinWindow Window)
        {
            if (!Window.MenuBarStale)
                return;

            Window.MenuBarStale = false;
            WinMenu Menu = GetBar(Window);
            Window.MenuBarHeight = Menu == null || Menu.Freed ? 0 : ComputeBar(Instance, Window, Menu) + 1;
        }

        // NT: xxxMNRecomputeBarIfNeeded.
        private static void RecomputeBarIfNeeded(BinaryEmulator Instance, WinWindow Window, WinMenu Menu)
        {
            if (Menu.Notify != Window.Hwnd || Menu.Width == 0 || Menu.Height == 0)
                ComputeBar(Instance, Window, Menu);
        }

        // NT: xxxMenuBarCompute. A row ends where the next item and its padding would pass the bar. Item rectangles are
        // relative to the window.
        private static int ComputeBar(BinaryEmulator Instance, WinWindow Window, WinMenu Menu)
        {
            Win32kHelper.GetHostFrameInsets(Instance, Window, out int Left, out int Top, out int Right, out _);
            return ComputeBar(Instance, Window, Menu, Left, Top, Math.Max((int)Window.Width - Left - Right, 0));
        }

        private static int ComputeBar(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, int Left, int Top, int BarWidth)
        {
            MenuMetrics Metrics = GetMetrics(Instance, Window);
            int LeastHeight = 0;
            int Height = LayOutBar(Instance, Menu, Metrics, Left, Top, BarWidth, ref LeastHeight);

            // All rows get the height of the tallest item.
            if (LeastHeight != 0)
                Height = LayOutBar(Instance, Menu, Metrics, Left, Top, BarWidth, ref LeastHeight);

            JustifyBar(Menu, BarWidth);
            Menu.Notify = Window.Hwnd;
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                if (!PublishItem(Instance, Menu, i))
                    break;
            }

            Menu.Width = BarWidth;
            Menu.Height = Height;
            return Height;
        }

        // NT: xxxMNCompute for a bar.
        private static int LayOutBar(BinaryEmulator Instance, WinMenu Menu, in MenuMetrics Metrics, int Left, int Top, int BarWidth, ref int LeastHeight)
        {
            int X = Left;
            int Y = Top;
            int RowHeight = Metrics.RowHeight;
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                WinMenuItem Item = Menu.Items[i];
                MeasureBarItem(Instance, Item, Metrics, out int Width, out int Height);
                Height = Math.Max(Height, LeastHeight);
                if (i == 0)
                    RowHeight = Height;
                else if ((Item.Type & MftBreak) != 0 || X + Width + Metrics.CharWidth > Left + BarWidth)
                {
                    X = Left;
                    Y += RowHeight;
                    RowHeight = Height;
                }

                (Item.X, Item.Y, Item.Width, Item.Height) = (X, Y, Width, Height);
                X += Width;
                if (RowHeight != Height)
                    RowHeight = LeastHeight = Math.Max(RowHeight, Height);
            }

            return Y - Top + RowHeight;
        }

        // NT: xxxMNItemSize. The owner decides the width of an item in a bar, but not its height.
        private static void MeasureBarItem(BinaryEmulator Instance, WinMenuItem Item, in MenuMetrics Metrics, out int Width, out int Height)
        {
            bool OwnerDrawn = (Item.Type & MftOwnerDraw) != 0;
            Width = 0;
            Height = Metrics.RowHeight;
            if ((Item.Type & MftSeparator) != 0 && !OwnerDrawn)
            {
                Height /= 2;
                return;
            }

            if (!OwnerDrawn)
                MeasureBitmap(Instance, Item, Metrics);
            if (OwnerDrawn || Item.ItemBitmap != 0)
                Width = Math.Max(Item.BitmapWidth, 0);
            if (Item.ItemBitmap != 0)
                Height = Math.Max(Height, Item.BitmapHeight);
            if (!OwnerDrawn && Item.Text != null)
            {
                Instance.WinHelper.MeasureText(Instance.WinHelper.EnsureMenuFont(Metrics.Dpi, (Item.State & MfsDefault) != 0, true), GetBarText(Item.Text), out int TextWidth, out _);
                Width += TextWidth + (Width != 0 ? 2 : 0);
            }

            if (Item.ItemBitmap == 0 || Item.Text != null)
                Width += 2 * Metrics.CharWidth;
            if (Item.Text is { Length: > 0 } Text && Text[0] == '\b')
                Width -= Metrics.CharWidth;
        }

        // NT: MBC_RightJustifyMenu.
        private static void JustifyBar(WinMenu Menu, int BarWidth)
        {
            int First = Menu.Items.FindIndex(static Item => (Item.Type & MftRightJustify) != 0);
            if (First < 0)
                return;

            int Right = Menu.Items[0].X + BarWidth;
            for (int i = Menu.Items.Count - 1; i >= First; i--)
            {
                Right -= Menu.Items[i].Width;
                Menu.Items[i].X = Math.Max(Menu.Items[i].X, Right);
            }
        }

        private static string GetBarText(string Text)
        {
            int Tab = Text.IndexOf('\t');
            return RemovePrefix(Tab < 0 ? Text : Text.Substring(0, Tab), out _);
        }

        // NT: xxxMenuBarDraw. Returns the height the frame gave the bar.
        internal static int DrawBar(BinaryEmulator Instance, WinWindow Window, ulong Hdc, GdiClipRect Rect)
        {
            int Area = GetBarHeight(Window);
            WinMenu Menu = Window.BarMenu;
            if (Area == 0 || Menu == null || Menu.Freed)
                return Area;

            RecomputeBarIfNeeded(Instance, Window, Menu);
            int Width = Math.Min(Menu.Width, Rect.Right - Rect.Left);
            int Bottom = Rect.Top + Area;
            int BarHeight = Math.Min(Menu.Height, Area);
            if (Width <= 0)
                return Area;

            FillBackground(Instance, Menu, true, Hdc, new GdiClipRect { Left = Rect.Left, Top = Rect.Top, Right = Rect.Left + Width, Bottom = Rect.Top + BarHeight });
            if (Menu.Height < Area)
            {
                Win32kHelper.PatBltDcPixels(Instance, Hdc, Rect.Left, Rect.Top + Menu.Height, Width, 1, Win32kHelper.PatCopy,
                    Instance.WinHelper.GetSystemColor(Win32kHelper.GetFrameLineColor(Window)));
            }

            MenuCanvas Canvas = GetBarCanvas(Instance, Window, Hdc);
            foreach (WinMenuItem Item in Menu.Items)
            {
                if ((Item.Type & MftSeparator) == 0 && !IsMeasuredByOwner(Item) && Item.Y < Bottom)
                    MenuDrawing.DrawPlainItem(Instance, Menu, Item, Canvas, Item.Y, false);
            }

            return Area;
        }

        internal static MenuCanvas GetBarCanvas(BinaryEmulator Instance, WinWindow Window, ulong Hdc)
            => new(Hdc, GetMetrics(Instance, Window), true, Window.MenuUnderlines, Window.Hwnd, !Window.FrameActive || Instance.WinHelper.GetForegroundWindow() == 0);

        // An item that the program measures or draws makes the frame a routine.
        internal static bool AsksOwner(WinWindow Window) => GetBar(Window) is { Freed: false } Menu && Menu.Items.Exists(IsMeasuredByOwner);

        internal static IEnumerator<RoutineStep> MeasureBar(BinaryEmulator Instance, WinWindow Window)
        {
            if (GetBar(Window) is not { } Menu || !HasUnmeasuredItem(Menu))
                yield break;

            yield return RoutineStep.Call(MeasureItems(Instance, Window, Menu));
            Window.MenuBarStale = true;
            if (!Window.Destroyed)
                Instance.WinHelper.MaterializeUserWindow(Window);
        }

        // An item keeps the size that its owner gave.
        private static IEnumerator<RoutineStep> MeasureItems(BinaryEmulator Instance, WinWindow Window, WinMenu Menu)
        {
            if (!HasUnmeasuredItem(Menu))
                yield break;

            yield return RoutineStep.Call(MenuDrawing.MeasureItems(Instance, Menu, Window.Hwnd, GetMetrics(Instance, Window).FontHeight));
            Menu.Width = 0;
        }

        private static bool HasUnmeasuredItem(WinMenu Menu) => Menu.Items.Exists(static Item => IsMeasuredByOwner(Item) && Item.BitmapWidth < 0);

        // The answer needs the place of the items, so the program is asked for their sizes first.
        internal static NTSTATUS AnswerFromBar(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, Func<ulong> Answer)
        {
            if (Window != null && (Menu.Flags & MenuFlagPopup) == 0 && HasUnmeasuredItem(Menu))
                return Win32kRoutine.Start(Instance, Routine => AnswerAfterMeasure(Routine, Instance, Window, Menu, Answer));

            Instance.SetRawSyscallReturn(Answer());
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static IEnumerator<RoutineStep> AnswerAfterMeasure(Win32kRoutine Routine, BinaryEmulator Instance, WinWindow Window, WinMenu Menu, Func<ulong> Answer)
        {
            yield return RoutineStep.Call(MeasureItems(Instance, Window, Menu));
            Routine.ReturnValue = Answer();
        }

        internal static IEnumerator<RoutineStep> DrawOwnerItems(BinaryEmulator Instance, WinWindow Window, ulong Hdc)
        {
            WinMenu Menu = GetBarHeight(Window) == 0 ? null : GetBar(Window);
            for (int i = 0; Menu != null && !Menu.Freed && Menu == GetBar(Window) && i < Menu.Items.Count; i++)
            {
                if (IsMeasuredByOwner(Menu.Items[i]))
                    yield return RoutineStep.Call(MenuDrawing.DrawItem(Instance, Menu, Menu.Items[i], GetBarCanvas(Instance, Window, Hdc), 0, false));
            }
        }

        internal static IEnumerator<RoutineStep> RedrawBar(BinaryEmulator Instance, WinWindow Window)
        {
            if (!Window.Visible || GetBarHeight(Window) == 0)
                yield break;

            yield return RoutineStep.Call(MeasureItems(Instance, Window, GetBar(Window)));
            ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, true);
            if (Hdc == 0)
                yield break;

            try
            {
                Win32kHelper.GetHostFrameInsets(Instance, Window, out int Left, out int Top, out int Right, out int Bottom);
                DrawBar(Instance, Window, Hdc, new GdiClipRect { Left = Left, Top = Top, Right = (int)Window.Width - Right, Bottom = (int)Window.Height - Bottom });
                yield return RoutineStep.Call(DrawOwnerItems(Instance, Window, Hdc));
            }
            finally
            {
                Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
            }
        }

        internal static int FindBarItem(BinaryEmulator Instance, ulong Hwnd, int ScreenX, int ScreenY)
        {
            const ulong TracksHotItems = 0x80000080;
            return (Win32kHelper.GetUserPreferencesMask(Instance) & TracksHotItems) == TracksHotItems
                && Instance.WinHelper.GetWindow(Hwnd) is { } Window && GetBar(Window) is { Freed: false } Menu
                ? HitTest(Instance, Window, Menu, ScreenX, ScreenY)
                : -1;
        }

        // NT: xxxHotTrackMenu.
        internal static bool HotTrackItem(BinaryEmulator Instance, ulong Hwnd, int Index, bool On)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) is not { } Window || GetBar(Window) is not { Freed: false } Menu || (uint)Index >= (uint)Menu.Items.Count)
                return false;

            WinMenuItem Item = Menu.Items[Index];
            if (On && (Item.State & 1) != 0)
                return false;

            Item.State = On ? Item.State | MfsHotTrack : Item.State & ~MfsHotTrack;
            PublishItem(Instance, Menu, Index);
            if (Window.Visible)
                MenuDrawing.DrawItemWhileReading(Instance, Window, Menu, Item);
            return true;
        }

        // NT: xxxHiliteMenuItem and xxxMNInvertItem.
        internal static IEnumerator<RoutineStep> HiliteItem(BinaryEmulator Instance, Win32kRoutine Routine, WinWindow Window, WinMenu Menu, int Index, bool On)
        {
            Routine.ReturnValue = 1;
            bool Bar = (Menu.Flags & MenuFlagPopup) == 0;
            if (Bar)
            {
                yield return RoutineStep.Call(MeasureItems(Instance, Window, Menu));
                RecomputeBarIfNeeded(Instance, Window, Menu);
            }

            uint WParam = 0;
            ulong LParam = 0;
            if (Index >= 0)
            {
                if (Index >= Menu.Items.Count || (Bar && Window.Minimized))
                    yield break;

                WinMenuItem Item = Menu.Items[Index];
                if ((Item.Type & MftSeparator) == 0)
                {
                    if (!SetHilite(Instance, Menu, Index, On))
                        yield break;

                    ulong Hdc = Window.Visible ? Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, Bar) : 0;
                    if (Hdc != 0)
                    {
                        try
                        {
                            yield return RoutineStep.Call(MenuDrawing.DrawItem(Instance, Menu, Item, GetBarCanvas(Instance, Window, Hdc) with { Bar = Bar }, 0, true));
                        }
                        finally
                        {
                            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
                        }
                    }
                }

                WParam = GetSelectionParameter(Item, Index, 0);
                LParam = Menu.Handle;
            }

            if (On)
                yield return RoutineStep.Send(Window.Hwnd, MenuLoop.WM_MENUSELECT, WParam, LParam);
        }

        // WM_MENUSELECT names a submenu by its place.
        internal static uint GetSelectionParameter(WinMenuItem Item, int Index, uint Flags)
        {
            const uint OpensPopup = 0x10;
            bool Popup = Item.SubMenu != null;
            Flags |= (Item.Type & 0x6B64) | (Item.State & 0x8B) | (Popup ? OpensPopup : 0);
            return (Popup ? (ushort)Index : (ushort)Item.Id) | Flags << 16;
        }

        // NT: xxxDWP_DoNCActivate.
        internal static IEnumerator<RoutineStep> ActivateFrame(BinaryEmulator Instance, Win32kRoutine Routine, WinWindow Window, bool Active, bool Redraw)
        {
            Routine.ReturnValue = 1;
            Window.FrameActive = Active;
            if (Redraw && !Window.Minimized)
                yield return RoutineStep.Call(RedrawBar(Instance, Window));
        }

        // NT: xxxDrawMenuBarUnderlines.
        internal static IEnumerator<RoutineStep> SetBarUnderlines(BinaryEmulator Instance, WinWindow Window, bool Shown)
        {
            if (Window.MenuUnderlines == Shown)
                yield break;

            Window.MenuUnderlines = Shown;
            yield return RoutineStep.Call(RedrawBar(Instance, Window));
        }

        // NT: MNPositionSysMenu. The one item of the system menu lies where the caption shows the icon.
        internal static void PlaceSystemMenu(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.SystemMenu is not { Items.Count: > 0 } Menu)
                return;

            Win32kHelper.GetOuterFrame(Instance, Window, out int Border, out int Caption);
            WinMenuItem Item = Menu.Items[0];
            int Size = Math.Max(Caption - 1, 0);
            (Item.X, Item.Y, Item.Width, Item.Height) = (Border, Border, Size, Size);
            (Menu.Width, Menu.Height, Menu.Notify) = (Size, Size, Window.Hwnd);
        }

        internal static MenuMetrics GetMetrics(BinaryEmulator Instance, WinWindow Window)
        {
            WinSysHelper Helper = Instance.WinHelper;
            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);
            IntPtr Font = Helper.EnsureDefaultTextFont(Dpi);
            Helper.TryGetDefaultCharDimensions(Dpi, out int CharWidth, out _);
            if (!Helper.GetTextMetrics(Font, out TextMetricsData Metrics))
                Metrics = Win32kHelper.DefaultTextMetrics;

            int Height = Metrics.Height + Metrics.ExternalLeading;
            return new MenuMetrics(Dpi, CharWidth, Height, Metrics.Ascent, Height + 2,
                WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricMenuHeight, Dpi), WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricMenuCheck, Dpi),
                WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricMenuWidth, Dpi));
        }

        internal static int GetScrollBand(BinaryEmulator Instance, WinWindow Window) => GetMetrics(Instance, Window).LineHeight;

        private static bool TryGetBrush(BinaryEmulator Instance, WinMenu Menu, out Win32kPenBrush Brush)
        {
            Brush = default;
            return Menu.Background != 0 && Win32kHelper.TryGetPenBrush(Instance, Menu.Background, out Brush) && !Brush.IsPen;
        }

        private static bool TryGetBrushColor(BinaryEmulator Instance, WinMenu Menu, out uint Color)
        {
            bool IsPlain = TryGetBrush(Instance, Menu, out Win32kPenBrush Brush) && Brush is { Pattern: null, IsNull: false };
            Color = Brush.ColorRef;
            return IsPlain;
        }

        internal static bool HasOneColor(BinaryEmulator Instance, WinMenu Menu) => Menu.Background == 0 || TryGetBrushColor(Instance, Menu, out _);

        internal static uint GetBackground(BinaryEmulator Instance, WinMenu Menu, bool Bar)
            => TryGetBrushColor(Instance, Menu, out uint Color) ? Color : Instance.WinHelper.GetSystemColor(Bar ? Win32kHelper.COLOR_MENUBAR : Win32kHelper.COLOR_MENU);

        // NT: GreSelectBrush leaves the brush of the DC when the one of the menu is gone.
        internal static void FillBackground(BinaryEmulator Instance, WinMenu Menu, bool Bar, ulong Hdc, in GdiClipRect Rect)
        {
            if (Menu.Background == 0)
                Win32kHelper.FillDcRect(Instance, Hdc, Rect, GetBackground(Instance, Menu, Bar));
            else if (!Win32kHelper.IsEmpty(Rect))
                Win32kHelper.PatBltDc(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top, Win32kHelper.PatCopy,
                    TryGetBrush(Instance, Menu, out _) ? Menu.Background : Instance.WinHelper.ReadDcSelectedBrush(Hdc));
        }

        // NT: MNIsCachedBmpOnly.
        internal static bool IsSystemBitmapOnly(WinMenuItem Item) => (Item.State & ItemStateSystemBitmap) != 0 && Item.Text == null;

        // NT: MNDrawHilite.
        internal static bool IsHilited(WinMenuItem Item) => (Item.State & MfsHilite) != 0 && !IsSystemBitmapOnly(Item);

        internal static bool IsLit(WinMenuItem Item) => IsHilited(Item) || (Item.State & MfsHotTrack) != 0;

        internal static bool IsMeasuredByOwner(WinMenuItem Item) => (Item.Type & MftOwnerDraw) != 0 || Item.ItemBitmap == HbmMenuCallback;

        // The text ends at a tab. What follows goes to the next column, or to the right end after a backspace.
        internal static void SplitText(string Text, out string Before, out string After, out bool Right)
        {
            int End = Text.AsSpan().IndexOfAny('\t', '\b');
            Before = End < 0 ? Text : Text.Substring(0, End);
            After = End < 0 ? string.Empty : Text.Substring(End + 1);
            Right = End >= 0 && Text[End] == '\b';
        }

        internal static string RemovePrefix(string Text, out int Mnemonic)
        {
            Mnemonic = -1;
            if (Text.IndexOf('&') < 0)
                return Text;

            StringBuilder Builder = new StringBuilder(Text.Length);
            for (int i = 0; i < Text.Length; i++)
            {
                if (Text[i] == '&')
                {
                    if (++i >= Text.Length)
                        break;
                    if (Text[i] != '&')
                        Mnemonic = Builder.Length;
                }

                Builder.Append(Text[i]);
            }

            return Builder.ToString();
        }

        private static void MeasureBitmap(BinaryEmulator Instance, WinMenuItem Item, in MenuMetrics Metrics)
        {
            if (Item.ItemBitmap is 0 or HbmMenuCallback || Item.BitmapWidth >= 0)
                return;

            if (Item.ItemBitmap > HbmMenuPopupMinimize && Win32kHelper.TryGetBitmap(Instance, Item.ItemBitmap, out Win32kBitmap Bitmap))
                (Item.BitmapWidth, Item.BitmapHeight) = (Bitmap.Width, Bitmap.Height);
            else
                (Item.BitmapWidth, Item.BitmapHeight) = (Metrics.SizeWidth + (Item.ItemBitmap == HbmMenuSystem ? 2 : 0), Metrics.RowHeight);
        }

        // NT: xxxMNItemSize for a popup.
        private static void MeasurePopupItem(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuMetrics Metrics, out int Width, out int Height)
        {
            if ((Item.Type & MftOwnerDraw) != 0)
            {
                Width = Math.Max(Item.BitmapWidth, 0) + 2 * Metrics.CharWidth;
                Height = Item.BitmapHeight >= 0 ? Item.BitmapHeight : Metrics.FontHeight;
                return;
            }

            if ((Item.Type & MftSeparator) != 0)
            {
                (Width, Height) = (0, Metrics.RowHeight / 2);
                return;
            }

            MeasureBitmap(Instance, Item, Metrics);
            Width = Math.Max(Item.BitmapWidth, 0);
            Height = Math.Max(Item.BitmapHeight, 0);
            if (Item.Text != null)
            {
                int Tab = Item.Text.IndexOf('\t');
                string Before = Tab < 0 ? Item.Text : Item.Text.Substring(0, Tab);
                Instance.WinHelper.MeasureText(Instance.WinHelper.EnsureMenuFont(Metrics.Dpi, (Item.State & MfsDefault) != 0, true), RemovePrefix(Before, out _), out int TextWidth, out _);
                Height = Math.Max(Height, Metrics.LineHeight);
                Width += TextWidth + (Width != 0 ? 2 : 0);
            }

            if ((Menu.Flags & MnsCheckOrBitmap) != 0 || (Menu.Flags & MnsNoCheck) == 0)
                Width += Metrics.CheckSize;
            Width += 6;
            Height += 2;
        }

        // NT: xxxMNRecalcTabStrings. All items of a column get its width. The answer is its right end.
        private static int EndColumn(BinaryEmulator Instance, WinMenu Menu, int First, int End, int Left, int Widest, in MenuMetrics Metrics)
        {
            int Right = 0;
            bool AllOwnerDrawn = true;
            for (int i = First; i < End; i++)
            {
                WinMenuItem Item = Menu.Items[i];
                int After = 0;
                if ((Item.Type & MftOwnerDraw) == 0)
                {
                    AllOwnerDrawn = false;
                    if (Item.Text != null)
                    {
                        int Tab = Item.Text.IndexOf('\t');
                        if (Tab >= 0)
                        {
                            Instance.WinHelper.MeasureText(Instance.WinHelper.EnsureMenuFont(Metrics.Dpi, false, true), Item.Text.Substring(Tab + 1), out After, out _);
                            After += Metrics.CharWidth;
                        }
                    }
                }

                Item.TabWidth = Widest;
                Right = Math.Max(Right, Left + Widest + After);
            }

            if (!AllOwnerDrawn)
                Right += Metrics.CheckSize + Metrics.CharWidth;
            for (int i = First; i < End; i++)
                Menu.Items[i].Width = Right - Left;
            return Right;
        }

        // NT: xxxMNCompute for a popup, and MNCheckScroll.
        internal static void ComputePopup(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, int MaxHeight, out int Width, out int Height)
        {
            const int ColumnGap = 4;
            const int Frame = 6;

            MenuMetrics Metrics = GetMetrics(Instance, Window);
            List<WinMenuItem> Items = Menu.Items;
            int X = 0;
            int Y = 0;
            int First = 0;
            int Widest = 0;
            int ImageWidth = 0;
            bool HasImages = false;
            Menu.Height = 0;
            for (int i = 0; i < Items.Count; i++)
            {
                WinMenuItem Item = Items[i];
                MeasurePopupItem(Instance, Menu, Item, Metrics, out int ItemWidth, out int ItemHeight);
                ImageWidth = Math.Max(ImageWidth, Item.ItemBitmap != 0 ? Item.BitmapWidth : 0);
                HasImages |= Item.ItemBitmap != 0 && Item.Text != null;
                if ((Item.Type & MftBreak) != 0)
                {
                    X = EndColumn(Instance, Menu, First, i, X, Widest, Metrics) + ColumnGap;
                    (Y, First, Widest) = (0, i, 0);
                }

                (Item.X, Item.Y, Item.Height) = (X, Y, ItemHeight);
                Y += ItemHeight;
                Widest = Math.Max(Widest, ItemWidth);
                Menu.Height = Math.Max(Menu.Height, Y);
            }

            Menu.Width = EndColumn(Instance, Menu, First, Items.Count, X, Widest, Metrics);
            Menu.TextLeft = !HasImages || First != 0 ? 0
                : 4 + ((Menu.Flags & MnsNoCheck) != 0 ? ImageWidth : (Menu.Flags & MnsCheckOrBitmap) != 0 ? Math.Max(ImageWidth, Metrics.CheckSize) : ImageWidth + Metrics.CheckSize);

            if (Menu.MaxHeight != 0)
                MaxHeight = (int)Math.Min(Menu.MaxHeight, (uint)MaxHeight);
            Menu.Scrolls = Items.Count != 0 && Items[0].Width == Menu.Width && Menu.Height > MaxHeight - Frame;
            if (Menu.Scrolls)
                LimitHeight(Menu, MaxHeight - Frame - 2 * Metrics.LineHeight);
            else
                Menu.TopItem = Menu.MaxTop = 0;

            Width = Menu.Width;
            Height = Menu.Height + (Menu.Scrolls ? 2 * Metrics.LineHeight : 0);
            for (int i = 0; i < Items.Count; i++)
            {
                if (!PublishItem(Instance, Menu, i))
                    break;
            }
        }

        private static void LimitHeight(WinMenu Menu, int Room)
        {
            List<WinMenuItem> Items = Menu.Items;
            int Shown = 1;
            while (Shown < Items.Count && Items[Shown].Y <= Room)
                Shown++;

            Menu.Height = Shown > 1 ? Items[Shown - 1].Y : Items[0].Height;
            int Top = Items.Count - 1;
            for (int Rest = Items[Top].Height; Top > 0 && Rest + Items[Top - 1].Height <= Menu.Height; Rest += Items[--Top].Height)
            {
            }

            Menu.MaxTop = Top;
            Menu.TopItem = Math.Min(Menu.TopItem, Top);
        }

        // False when it is as asked already.
        internal static bool SetHilite(BinaryEmulator Instance, WinMenu Menu, int Index, bool On)
        {
            WinMenuItem Item = Menu.Items[Index];
            if ((Item.State & MfsHilite) != 0 == On)
                return false;

            Item.State ^= MfsHilite;
            PublishItem(Instance, Menu, Index);
            return true;
        }

        internal static void ClearHilite(BinaryEmulator Instance, WinMenu Menu)
        {
            for (int i = 0; i < Menu.Items.Count; i++)
                SetHilite(Instance, Menu, i, false);
        }

        // NT: MNFindNextValidItem. An item that is grayed can be selected.
        internal static int FindNextItem(WinMenu Menu, int Index, int Step, bool Separators = false)
        {
            int Count = Menu.Items.Count;
            bool Known = (uint)Index < (uint)Count;
            int Start = Known ? Index : Step > 0 ? -1 : Count;
            for (int i = 1; i <= Count; i++)
            {
                int Candidate = (Start + Step * i % Count + Count) % Count;
                if (Known && Candidate == Index && Count != 1)
                    break;

                WinMenuItem Item = Menu.Items[Candidate];
                if ((Item.Type & MftSeparator) != 0 ? Separators : Item.ItemBitmap - 2 > HbmMenuMbarMinimizeD - 2)
                    return Candidate;
            }

            return -1;
        }

        // NT: MNFindItemInColumn. The nearest item of the next column.
        internal static int FindItemBeside(WinMenu Menu, int Index, int Step, bool Rows = false)
        {
            int First = FindNextItem(Menu, -1, Step);
            if (First < 0 || (uint)Index >= (uint)Menu.Items.Count)
                return -1;

            WinMenuItem From = Menu.Items[Index];
            int Best = -1;
            int BestX = 20000;
            int BestY = 20000;
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                Index = FindNextItem(Menu, Index, Step);
                if (Index < 0 || Index == First)
                    break;

                int X = Math.Abs(Menu.Items[Index].X - From.X);
                int Y = Math.Abs(Menu.Items[Index].Y - From.Y);
                if (Y < BestY && (Rows || X != 0) && X <= BestX)
                    (Best, BestX, BestY) = (Index, X, Y);
            }

            return Best;
        }

        // NT: xxxMNFindChar. An underlined letter wins over a first letter.
        private static int FindLetter(WinMenu Menu, char Character, int Start)
        {
            int First = -1;
            char Wanted = char.ToUpperInvariant(Character);
            int Index = Start;
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                Index = FindNextItem(Menu, Index, 1, Separators: true);
                if (Index < 0)
                    Index = Start;
                if (Index < 0)
                    break;

                string Text = Menu.Items[Index].Text;
                if (string.IsNullOrEmpty(Text))
                    continue;

                string Shown = RemovePrefix(Text[0] == '\b' ? Text.Substring(1) : Text, out int Mnemonic);
                if (Mnemonic >= 0 && char.ToUpperInvariant(Shown[Mnemonic]) == Wanted)
                    return Index;

                if (First < 0 && Shown.Length != 0 && Text[0] != '&' && char.ToUpperInvariant(Shown[0]) == Wanted)
                    First = Index;
                if (Index == Start)
                    break;
            }

            return First;
        }

        // NT: the search in xxxMNChar. -1 for no item, -2 when all that match are grayed.
        internal static int FindCharacter(WinMenu Menu, char Character, int Start, out bool Only)
        {
            Only = false;
            int First = FindLetter(Menu, Character, Start);
            if (First < 0)
                return -1;

            int Found = First;
            while (IsGrayed(Found))
            {
                Found = FindLetter(Menu, Character, Found);
                if (Found == First)
                    return -2;
            }

            int Other = Found;
            do
            {
                Other = FindLetter(Menu, Character, Other);
            }
            while (IsGrayed(Other) && Other != First);

            Only = Other == First || Other == Found;
            return Found;

            bool IsGrayed(int Index) => Index >= 0 && (Menu.Items[Index].State & MfsDisabledGrayed) != 0;
        }

        // NT: xxxGetMenuItemRect. Screen coordinates. Popup items are placed on the window's client area.
        internal static bool GetItemRect(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, uint Index, out GdiClipRect Rect)
        {
            Rect = default;
            if (Index >= (uint)Menu.Items.Count || Window == null)
                return false;

            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect);
            bool RightToLeft = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0;
            GdiClipRect Origin = WindowRect;
            if ((Menu.Flags & MenuFlagPopup) != 0)
                Origin = ClientRect;
            else
                RecomputeBarIfNeeded(Instance, Window, Menu);

            WinMenuItem Item = Menu.Items[(int)Index];
            int Left = RightToLeft ? Origin.Right - (Item.X + Item.Width) : Origin.Left + Item.X;
            int Top = Origin.Top + Item.Y;
            Rect = new GdiClipRect { Left = Left, Top = Top, Right = Left + Item.Width, Bottom = Top + Item.Height };
            return true;
        }

        // NT: MNItemHitTest. -1 for no item, -3 above a popup's items and -4 below them.
        internal static int HitTest(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, int ScreenX, int ScreenY)
        {
            if (Menu.Items.Count == 0)
                return -1;

            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect);
            bool RightToLeft = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0;
            int X;
            int Y;
            if ((Menu.Flags & MenuFlagPopup) == 0)
            {
                RecomputeBarIfNeeded(Instance, Window, Menu);
                X = RightToLeft ? WindowRect.Right - ScreenX : ScreenX - WindowRect.Left;
                Y = ScreenY - WindowRect.Top;
            }
            else
            {
                if (ScreenX >= WindowRect.Right - 3 || ScreenX < WindowRect.Left + 3 || ScreenY < WindowRect.Top + 3 || ScreenY >= WindowRect.Bottom - 3)
                    return -1;

                X = RightToLeft ? ClientRect.Right - ScreenX : ScreenX - ClientRect.Left;
                Y = ScreenY - ClientRect.Top;
                if (Y < 0)
                    return -3;
                if (Y >= Menu.Height)
                    return -4;
                if (Menu.Scrolls && Menu.TopItem < Menu.Items.Count)
                    Y += Menu.Items[Menu.TopItem].Y;
            }

            List<WinMenuItem> Items = Menu.Items;
            for (int i = 0; i < Items.Count; i++)
            {
                WinMenuItem Item = Items[i];
                if (X >= Item.X && X < Item.X + Item.Width && Y >= Item.Y && Y < Item.Y + Item.Height)
                    return i;
            }

            return -1;
        }

        // NT: xxxGetMenuBarInfo for OBJID_MENU. The rectangle stays empty until the bar was computed.
        internal static bool GetBarInfo(BinaryEmulator Instance, WinWindow Window, uint Index, out ulong Handle, out GdiClipRect Rect)
        {
            Handle = 0;
            Rect = default;
            WinMenu Menu = GetBar(Window);
            if (Menu == null || Menu.Freed || Index > (uint)Menu.Items.Count)
                return false;

            Handle = Menu.Handle;
            if (Menu.Width == 0 || Menu.Height == 0)
                return true;

            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out _);
            bool RightToLeft = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0;
            int Left;
            int Top;
            int Width;
            int Height;
            if (Index != 0)
            {
                WinMenuItem Item = Menu.Items[(int)Index - 1];
                Left = RightToLeft ? WindowRect.Right - Item.X - Item.Width : WindowRect.Left + Item.X;
                Top = WindowRect.Top + Item.Y;
                Width = Item.Width;
                Height = Item.Height;
            }
            else
            {
                Win32kHelper.GetHostFrameInsets(Instance, Window, out int Border, out int FrameTop, out _, out _);
                Left = RightToLeft ? WindowRect.Right - Border - Menu.Width : WindowRect.Left + Border;
                Top = WindowRect.Top + FrameTop;
                Width = Menu.Width;
                Height = Menu.Height;
            }

            Rect = new GdiClipRect { Left = Left, Top = Top, Right = Left + Width, Bottom = Top + Height };
            return true;
        }

        // NT: xxxCalcMenuBar. The height of the bar laid out at the given window offsets.
        internal static int CalcBar(BinaryEmulator Instance, WinWindow Window, int Left, int Top, int BarWidth)
        {
            WinMenu Menu = GetBar(Window);
            if (Menu == null || Menu.Freed)
                return 0;

            return ComputeBar(Instance, Window, Menu, Left, Top, BarWidth);
        }

        private const uint ClientLoadMenuCallbackIndex = 76;
        private const ulong CallbackArgumentReserve = 0x100;
        private const int LoadMenuMessageSize64 = 0x40;
        private const int LoadMenuMessageSize32 = 0x24;
        private const uint SystemMenuResource = 16;
        private const uint HorizontalScrollMenuResource = 64;
        private const uint VerticalScrollMenuResource = 80;
        internal const uint MnsCheckOrBitmap = 0x04000000;
        internal const uint MnsNotifyByPos = 0x08000000;
        internal const uint MnsNoCheck = 0x80000000;

        internal static bool HasSystemMenuStyle(WinWindow Window) => (Window.Style & Win32kHelper.WindowStyleSysMenu) != 0;

        // NT: xxxSetSystemMenu.
        internal static void ReplaceSystemMenu(BinaryEmulator Instance, WinWindow Window, WinMenu Menu)
        {
            WinMenu Old = Window.SystemMenu;
            LockWindowMenu(Instance, Window, Menu, System: true);
            if (Old != null && Old != Menu && !Old.Freed)
                Destroy(Instance, Old);
        }

        // NT: xxxGetSystemMenu. The window holds a menu bar whose first popup is the system menu. True while user32
        // loads it.
        internal static bool GetSystemMenu(BinaryEmulator Instance, WinWindow Window, bool Revert, out ulong Result)
        {
            Result = 0;
            WinMenu System = Window.SystemMenu;
            if (Revert)
            {
                if (System != null)
                {
                    Window.SystemMenu = null;
                    if (ReleaseWindowMenu(Instance, Window, System))
                        Destroy(Instance, System);
                    Instance.WinHelper.MaterializeUserWindow(Window);
                }
            }
            else if (System == null && HasSystemMenuStyle(Window))
            {
                return BeginClientLoadMenu(Instance, 0, SystemMenuResource, new SystemMenuLoad(Window.Hwnd));
            }

            Result = SystemSubMenu(Instance, Window);
            return false;
        }

        // NT: xxxGetScrollMenu.
        internal static WinMenu GetScrollMenu(BinaryEmulator Instance, bool Vertical)
        {
            MenuState State = GetState(Instance);
            WinMenu Menu = Vertical ? State.VerticalScrollMenu : State.HorizontalScrollMenu;
            return Menu is { Freed: false, Items: [{ SubMenu: { } SubMenu }, ..] } ? SubMenu : null;
        }

        internal static bool BeginLoadScrollMenu(BinaryEmulator Instance, bool Vertical)
            => GetScrollMenu(Instance, Vertical) == null
                && BeginClientLoadMenu(Instance, 0, Vertical ? VerticalScrollMenuResource : HorizontalScrollMenuResource, new ScrollMenuLoad(Vertical));

        // NT: xxxSetSysMenu. A window with no system menu of its own shares one, which is set up again before each use.
        internal static void UpdateSystemMenu(BinaryEmulator Instance, WinWindow Window)
        {
            WinMenu Menu = Get(Instance, SystemSubMenu(Instance, Window));
            if (Menu == null)
                return;

            uint Style = Window.Style;
            bool HasMaximizeBox = (Style & Win32kHelper.WindowStyleMaximizeBox) != 0;
            bool Fills = Window.Maximized && !Window.Minimized && HasMaximizeBox;
            bool HasDialogFrame = (Style & Win32kHelper.WindowStyleCaption) == Win32kHelper.WindowStyleDlgFrame
                || (Window.ExStyle & Win32kHelper.WindowExStyleDlgModalFrame) != 0;
            if (!HasDialogFrame || (Style & (Win32kHelper.WindowStyleMinimizeBox | Win32kHelper.WindowStyleMaximizeBox | Win32kHelper.WindowStyleThickFrame)) != 0)
            {
                Enable(Win32kHelper.ScSize, !Window.Minimized && !Fills && (Style & Win32kHelper.WindowStyleThickFrame) != 0);
                Enable(Win32kHelper.ScMinimize, !Window.Minimized && (Style & Win32kHelper.WindowStyleMinimizeBox) != 0);
                Enable(Win32kHelper.ScMaximize, HasMaximizeBox && !Window.Maximized);
                Enable(Win32kHelper.ScRestore, Window.Minimized || Fills);
            }

            Enable(Win32kHelper.ScMove, Window.Minimized ? Window.ParentHwnd != 0 : !Fills || (Window.ParentHwnd == 0 && Win32kHelper.IsSmallerThanWorkArea(Window)));
            SetDefaultItem(Instance, Menu, Window.Minimized ? Win32kHelper.ScRestore : Win32kHelper.ScClose, ByPosition: false);

            void Enable(uint Command, bool Enabled) =>
                ChangeItemState(Instance, Menu.Handle, Command, Enabled ? 0 : MfsDisabledGrayed, MfsDisabledGrayed, out _);
        }

        internal static bool AllowsSize(BinaryEmulator Instance, WinWindow Window)
        {
            UpdateSystemMenu(Instance, Window);
            return Get(Instance, SystemSubMenu(Instance, Window)) is not { } Menu || !TryLookUp(Instance, Menu, Win32kHelper.ScSize, false, out WinMenu Owner, out int Index)
                || (Owner.Items[Index].State & MfsDisabledGrayed) == 0;
        }

        internal static ulong SystemSubMenu(BinaryEmulator Instance, WinWindow Window)
        {
            WinMenu System = Window.SystemMenu;
            if (System == null || System.Items.Count == 0 || System.Items[0].SubMenu == null)
                return 0;

            WinMenu SubMenu = System.Items[0].SubMenu;
            SubMenu.Flags |= MenuFlagSystem;
            SubMenu.Notify = Window.Hwnd;
            PublishHeader(Instance, SubMenu);
            return SubMenu.Handle;
        }

        // NT: xxxCreateWindowEx loads the class menu of a window that got none. The window starts without one when
        // the load fails.
        internal static bool BeginLoadClassMenu(BinaryEmulator Instance, WinWindowClass Class, WinWindowCreation Creation)
        {
            if (Class.ClientMenuName == 0 || !BeginClientLoadMenu(Instance, Class.InstanceHandle, Class.ClientMenuName, Creation))
                return false;

            Creation.Step = WinWindowCreationStep.LoadMenu;
            return true;
        }

        internal static void FinishLoadClassMenu(BinaryEmulator Instance, WinWindow Window, ulong Loaded)
        {
            WinMenu Menu = Get(Instance, Loaded);
            if (Menu != null && !Window.Destroyed && !Win32kHelper.IsChild(Window))
            {
                Window.MenuBarStale = true;
                LockWindowMenu(Instance, Window, Menu, System: false);
            }
        }

        // NT: xxxClientLoadMenu. user32 calls LoadMenuW on the module, or on itself for a NULL module, and returns the menu.
        private static bool BeginClientLoadMenu(BinaryEmulator Instance, ulong Module, ulong Name, WinCallbackContinuation Continuation)
        {
            if (!Win32kHelper.TryBeginUserCallback(Instance, ClientLoadMenuCallbackIndex, CallbackArgumentReserve, out ulong Callback, out ulong Message))
                return false;

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            int Size = Is64 ? LoadMenuMessageSize64 : LoadMenuMessageSize32;
            Span<byte> Data = stackalloc byte[LoadMenuMessageSize64];
            Data = Data.Slice(0, Size);
            Data.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Data, (uint)Size);
            if (Is64)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x28), Module);
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x38), Name);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x18), (uint)Module);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x20), (uint)Name);
            }

            if (!Instance._emulator.WriteMemory(Message, Data))
                return false;

            return Instance.WinHelper.EnterUserCallback(Callback, ClientLoadMenuCallbackIndex, Message, Continuation);
        }

        private static ulong FinishLoadSystemMenu(BinaryEmulator Instance, ulong Hwnd, ulong Loaded)
        {
            WinMenu Menu = Get(Instance, Loaded);
            if (Menu == null)
                return 0;

            SetMenuInfo(Instance, Menu, MimStyle | MimApplyToSubMenus, MnsCheckOrBitmap, 0, 0, 0, 0);
            SetSystemBitmap(Instance, Menu, Win32kHelper.ScClose, HbmMenuPopupClose);
            SetSystemBitmap(Instance, Menu, Win32kHelper.ScMinimize, HbmMenuPopupMinimize);
            SetSystemBitmap(Instance, Menu, Win32kHelper.ScMaximize, HbmMenuPopupMaximize);
            SetSystemBitmap(Instance, Menu, Win32kHelper.ScRestore, HbmMenuPopupRestore);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null || Window.Destroyed)
            {
                Destroy(Instance, Menu);
                return 0;
            }

            ReplaceSystemMenu(Instance, Window, Menu);
            return SystemSubMenu(Instance, Window);
        }

        private static void SetSystemBitmap(BinaryEmulator Instance, WinMenu Menu, uint Command, ulong Bitmap)
        {
            MenuItemInfo Info = new MenuItemInfo(MiimBitmap, 0, 0, 0, 0, 0, 0, 0, Bitmap);
            SetInfo(Instance, Menu, Command, false, Info, null);
        }

        internal static ulong GetClientAddress(WinMenu Menu) => Menu == null || Menu.Freed ? 0 : Menu.ObjectAddress;

        private static bool PublishHeader(BinaryEmulator Instance, WinMenu Menu)
        {
            if (Menu.Freed)
                return false;

            Span<byte> Data = stackalloc byte[(int)MenuObjectSize];
            Data.Clear();
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(MenuHandleOffset), Menu.Handle);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(MenuSelfOffset), Menu.ObjectAddress);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(MenuDataOffset), Menu.MenuData);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(MenuBackgroundOffset), Menu.Background);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(MenuItemsOffset), Menu.Items.Count == 0 ? 0 : Menu.Block);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(MenuFlagsOffset), Menu.Flags);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(MenuCountOffset), (uint)Menu.Items.Count);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(MenuHelpIdOffset), Menu.ContextHelpId);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(MenuMaxHeightOffset), Menu.MaxHeight);
            return Instance._emulator.WriteMemory(Menu.ObjectAddress, Data);
        }

        private static bool PublishItem(BinaryEmulator Instance, WinMenu Menu, int Index)
        {
            WinMenuItem Item = Menu.Items[Index];
            if (Menu.Block == 0 || (uint)Index >= Menu.ItemCapacity)
                return Publish(Instance, Menu);

            Span<byte> Data = stackalloc byte[(int)ItemSize];
            Data.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(ItemTypeOffset), Item.Type);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(ItemStateOffset), Item.State);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(ItemIdOffset), Item.Id);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemSubMenuOffset), GetClientAddress(Item.SubMenu));
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemCheckedOffset), Item.CheckedBitmap);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemUncheckedOffset), Item.UncheckedBitmap);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemTextOffset), Item.Text == null ? 0 : Item.TextAddress);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(ItemTextLengthOffset), (uint)(Item.Text?.Length ?? 0));
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemDataOffset), Item.ItemData);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ItemXOffset), Item.X);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ItemYOffset), Item.Y);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ItemWidthOffset), Item.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ItemHeightOffset), Item.Height);
            BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(ItemBitmapOffset), Item.ItemBitmap);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(ItemUnderlineOffset), -1);
            return Instance._emulator.WriteMemory(Menu.Block + (ulong)Index * ItemSize, Data);
        }

        private static bool Publish(BinaryEmulator Instance, WinMenu Menu, bool Resizes = true)
        {
            if (Menu.Freed)
                return false;

            if (Resizes)
                Menu.Width = Menu.Height = 0;
            List<WinMenuItem> Items = Menu.Items;
            if (Items.Count == 0)
                return PublishHeader(Instance, Menu);

            ulong NewText = 0;
            foreach (WinMenuItem Item in Items)
            {
                if (Item.Text != null && Item.TextAddress == 0)
                    NewText += TextBytes(Item.Text);
            }

            if (!Fits(Menu, Items.Count, NewText))
            {
                if (!MoveToNewBlock(Instance, Menu, Items.Count, 0))
                    return false;
            }
            else
            {
                foreach (WinMenuItem Item in Items)
                {
                    if (Item.Text != null && Item.TextAddress == 0 && !WriteText(Instance, Menu, Item))
                        return false;
                }
            }

            for (int i = 0; i < Items.Count; i++)
            {
                if (!PublishItem(Instance, Menu, i))
                    return false;
            }

            return PublishHeader(Instance, Menu);
        }

        // NT allocates before it changes a menu, so a desktop heap that cannot hold the change leaves the menu as it was.
        private static bool Reserve(BinaryEmulator Instance, WinMenu Menu, int Count, string Text)
        {
            ulong Extra = Text == null ? 0 : TextBytes(Text);
            return Fits(Menu, Count, Extra) || MoveToNewBlock(Instance, Menu, Count, Extra);
        }

        private static bool Fits(WinMenu Menu, int Count, ulong NewText) =>
            Menu.Block != 0 && (uint)Count <= Menu.ItemCapacity
            && Menu.StringUsed + NewText <= Menu.BlockBytes - Menu.ItemCapacity * (ulong)ItemSize;

        private static uint TextBytes(string Text) => ((uint)Text.Length * 2 + 2 + 7) & ~7u;

        private static bool WriteText(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item)
        {
            ulong Address = Menu.Block + Menu.ItemCapacity * ItemSize + Menu.StringUsed;
            int Bytes = Item.Text.Length * 2;
            Span<byte> Span = Instance.WinHelper.Shared.GetSpan((uint)Bytes + 2).Slice(0, Bytes + 2);
            Encoding.Unicode.GetBytes(Item.Text, Span);
            Span[Bytes] = 0;
            Span[Bytes + 1] = 0;
            if (!Instance._emulator.WriteMemory(Address, Span))
                return false;

            Item.TextAddress = Address;
            Menu.StringUsed += TextBytes(Item.Text);
            return true;
        }

        // NT: a failed DesktopAlloc leaves the last error as it was.
        private static bool MoveToNewBlock(BinaryEmulator Instance, WinMenu Menu, int Count, ulong ExtraText)
        {
            uint Capacity = Math.Max(8u, (uint)Count * 2);
            ulong Strings = ExtraText;
            foreach (WinMenuItem Item in Menu.Items)
            {
                if (Item.Text != null)
                    Strings += TextBytes(Item.Text);
            }

            // Every live block is charged to the desktop heap, so all menus together stay inside it.
            MenuState State = GetState(Instance);
            ulong Needed = Capacity * (ulong)ItemSize + Strings * 2;
            ulong Available = Instance.WinHelper.DesktopHeapBytes - Math.Min(State.HeapCharged - Menu.BlockBytes, Instance.WinHelper.DesktopHeapBytes);
            if (Needed > Math.Min(Available, MaxBlockBytes))
                return false;

            uint Bytes = (uint)Math.Max(MinBlockBytes, (Needed + MinBlockBytes - 1) & ~(ulong)(MinBlockBytes - 1));
            ulong Block = TakeSpareBlock(State, Bytes, out uint BlockBytes);
            if (Block == 0)
            {
                Block = Instance.MapUniqueAddress(Bytes, MemoryProtection.ReadWrite);
                BlockBytes = Bytes;
                if (Block == 0)
                    return false;
            }

            RetireBlock(Instance, State, Menu);
            Menu.Block = Block;
            Menu.BlockBytes = BlockBytes;
            State.HeapCharged += BlockBytes;
            Menu.ItemCapacity = Capacity;
            Menu.StringUsed = 0;
            foreach (WinMenuItem Item in Menu.Items)
            {
                Item.TextAddress = 0;
                if (Item.Text != null && !WriteText(Instance, Menu, Item))
                    return false;
            }

            return true;
        }

        private static ulong TakeSpareBlock(MenuState State, uint Bytes, out uint BlockBytes)
        {
            List<(ulong Address, uint Bytes)> Spares = State.SpareBlocks;
            for (int i = 0; i < Spares.Count; i++)
            {
                if (Spares[i].Bytes >= Bytes)
                {
                    (ulong Address, uint Size) = Spares[i];
                    Spares.RemoveAt(i);
                    BlockBytes = Size;
                    return Address;
                }
            }

            BlockBytes = 0;
            return 0;
        }

        // A user32 reader can still hold the old rgItems. The block stays mapped and serves the next menu, as freed
        // desktop heap does, until it is the oldest spare past the budget.
        private static void RetireBlock(BinaryEmulator Instance, MenuState State, WinMenu Menu)
        {
            if (Menu.Block == 0)
                return;

            List<(ulong Address, uint Bytes)> Spares = State.SpareBlocks;
            if (Spares.Count >= Settings.MemoryBudget.UserMenuSpareBlocks)
            {
                Instance.UnmapMemoryRegion(Spares[0].Address);
                Spares.RemoveAt(0);
            }

            Spares.Add((Menu.Block, Menu.BlockBytes));
            State.HeapCharged -= Menu.BlockBytes;
            Menu.Block = 0;
            Menu.BlockBytes = 0;
            Menu.ItemCapacity = 0;
            Menu.StringUsed = 0;
        }

        private sealed class ScrollMenuLoad(bool Vertical) : WinCallbackContinuation
        {
            internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
            {
                MenuState State = GetState(Emulator);
                WinMenu Menu = Get(Emulator, Value);
                if (Vertical)
                    State.VerticalScrollMenu = Menu;
                else
                    State.HorizontalScrollMenu = Menu;
                return false;
            }
        }

        private sealed class SystemMenuLoad : WinCallbackContinuation
        {
            private readonly ulong Hwnd;

            internal SystemMenuLoad(ulong Hwnd)
            {
                this.Hwnd = Hwnd;
            }

            internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
            {
                Value = FinishLoadSystemMenu(Emulator, Hwnd, Value);
                return false;
            }
        }
    }
}
