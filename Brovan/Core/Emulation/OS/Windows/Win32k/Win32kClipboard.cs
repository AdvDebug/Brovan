using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    /// <summary>
    /// The clipboard of the window station this process uses, by the rules of win32k. Its state is in a
    /// <see cref="SharedClipboard"/>, and this class keeps what belongs to the process alone. Everything runs under KernelLock.
    /// </summary>
    internal sealed class Win32kClipboard
    {
        private const uint TextFormat = 1;
        private const uint BitmapFormat = 2;
        private const uint MetafileFormat = 3;
        private const uint OemTextFormat = 7;
        private const uint DibFormat = 8;
        private const uint PaletteFormat = 9;
        private const uint UnicodeTextFormat = 13;
        private const uint EnhancedMetafileFormat = 14;
        private const uint LocaleFormat = 16;
        private const uint DibV5Format = 17;

        private const uint WM_RENDERFORMAT = 0x0305;
        private const uint WM_RENDERALLFORMATS = 0x0306;
        private const uint WM_DESTROYCLIPBOARD = 0x0307;
        private const uint WM_DRAWCLIPBOARD = 0x0308;
        private const uint WM_CHANGECBCHAIN = 0x030D;
        private const uint WM_CLIPBOARDUPDATE = 0x031D;

        private const uint RenderTimeoutMilliseconds = 30000;
        private const uint DestroyTimeoutMilliseconds = 5000;

        private const uint ERROR_CLIPBOARD_NOT_OPEN = 1418;
        private const AccessMask AccessClipboard = (AccessMask)0x4;

        private const int MetadataBytes = 3 * sizeof(uint);
        private const uint MetadataVersion = 1;

        // user32 sets data right after it made it, so only data that nobody set is ever this old.
        private const int MaxUnset = 64;

        private readonly BinaryEmulator Instance;

        private SharedClipboard Record;
        private WinWindowStation Station;
        private bool Ended;
        private bool ReportedRecord;

        // Newest first, as NT links them.
        private readonly List<ulong> Listeners = new List<ulong>();

        // The draw that the listeners of this process have heard of.
        private uint Heard;

        // The bitmap this process has for each stored one.
        private readonly Dictionary<ulong, ulong> Bitmaps = new Dictionary<ulong, ulong>();
        private readonly Queue<(uint Id, uint Bytes)> Unset = new Queue<(uint Id, uint Bytes)>();
        private ulong UnsetBytes;

        // NT: a clipboard change inside a viewer's WM_DRAWCLIPBOARD sends no other one.
        private uint DrawingThread;

        private WinToken CloserToken;

        // What the lock hold in progress found out, told after it.
        private readonly List<uint> DueUpdates = new List<uint>();
        private ulong DueRings;
        private ulong DueViewer;
        private ulong DueOwner;

        private Win32kClipboard(BinaryEmulator Instance) => this.Instance = Instance;

        internal static Win32kClipboard Of(BinaryEmulator Instance) => Instance.WinHelper.Clipboard ??= new Win32kClipboard(Instance);

        private uint CurrentThreadId => Instance.CurrentThread?.ThreadId ?? 0;

        // NT: CheckClipboardAccess.
        private bool TryReach()
        {
            if (Ended || !Instance.WinHelper.TryUseWindowStation(AccessClipboard, out WinWindowStation Used))
                return Refuse();

            if (Record != null && ReferenceEquals(Station, Used))
                return true;

            LeaveStation();
            Station = Used;
            Record = SharedClipboard.Open(Used.FullName);
            if (Record != null)
            {
                Heard = Record.Draws;
                return true;
            }

            if (!ReportedRecord)
                Utils.LogError("[-] The clipboard of the session cannot be opened, so every clipboard call of this process fails.");
            ReportedRecord = true;
            return Refuse();
        }

        private bool Refuse()
        {
            Instance.SetLastWinError(Win32kHelper.ERROR_ACCESS_DENIED);
            return false;
        }

        private bool TryEnter() => TryReach() && (TryEnterRecord() || Refuse());

        // For work that no clipboard call of the current thread asked for.
        private bool TryEnterRecord()
        {
            if (!Record.TryEnter())
                return false;

            SettleEndedProcesses();
            DropBitmaps();
            return true;
        }

        private bool TryEnterOpen()
        {
            if (!TryEnter())
                return false;

            if (IsOpenHere)
                return true;

            Exit();
            Instance.SetLastWinError(ERROR_CLIPBOARD_NOT_OPEN);
            return false;
        }

        private bool IsOpenHere => IsOpenBy(CurrentThreadId);

        private bool IsOpenBy(uint ThreadId) => Record.Opener is { IsOwn: true } Opener && Opener.ThreadId == ThreadId;

        // What a process does at its end, for one that could not.
        private void SettleEndedProcesses()
        {
            if (Record.Opener.IsGone)
            {
                Record.Rendering = false;
                CloseRecord();
            }

            if (Record.Owner.IsGone)
                DisownRecord();

            if (Record.Viewer.IsGone)
                Record.Viewer = default;
        }

        private void Exit()
        {
            uint Draws = Record.Draws;
            if (Listeners.Count == 0)
                Heard = Draws;
            if (Draws - Heard > SharedClipboard.KeptDraws)
                Heard = Draws - SharedClipboard.KeptDraws;
            while (Heard != Draws)
                DueUpdates.Add(Record.CountAtDraw(++Heard));

            SessionWindow Viewer = Record.Viewer;
            if (Viewer.IsOwn && Record.ViewerDraws != Draws)
            {
                Record.ViewerDraws = Draws;
                DueViewer = Viewer.Hwnd;
                DueOwner = Record.Owner.Hwnd;
            }

            Record.Exit();

            for (int Member = 0; DueRings != 0; Member++, DueRings >>= 1)
            {
                if ((DueRings & 1) != 0)
                    SessionPump.Ring(Member);
            }
        }

        // NT: xxxDrawClipboard. The messages go out after the lock.
        private void Draw()
        {
            Record.Changed = false;
            Record.AddDraw();
            for (int Member = 0; Member < GuestSession.SlotCount; Member++)
            {
                if (Member != GuestSession.OwnSlot && (Record.IsListening(Member) || (!Record.Viewer.IsOwn && !Record.Viewer.IsNone && Record.Viewer.Slot == Member)))
                    DueRings |= GuestSession.MaskOf(Member);
            }
        }

        /// <summary>
        /// Gives the syscall its result after the viewer and the listeners of this process were told of the changes.
        /// </summary>
        private NTSTATUS Finish(ulong Result)
        {
            WinWindow Viewer = DueViewer == 0 ? null : Instance.WinHelper.GetWindow(DueViewer);
            if (DrawingThread != 0)
            {
                DueViewer = 0;
            }
            else if (Viewer != null && Win32kHelper.IsOwnedByCurrentThread(Instance, Viewer))
            {
                DueViewer = 0;
                DrawingThread = CurrentThreadId;
                if (Win32kHelper.InvokeWindowProc(Instance, Viewer.Hwnd, Viewer.WndProc, WM_DRAWCLIPBOARD, DueOwner, 0, new ViewerCall(this), DeferredSyscallResult: Result))
                    return NTSTATUS.STATUS_SUCCESS;

                DrawingThread = 0;
            }

            Tell(false);
            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private sealed class ViewerCall : WinCallbackContinuation
        {
            private readonly Win32kClipboard Clipboard;

            internal ViewerCall(Win32kClipboard Clipboard) => this.Clipboard = Clipboard;

            internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
            {
                Clipboard.DrawingThread = 0;
                Clipboard.Tell(false);
                return false;
            }
        }

        private void Tell(bool WithoutSender)
        {
            if (DueViewer != 0)
                Win32kHelper.PostNotification(Instance, DueViewer, WM_DRAWCLIPBOARD, DueOwner, 0, WithoutSender);

            DueViewer = 0;
            foreach (uint Count in DueUpdates)
            {
                foreach (ulong Listener in Listeners)
                    Win32kHelper.PostMessage(Instance, Listener, WM_CLIPBOARDUPDATE, Count, 0);
            }

            DueUpdates.Clear();
        }

        internal void Hear()
        {
            if (Record == null || Record.Draws == Heard || !TryEnterRecord())
                return;

            Exit();
            Tell(true);
        }

        private NTSTATUS Fail(uint Error) => Win32kHelper.FailWithError(Instance, Error);

        // The check that failed has set the error.
        private NTSTATUS Fail() => Finish(0);

        private NTSTATUS Answer(ulong Result)
        {
            Exit();
            return Finish(Result);
        }

        private NTSTATUS AnswerError(uint Error)
        {
            Exit();
            Instance.SetLastWinError(Error);
            return Finish(0);
        }

        private void LogIssue(string Text)
        {
            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[!] Clipboard: {Text}", LogFlags.Issues);
        }

        // NT: a process in an AppContainer uses the clipboard only from the foreground, or while it already takes part in it.
        private bool IsHeldBack(bool AllowsOpener, bool AllowsOwner)
        {
            if (Instance.WinHelper.OwnProcess?.GetPrimaryToken()?.IsAppContainer != true)
                return false;

            WinWindow Foreground = Instance.WinHelper.GetWindow(Instance.WinHelper.GetForegroundWindow());
            return !(Foreground != null && Win32kHelper.IsOwnedByCurrentThread(Instance, Foreground))
                && !(AllowsOpener && IsOpenHere)
                && !(AllowsOwner && Record.Owner is { IsOwn: true } Owner && Owner.ThreadId == CurrentThreadId);
        }

        private bool AllowsFormat(uint Format)
            => Format is TextFormat or UnicodeTextFormat || Instance.WinHelper.OwnProcess?.GetPrimaryToken()?.IsAppContainer != true;

        internal NTSTATUS Open(ulong Hwnd, ulong EmptiesPtr)
        {
            WinWindow Window = Instance.WinHelper.GetWindowOrDesktop(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Fail(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (!TryEnter())
                return Fail();

            if (IsHeldBack(false, true))
                return AnswerError(Win32kHelper.ERROR_ACCESS_DENIED);

            // NT: the process of the desktop window has no window station, and only the visible one takes its windows.
            if (Instance.WinHelper.IsDesktopWindow(Hwnd) && !Station.Interactive)
                return AnswerError(Win32kHelper.ERROR_SUCCESS);

            SessionWindow Opener = Record.Opener;
            SessionWindow Owner = Record.Owner;

            // NT takes the clipboard over from a thread that has it open with the same window, and no window is one too.
            bool SameWindow = Hwnd == 0 ? Opener.Hwnd == 0 : Opener.IsOwn && Opener.Hwnd == (uint)Window.Hwnd;
            bool Opened = SameWindow || Opener.IsNone;
            bool Empties = Opened && !(IsOpenHere && SameWindow) && (!Owner.IsOwn || Instance.WinHelper.IsDesktopWindow(Owner.Hwnd));
            if (Opened)
                Record.Opener = SessionWindow.Of(Instance, CurrentThreadId, Window?.Hwnd ?? 0);

            Exit();
            if (!Instance._emulator.WriteMemory(EmptiesPtr, Empties ? 1u : 0u, sizeof(uint)))
                Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
            else if (!Opened)
                Instance.SetLastWinError(Win32kHelper.ERROR_ACCESS_DENIED);
            else
                return Finish(1);

            return Finish(0);
        }

        internal NTSTATUS Close()
        {
            if (!TryEnterOpen())
                return Fail();

            CloseRecord();
            return Answer(1);
        }

        // NT: xxxCloseClipboard.
        private void CloseRecord()
        {
            bool Changed = Record.Changed;
            if (Changed)
            {
                AddSynthesized();
                bool Empty = Record.Count == 0;
                Record.Closer = Empty ? 0 : GuestSession.OwnHolder;
                CloserToken = Empty ? null : NtQueryInformationToken.EffectiveToken(Instance);
            }

            Record.Opener = default;
            if (Changed)
                Draw();
        }

        // NT: MungeClipData.
        private void AddSynthesized()
        {
            bool HasText = Has(TextFormat), HasOemText = Has(OemTextFormat), HasUnicodeText = Has(UnicodeTextFormat);
            if (HasText || HasOemText || HasUnicodeText)
            {
                if (!Has(LocaleFormat))
                    AddLocale();
                AddMarker(HasText, TextFormat, ClipboardDataKind.SynthesizedText);
                AddMarker(HasOemText, OemTextFormat, ClipboardDataKind.SynthesizedText);
                AddMarker(HasUnicodeText, UnicodeTextFormat, ClipboardDataKind.SynthesizedText);
            }

            int Metafile = Record.Find(MetafileFormat, null), Enhanced = Record.Find(EnhancedMetafileFormat, null);
            if (Metafile < 0 && Enhanced >= 0)
                AddMarker(false, MetafileFormat, MetafileMarker(Enhanced));
            else if (Metafile >= 0 && Enhanced < 0)
                AddMarker(false, EnhancedMetafileFormat, MetafileMarker(Metafile));

            bool HasBitmap = Has(BitmapFormat), HasDib = Has(DibFormat), HasDibV5 = Has(DibV5Format);
            if (HasBitmap || HasDib || HasDibV5)
            {
                AddMarker(HasBitmap, BitmapFormat, ClipboardDataKind.SynthesizedBitmap);
                AddMarker(HasDib, DibFormat, ClipboardDataKind.SynthesizedBitmap);
                AddMarker(HasDibV5, DibV5Format, ClipboardDataKind.SynthesizedBitmap);
            }
        }

        private bool Has(uint Format) => Record.Find(Format, null) >= 0;

        private ClipboardDataKind MetafileMarker(int Source)
            => Record.KindAt(Source) == ClipboardDataKind.Delayed ? ClipboardDataKind.SynthesizedMetafile : ClipboardDataKind.SynthesizedFromMetafile;

        private void AddMarker(bool Present, uint Format, ClipboardDataKind Kind)
        {
            if (!Present)
                Add(new ClipboardEntry(Format, null, Kind, false, (ulong)Kind, 0, GuestSession.OwnHolder));
        }

        // NT: the language of the closing thread's keyboard layout.
        private void AddLocale()
        {
            IReadOnlyList<uint> Layouts = Win32kHelper.GetKeyboardLayouts(Instance);
            using ClipboardData Data = Layouts.Count == 0 ? null : Record.CreateData(sizeof(uint));
            if (Data == null)
                return;

            BinaryPrimitives.WriteUInt32LittleEndian(Data.Bytes, (ushort)Layouts[0]);
            Add(new ClipboardEntry(LocaleFormat, null, ClipboardDataKind.Memory, false, Data.Id, Data.Length, GuestSession.OwnHolder));
        }

        // NT adds them through InternalSetClipboardData, which counts each one.
        private void Add(in ClipboardEntry Entry)
        {
            if (Record.TryAdd(Entry))
                CountChange();
        }

        private void CountChange()
        {
            Record.Changed = true;
            if (!Record.Rendering)
                Record.RaiseSequence();
        }

        internal NTSTATUS Empty()
        {
            if (!Win32kHelper.IsSendRerun(Instance))
            {
                if (!TryEnterOpen())
                    return Fail();

                SessionWindow Owner = Record.Owner;
                Exit();
                Tell(false);
                if (Owner.IsNone)
                    return EmptyRecord();

                Win32kHelper.StartSend(Instance, Owner, WM_DESTROYCLIPBOARD, default, DestroyTimeoutMilliseconds, Owner);
            }

            switch (Win32kHelper.TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status))
            {
                case Win32kHelper.SendProgress.Running:
                    return Status;
                case Win32kHelper.SendProgress.TimedOut:
                    // Another process that did not answer still has the message.
                    if (Send.Context is SessionWindow { IsOwn: true })
                        Win32kHelper.PostEventNotification(Instance, Send.Hwnd, WM_DESTROYCLIPBOARD, 0, 0);
                    break;
            }

            return EmptyRecord();
        }

        private NTSTATUS EmptyRecord()
        {
            if (!TryEnter())
                return Fail();

            for (int Index = 0; Index < Record.Count; Index++)
                FreeData(Record[Index]);

            Record.Clear();
            DropBitmaps();

            // NT makes the window it was opened with the owner, and the thread of an owner is the window's.
            SessionWindow Opener = Record.Opener;
            WinWindow Window = Opener.IsOwn ? Instance.WinHelper.GetWindowOrDesktop(Opener.Hwnd) : null;
            Record.Owner = Window != null ? SessionWindow.Of(Instance, Window) : Opener.Hwnd != 0 ? Opener : default;
            Record.Rendering = false;
            Record.Changed = true;
            Record.RaiseSequence();
            return Answer(1);
        }

        private void FreeData(in ClipboardEntry Entry)
        {
            if (Entry.Kind is ClipboardDataKind.Memory or ClipboardDataKind.Bitmap)
                Record.RemoveData(Entry.Value);
        }

        // NT deletes a bitmap with its entry. Each process does it for its own bitmap when it comes by next.
        private void DropBitmaps()
        {
            if (Bitmaps.Count == 0)
                return;

            foreach (KeyValuePair<ulong, ulong> Each in Bitmaps)
            {
                bool Held = false;
                for (int Index = 0; !Held && Index < Record.Count; Index++)
                    Held = Record[Index] is { Kind: ClipboardDataKind.Bitmap } Entry && Entry.Value == Each.Key;

                if (Held)
                    continue;

                Bitmaps.Remove(Each.Key);
                Win32kHelper.DeleteBitmap(Instance, Each.Value);
            }
        }

        // NT makes a bitmap public when it goes on the clipboard, and DeleteObject of one answers TRUE and leaves it.
        internal bool HoldsBitmap(ulong Handle) => Bitmaps.ContainsValue(Handle);

        // The number of a registered format is this process's own, so the record knows it by its name.
        private bool TryGetName(uint Format, out string Name)
        {
            Name = null;
            return !WinSysHelper.IsRegisteredAtom(Format) || Instance.WinHelper.TryGetAtomName((ushort)Format, out Name);
        }

        private int Find(uint Format) => TryGetName(Format, out string Name) ? Record.Find(Format, Name) : -1;

        private uint NumberOf(in ClipboardEntry Entry)
            => Entry.Name == null ? Entry.Format : (Entry.Format & 0xFFFF0000) | Instance.WinHelper.RegisterWindowMessageAtom(Entry.Name);

        internal NTSTATUS Enumerate(uint Format)
        {
            if (!TryEnterOpen())
                return Fail();

            int Next = Format == 0 ? 0 : Find(Format) is int Index && Index >= 0 ? Index + 1 : Record.Count;
            return Answer(Next < Record.Count ? NumberOf(Record[Next]) : 0);
        }

        internal NTSTATUS CountFormats() => TryEnter() ? Answer((ulong)Record.Count) : Fail();

        internal NTSTATUS IsAvailable(uint Format) => TryEnter() ? Answer(Format != 0 && Find(Format) >= 0 ? 1u : 0u) : Fail();

        internal NTSTATUS GetSequence()
        {
            Instance.SetRawSyscallReturn(TryReach() ? Record.Sequence : 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS GetPriorityFormat(ulong List, int Count)
        {
            const int ChunkFormats = 256;

            // NT raises an access violation for a count that is negative or runs past the address space.
            if (Count < 0)
                return Fail(Win32kHelper.ERROR_NOACCESS);

            if (!TryEnter())
                return Fail();

            uint[] Held = new uint[Record.Count];
            for (int Index = 0; Index < Held.Length; Index++)
                Held[Index] = NumberOf(Record[Index]);
            Exit();

            if (Held.Length == 0)
                return Finish(0);

            Span<uint> Chunk = stackalloc uint[ChunkFormats];
            for (int Done = 0; Done < Count;)
            {
                Span<uint> Part = Chunk.Slice(0, Math.Min(ChunkFormats, Count - Done));
                if (!Instance.ReadMemory(List + (ulong)Done * sizeof(uint), MemoryMarshal.AsBytes(Part)))
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
                    return Finish(0);
                }

                foreach (uint Format in Part)
                {
                    if (Format != 0 && Array.IndexOf(Held, Format) >= 0)
                        return Finish(Format);
                }

                Done += Part.Length;
            }

            return Finish(uint.MaxValue);
        }

        internal NTSTATUS GetUpdatedFormats(ulong List, uint Capacity, ulong CountPtr)
        {
            if (!TryEnter())
                return Fail();

            uint Count = (uint)Record.Count;
            uint Error = 0;
            if (!Instance._emulator.WriteMemory(CountPtr, Count, sizeof(uint)))
                Error = Win32kHelper.ERROR_NOACCESS;
            else if (Capacity < Count)
                Error = Win32kHelper.ERROR_INSUFFICIENT_BUFFER;

            for (int Index = 0; Error == 0 && Index < Count; Index++)
            {
                if (!Instance._emulator.WriteMemory(List + (ulong)Index * sizeof(uint), NumberOf(Record[Index]), sizeof(uint)))
                    Error = Win32kHelper.ERROR_NOACCESS;
            }

            return Error == 0 ? Answer(1) : AnswerError(Error);
        }

        internal NTSTATUS GetMetadata(uint Format, ulong MetadataPtr)
        {
            Span<byte> Metadata = stackalloc byte[MetadataBytes];
            if (!Instance.ReadMemory(MetadataPtr, Metadata))
                return Fail(Win32kHelper.ERROR_NOACCESS);

            if (BinaryPrimitives.ReadUInt32LittleEndian(Metadata) != MetadataVersion)
                return Fail(Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!TryEnter())
                return Fail();

            int Index = Find(Format);
            if (Index < 0)
                return AnswerError(Win32kHelper.ERROR_NOT_FOUND);

            ClipboardDataKind Kind = Record.KindAt(Index);
            BinaryPrimitives.WriteUInt32LittleEndian(Metadata.Slice(4), Kind is ClipboardDataKind.Delayed or ClipboardDataKind.SynthesizedMetafile ? 1u : 0u);
            BinaryPrimitives.WriteUInt32LittleEndian(Metadata.Slice(8), IsMarker(Kind) ? 1u : 0u);
            return Instance.WriteMemory(MetadataPtr, Metadata) ? Answer(1) : AnswerError(Win32kHelper.ERROR_NOACCESS);
        }

        private static bool IsMarker(ClipboardDataKind Kind) => Kind is >= ClipboardDataKind.SynthesizedText and <= ClipboardDataKind.SynthesizedFromMetafile;

        /// <summary>
        /// Keeps a copy of guest memory for the clipboard (NT: ConvertMemHandle).
        /// </summary>
        /// <returns>The value of its memory handle, or 0 with the error set.</returns>
        internal ulong ConvertMemory(ulong Address, uint Bytes)
        {
            if (Bytes > MemoryBudget.ClipboardBytes)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }

            if (Bytes != 0 && Instance.AccessibleLength(Address, Bytes, false) < Bytes)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
                return 0;
            }

            if (!TryReach())
                return 0;

            using ClipboardData Data = Record.CreateData(Bytes);
            if (Data == null)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }

            Unset.Enqueue((Data.Id, Bytes));
            UnsetBytes += Bytes;
            while (Unset.Count > MaxUnset || UnsetBytes > MemoryBudget.ClipboardBytes)
                Record.RemoveData(TakeUnset().Id);

            if (Bytes == 0 || Instance.ReadMemory(Address, Data.Bytes))
                return Data.Id;

            Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
            return 0;
        }

        // NT: NtUserCreateLocalMemHandle, whose result is a status.
        internal NTSTATUS CopyMemory(ulong Handle, ulong Buffer, uint BufferBytes, ulong NeededPtr)
        {
            if (!TryReach() || !Record.TryEnter())
                return NTSTATUS.STATUS_ACCESS_DENIED;

            try
            {
                using ClipboardData Data = Record.OpenData(Handle);
                if (Data == null)
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                if (NeededPtr != 0 && !Instance._emulator.WriteMemory(NeededPtr, Data.Length, sizeof(uint)))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if (Buffer == 0 || BufferBytes < Data.Length)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                return Data.Length == 0 || Instance.WriteMemory(Buffer, Data.Bytes) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }
            finally
            {
                Record.Exit();
            }
        }

        internal NTSTATUS SetData(uint Format, ulong Handle, ulong OptionsPtr)
        {
            Span<byte> Options = stackalloc byte[2 * sizeof(uint)];
            if (!Instance.ReadMemory(OptionsPtr, Options))
                return Fail(Win32kHelper.ERROR_NOACCESS);

            bool Global = BinaryPrimitives.ReadUInt32LittleEndian(Options) != 0;
            bool Counts = BinaryPrimitives.ReadUInt32LittleEndian(Options.Slice(4)) != 0;
            if (!TryReach())
                return Fail();

            // NT keeps these values for the formats it makes.
            if (Handle - 1 <= 3)
                return Fail(Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!TryEnter())
                return Fail();

            if (IsHeldBack(true, true) || !AllowsFormat(Format))
                return AnswerError(Win32kHelper.ERROR_ACCESS_DENIED);

            // Any thread sets data while some thread has the clipboard open, as an owner does that renders.
            if (Record.Opener.IsNone || Format == 0)
                return AnswerError(ERROR_CLIPBOARD_NOT_OPEN);

            // NT takes a new format only when its low word names an atom, and 0 names none.
            int Index = Find(Format);
            if ((ushort)Format == 0)
                return AnswerError(Win32kHelper.ERROR_INVALID_PARAMETER);
            if (!TryGetName(Format, out string Name))
                return AnswerError(Win32kHelper.ERROR_INVALID_HANDLE);

            ClipboardEntry Entry = Describe(Format, Name, Handle, Global);
            if (!HasRoom(Entry.Bytes) || (Index < 0 && !Record.TryAdd(Entry)))
            {
                if (Entry.Kind == ClipboardDataKind.Bitmap)
                    FreeData(Entry);
                LogIssue($"format {Format} was refused, the clipboard is full");
                return AnswerError(Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);
            }

            if (Index >= 0)
            {
                ClipboardEntry Old = Record[Index];
                Record.SetData(Index, Entry);
                if (Old.Value != Entry.Value)
                    FreeData(Old);
            }

            if (Entry.Kind == ClipboardDataKind.Bitmap)
                Bitmaps[Entry.Value] = Handle;
            else if (Entry.Kind == ClipboardDataKind.Memory)
                ForgetUnset((uint)Entry.Value);

            DropBitmaps();
            if (Counts)
                CountChange();
            return Answer(1);
        }

        private (uint Id, uint Bytes) TakeUnset()
        {
            (uint Id, uint Bytes) Oldest = Unset.Dequeue();
            UnsetBytes -= Oldest.Bytes;
            return Oldest;
        }

        private void ForgetUnset(uint Id)
        {
            for (int Left = Unset.Count; Left > 0; Left--)
            {
                (uint Id, uint Bytes) Each = TakeUnset();
                if (Each.Id == Id)
                    continue;

                Unset.Enqueue(Each);
                UnsetBytes += Each.Bytes;
            }
        }

        private bool HasRoom(uint Bytes) => Record.DataBytes + Bytes <= MemoryBudget.ClipboardBytes;

        private ClipboardEntry Describe(uint Format, string Name, ulong Handle, bool Global)
        {
            ClipboardEntry Plain = new ClipboardEntry(Format, Name, Handle == 0 ? ClipboardDataKind.Delayed : ClipboardDataKind.Raw, Global, Handle, 0, GuestSession.OwnHolder);
            if (Handle == 0)
                return Plain;

            if (Format == BitmapFormat)
            {
                if (!Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap))
                    return Plain;

                using ClipboardData Stored = ClipboardDib.Store(Instance, Record, Bitmap);
                if (Stored != null)
                    return Plain with { Kind = ClipboardDataKind.Bitmap, Value = Stored.Id, Bytes = Stored.Length };

                LogIssue($"a {Bitmap.Width}x{Bitmap.Height} bitmap is not stored, so only its own process gets it");
                return Plain;
            }

            using ClipboardData Data = Record.OpenData(Handle);
            return Data == null ? Plain : Plain with { Kind = ClipboardDataKind.Memory, Bytes = Data.Length };
        }

        private sealed class Rendering
        {
            internal readonly List<uint> Asked = new List<uint>();

            // NT puts the change mark back as it was before the owner set its data.
            internal bool Changed;
        }

        // NT: tagGETCLIPBDATA. Locale holds the handle of the CF_LOCALE data for a text format.
        private struct Reply
        {
            internal uint Format;
            internal bool Global;
            internal ulong Locale;
        }

        /// <summary>
        /// Finds the data of a format (NT: xxxGetClipboardData). The owner renders delayed data in its window procedure, and
        /// the syscall runs again after that.
        /// </summary>
        internal NTSTATUS GetData(uint Format, ulong ReplyPtr)
        {
            Instance.SetLastWinError(0);
            Rendering Rendered = null;
            bool Resumed = Win32kHelper.IsSendRerun(Instance);
            while (true)
            {
                if (Resumed)
                {
                    if (Win32kHelper.TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status) == Win32kHelper.SendProgress.Running)
                        return Status;
                    Rendered = (Rendering)Send.Context;
                }

                if (!(Resumed ? TryEnter() : TryEnterOpen()))
                    return Fail();

                if (Resumed)
                {
                    Record.Changed = Rendered.Changed;
                    Record.Rendering = false;
                }
                else if (IsHeldBack(false, false) || !AllowsFormat(Format))
                {
                    return AnswerError(Win32kHelper.ERROR_ACCESS_DENIED);
                }

                Reply Found = new Reply { Format = Format };
                uint Missing = 0;
                ulong Handle = Get(Format, Rendered?.Asked, ref Found, ref Missing);
                if (Missing == 0)
                {
                    if (Handle != 0 && !WriteReply(ReplyPtr, Found))
                        return AnswerError(Win32kHelper.ERROR_NOACCESS);
                    return Answer(Handle);
                }

                SessionWindow Owner = Record.Owner;
                Rendered ??= new Rendering();
                Rendered.Asked.Add(Missing);
                Rendered.Changed = Record.Changed;
                Record.Rendering = true;
                Exit();
                Tell(false);
                Win32kHelper.StartSend(Instance, Owner, WM_RENDERFORMAT, new WindowMessageParameters(Missing, 0, WindowMessageParameterKind.RegisteredName),
                    RenderTimeoutMilliseconds, Rendered);
                Resumed = true;
            }
        }

        private bool WriteReply(ulong Address, in Reply Found)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            Span<byte> Buffer = stackalloc byte[2 * sizeof(uint) + PointerSize];
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, Found.Format);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(4), Found.Global ? 1u : 0u);
            WinSysHelper.WritePointerField(Buffer.Slice(8), 0, (uint)PointerSize, Found.Locale);
            return Instance.WriteMemory(Address, Buffer);
        }

        /// <param name="Missing">Set to the format that the owner has to render first.</param>
        private ulong Get(uint Format, List<uint> Asked, ref Reply Found, ref uint Missing)
        {
            int Index = Find(Format);
            if (Index < 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_FOUND);
                return 0;
            }

            ClipboardDataKind Kind = Record.KindAt(Index);
            if (Kind is ClipboardDataKind.SynthesizedMetafile or ClipboardDataKind.SynthesizedFromMetafile)
            {
                Format = Format == EnhancedMetafileFormat ? MetafileFormat : EnhancedMetafileFormat;
                Index = Find(Format);
                if (Index < 0)
                    return 0;
                Kind = Record.KindAt(Index);
            }

            ulong Handle;
            switch (Kind)
            {
                case ClipboardDataKind.Delayed:
                    if (!Record.Owner.IsNone && Asked?.Contains(Format) != true)
                        Missing = Format;
                    return 0;
                case ClipboardDataKind.SynthesizedText:
                    Handle = GetText(Format, Asked, ref Found, ref Missing);
                    break;
                case ClipboardDataKind.SynthesizedBitmap:
                    Handle = GetBitmap(Format, Asked, ref Found, ref Missing);
                    break;
                default:
                    Handle = ValueOf(Record[Index]);
                    break;
            }

            Index = Find(Format);
            Found.Global = Index >= 0 && Record[Index].Global;
            return Index >= 0 ? Handle : 0;
        }

        private ulong ValueOf(in ClipboardEntry Entry)
        {
            if (Entry.Kind == ClipboardDataKind.Bitmap)
                return BitmapOf(Entry.Value);

            if (Entry is { Kind: ClipboardDataKind.Raw, Format: PaletteFormat or BitmapFormat } && Entry.Setter != GuestSession.OwnHolder)
            {
                LogIssue($"the object of format {Entry.Format} belongs to another process");
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_SUPPORTED);
                return 0;
            }

            return Entry.Value;
        }

        private ulong BitmapOf(ulong Id)
        {
            if (Bitmaps.TryGetValue(Id, out ulong Known) && Win32kHelper.TryGetBitmap(Instance, Known, out _))
                return Known;

            using ClipboardData Stored = Record.OpenData(Id);
            ulong Made = Stored == null ? 0 : ClipboardDib.Restore(Instance, Stored.Bytes);
            if (Made != 0)
                Bitmaps[Id] = Made;
            return Made;
        }

        private bool IsStored(uint Format)
        {
            int Index = Record.Find(Format, null);
            return Index >= 0 && Record.KindAt(Index) is not (ClipboardDataKind.SynthesizedText or ClipboardDataKind.SynthesizedBitmap);
        }

        // NT: xxxGetDummyText. user32 converts the text it is given, by the locale.
        private ulong GetText(uint Format, List<uint> Asked, ref Reply Found, ref uint Missing)
        {
            uint First = Format == UnicodeTextFormat ? TextFormat : UnicodeTextFormat;
            uint Second = Format == OemTextFormat ? TextFormat : OemTextFormat;
            uint Source = IsStored(First) ? First : Second;
            if (!Has(First) || !IsStored(Source))
                return 0;

            ulong Handle = Get(Source, Asked, ref Found, ref Missing);
            if (Handle == 0)
                return 0;

            Found.Format = Source;
            int Locale = Record.Find(LocaleFormat, null);
            Found.Locale = Locale < 0 ? 0 : Record[Locale].Value;
            return Handle;
        }

        // NT: xxxGetDummyBitmap, xxxGetDummyDib and xxxGetDummyDibV5. user32 converts a CF_DIBV5 itself, and what win32k
        // makes stays as the data of the format.
        private ulong GetBitmap(uint Format, List<uint> Asked, ref Reply Found, ref uint Missing)
        {
            if (Format != DibV5Format && IsStored(DibV5Format))
            {
                ulong Handle = Get(DibV5Format, Asked, ref Found, ref Missing);
                if (Missing != 0)
                    return 0;

                if (Handle != 0)
                {
                    // NT leaves this one to user32 too, which needs the color management that NtGdiSetIcmMode refuses.
                    using ClipboardData Extended = Format == BitmapFormat ? Record.OpenData(Handle) : null;
                    ulong Made = Extended == null ? 0 : KeepBitmap(ClipboardDib.ToBitmapFromV5(Instance, Extended.Bytes));
                    if (Made != 0)
                        return Made;

                    Found.Format = DibV5Format;
                    return Handle;
                }
            }

            if (Format != DibFormat && IsStored(DibFormat))
            {
                ulong Handle = Get(DibFormat, Asked, ref Found, ref Missing);
                if (Missing != 0)
                    return 0;

                using ClipboardData Dib = Handle == 0 ? null : Record.OpenData(Handle);
                if (Format == BitmapFormat)
                    return Dib == null ? 0 : KeepBitmap(ClipboardDib.ToBitmap(Instance, Dib.Bytes));

                if (Dib != null && ClipboardDib.ToV5(Record, Dib.Bytes) is { } Extended)
                    return KeepData(Format, Extended);
            }

            if (Format == BitmapFormat || !IsStored(BitmapFormat))
                return 0;

            ulong Source = Get(BitmapFormat, Asked, ref Found, ref Missing);
            if (Missing != 0 || !Win32kHelper.TryGetBitmap(Instance, Source, out Win32kBitmap Bitmap))
                return 0;

            if (!ClipboardDib.CanMakeFrom(Bitmap))
            {
                LogIssue($"no DIB is made from a bitmap of {Bitmap.BitsPerPixel} bits per pixel");
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_SUPPORTED);
                return 0;
            }

            return KeepData(Format, ClipboardDib.FromBitmap(Instance, Record, Bitmap, Format == DibV5Format));
        }

        private ulong KeepData(uint Format, ClipboardData Made)
        {
            using (Made)
            {
                if (Made == null)
                    return 0;

                if (!HasRoom(Made.Length))
                {
                    Record.RemoveData(Made.Id);
                    Instance.SetLastWinError(Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }

                Record.SetData(Record.Find(Format, null), new ClipboardEntry(Format, null, ClipboardDataKind.Memory, false, Made.Id, Made.Length, GuestSession.OwnHolder));
                return Made.Id;
            }
        }

        private ulong KeepBitmap(ulong Made)
        {
            if (Made == 0)
                return 0;

            // Without room for its file, the bitmap stays this process's own.
            ClipboardEntry Entry = Describe(BitmapFormat, null, Made, false);
            if (!HasRoom(Entry.Bytes))
            {
                FreeData(Entry);
                Entry = Entry with { Kind = ClipboardDataKind.Raw, Value = Made, Bytes = 0 };
            }

            Record.SetData(Record.Find(BitmapFormat, null), Entry);
            if (Entry.Kind == ClipboardDataKind.Bitmap)
                Bitmaps[Entry.Value] = Made;
            return Made;
        }

        internal NTSTATUS GetOwner() => TryEnter() ? Answer(Record.Owner.Hwnd) : Fail();

        internal NTSTATUS GetViewer() => TryEnter() ? Answer(Record.Viewer.Hwnd) : Fail();

        internal NTSTATUS GetOpenWindow() => TryEnter() ? Answer(Record.Opener.Hwnd) : Fail();

        internal NTSTATUS SetViewer(ulong Hwnd)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Fail(Instance.WinHelper.IsDesktopWindow(Hwnd) ? Win32kHelper.ERROR_INVALID_PARAMETER : Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (!TryEnter())
                return Fail();

            ulong Before = Record.Viewer.Hwnd;
            Record.Viewer = Window == null ? default : SessionWindow.Of(Instance, Window);
            Record.ViewerDraws = Record.Draws;
            Draw();
            return Answer(Before);
        }

        internal NTSTATUS ChangeChain(ulong Removed, ulong Next)
        {
            if (!Win32kHelper.IsSendRerun(Instance))
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Removed);
                SessionWindow Successor = default;
                if (Window == null || (Next != 0 && !SessionWindow.TryResolve(Instance, Next, out Successor) && !Instance.WinHelper.IsDesktopWindow(Next)))
                    return Fail(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

                if (!TryEnter())
                    return Fail();

                SessionWindow Viewer = Record.Viewer;
                if (Viewer.IsNone || !Win32kHelper.IsOwnedByCurrentThread(Instance, Window))
                    return Answer(0);

                if (Viewer.IsOwn && Viewer.Hwnd == (uint)Window.Hwnd)
                {
                    Record.Viewer = Successor;
                    Record.ViewerDraws = Record.Draws;
                    return Answer(1);
                }

                Exit();
                Tell(false);
                Win32kHelper.StartSend(Instance, Viewer, WM_CHANGECBCHAIN,
                    new WindowMessageParameters(Removed, Next), 0);
            }

            if (Win32kHelper.TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status) == Win32kHelper.SendProgress.Returned)
                Instance.SetRawSyscallReturn((uint)Send.Result);
            return Status;
        }

        // NT answers this error number as the result for a window of another process, and sets no error.
        private NTSTATUS AnswerForeignListener()
        {
            Instance.SetRawSyscallReturn(Win32kHelper.ERROR_ACCESS_DENIED);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS AddListener(ulong Hwnd)
        {
            if (Instance.WinHelper.IsDesktopWindow(Hwnd))
                return AnswerForeignListener();

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Fail(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Listeners.Contains(Window.Hwnd))
                return Fail(Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!TryEnter())
                return Fail();

            Exit();
            Tell(false);
            if (!Record.TryEnter())
                return Fail(Win32kHelper.ERROR_ACCESS_DENIED);

            Heard = Record.Draws;
            Listeners.Insert(0, Window.Hwnd);
            Record.SetListening(GuestSession.OwnSlot, true);
            return Answer(1);
        }

        internal NTSTATUS RemoveListener(ulong Hwnd)
        {
            if (Instance.WinHelper.IsDesktopWindow(Hwnd))
                return AnswerForeignListener();

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Fail(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (!TryEnter())
                return Fail();

            if (!Listeners.Contains(Window.Hwnd))
                return AnswerError(Win32kHelper.ERROR_INVALID_PARAMETER);

            Exit();
            Tell(false);
            if (!Record.TryEnter())
                return Fail(Win32kHelper.ERROR_ACCESS_DENIED);

            StopListening(Window.Hwnd);
            return Answer(1);
        }

        private bool StopListening(ulong Hwnd)
        {
            bool Listened = Listeners.Remove(Hwnd);
            if (Listened && Listeners.Count == 0)
                Record.SetListening(GuestSession.OwnSlot, false);
            return Listened;
        }

        // NT: the token of the thread that made the last change, for the clipboard history service.
        internal NTSTATUS GetAccessToken(ulong HandlePtr, AccessMask Access)
        {
            if (NtQueryInformationToken.IntegrityRidOf(Instance.WinHelper.OwnProcess.GetPrimaryToken()) < NtQueryInformationToken.MediumIntegrityRid)
                return Fail(Win32kHelper.ERROR_ACCESS_DENIED);

            if (!TryEnter())
                return Fail();

            ulong Closer = Record.Closer;
            Exit();
            Tell(false);
            if (Closer != GuestSession.OwnHolder || CloserToken == null)
            {
                if (Closer != 0)
                    LogIssue("the access token of a change that another process made is not carried");
                return Fail(Win32kHelper.ERROR_ACCESS_DENIED);
            }

            WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(CloserToken, NtOpenProcessToken.MapDesiredTokenAccess(Access));
            if (Instance.WinHelper.WritePointer(HandlePtr, Handle.Handle))
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.WinHelper.CloseHandle(Handle.Handle);
            return Fail(Win32kHelper.ERROR_NOACCESS);
        }

        /// <summary>
        /// Gives up the ownership of a window that is destroyed (NT: xxxDisownClipboard). The step of the window's destruction
        /// runs again after the owner rendered its data.
        /// </summary>
        /// <returns>True while the window procedure runs.</returns>
        internal bool Disown(WinWindow Window, WinWindowDestruction Destruction)
        {
            bool Rendered = Destruction.RenderedAll == Window.Hwnd;
            if (!Rendered && (Record == null || !IsOwn(Record.Owner, Window.Hwnd)))
                return false;

            if (!Rendered && Destruction.ExitingThreadId == 0)
            {
                Destruction.RenderedAll = Window.Hwnd;
                if (Win32kHelper.InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_RENDERALLFORMATS, 0, 0, Destruction))
                    return true;
            }

            Destruction.RenderedAll = 0;
            if (Record == null || !TryEnterRecord())
                return false;

            SessionWindow Owner = Record.Owner;
            DisownRecord();
            if (!IsOwn(Owner, Window.Hwnd))
                Record.Owner = Owner;
            Exit();
            Tell(Destruction.ExitingThreadId != 0);
            return false;
        }

        // NT keeps the data that is there, and drops a synthesized text format with no text before it.
        private void DisownRecord()
        {
            int Count = Record.Count;
            Span<bool> Kept = stackalloc bool[SharedClipboard.MaxEntries];
            bool HasText = false;
            int Left = 0;
            for (int Index = 0; Index < Count; Index++)
            {
                ClipboardDataKind Kind = Record.KindAt(Index);
                Kept[Index] = Kind != ClipboardDataKind.Delayed && (Kind != ClipboardDataKind.SynthesizedText || HasText);
                if (!Kept[Index])
                    continue;

                Left++;
                if (Kind != ClipboardDataKind.SynthesizedText && Record[Index].Format is TextFormat or OemTextFormat or UnicodeTextFormat)
                    HasText = true;
            }

            Record.Owner = default;
            Record.Keep(Kept.Slice(0, Count));
            if (Left != Count)
            {
                Record.Changed = true;
                Record.RaiseSequence();
            }

            if (Record.Changed)
                Draw();
        }

        private static bool IsOwn(in SessionWindow Window, ulong Hwnd) => Window.IsOwn && Window.Hwnd == (uint)Hwnd;

        // NT: FreeWindow lets go of the clipboard without the work of a close.
        internal void WindowReleased(ulong Hwnd)
        {
            if (Record == null || (!Listeners.Contains(Hwnd) && !IsOwn(Record.Opener, Hwnd) && !IsOwn(Record.Owner, Hwnd) && !IsOwn(Record.Viewer, Hwnd)) || !TryEnterRecord())
                return;

            if (IsOwn(Record.Opener, Hwnd))
                Record.Opener = default;
            if (IsOwn(Record.Owner, Hwnd))
                Record.Owner = default;
            if (IsOwn(Record.Viewer, Hwnd))
                Record.Viewer = default;
            StopListening(Hwnd);
            Exit();
            Tell(true);
        }

        // NT closes the clipboard of a thread that ends before it destroys the thread's windows.
        internal void ThreadEnded(uint ThreadId)
        {
            if (DrawingThread == ThreadId)
                DrawingThread = 0;

            if (Record == null || !IsOpenBy(ThreadId) || !TryEnterRecord())
                return;

            if (IsOpenBy(ThreadId))
            {
                Record.Rendering = false;
                CloseRecord();
            }

            Exit();
            Tell(true);
        }

        /// <summary>
        /// Gives up everything this process has of the clipboard, before its end can be seen. The data it set stays.
        /// </summary>
        internal void EndProcess()
        {
            if (Ended)
                return;

            LeaveStation();
            Ended = true;
        }

        private void LeaveStation()
        {
            if (Record == null)
                return;

            if (TryEnterRecord())
            {
                if (Record.Opener.IsOwn)
                {
                    Record.Rendering = false;
                    CloseRecord();
                }

                if (Record.Owner.IsOwn)
                    DisownRecord();
                if (Record.Viewer.IsOwn)
                    Record.Viewer = default;
                Listeners.Clear();
                Record.SetListening(GuestSession.OwnSlot, false);
                Exit();
            }

            while (Unset.Count != 0)
                Record.RemoveData(TakeUnset().Id);

            DueUpdates.Clear();
            DueViewer = 0;
            Bitmaps.Clear();
            CloserToken = null;
            Record.Dispose();
            Record = null;
        }
    }
}
