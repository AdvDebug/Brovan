using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    /// <summary>
    /// Device contexts of windows that another process of the session owns. The process that draws keeps a bitmap of the
    /// window and sends the rectangles it changed, and the owner draws them as its own. All of it runs under KernelLock.
    /// </summary>
    internal sealed class ForeignWindows
    {
        private const int MaxIdleSurfaces = 4;
        private const int MaxViews = 8;
        private const int MaxRects = 64;

        // Past this the damage is one box, and pixels between the rectangles go out too.
        private const int MaxDamageRects = 1024;
        private const int RectBytes = 16;
        private const int HeaderBytes = 12;
        private const int PixelBytes = 4;

        internal sealed class Surface
        {
            internal readonly ulong Hwnd;
            internal readonly bool Frame;
            internal readonly RemoteGuestProcess Owner;
            internal int Width;
            internal int Height;
            internal ulong Bitmap;
            internal ulong Bits;

            // What a draw in flight reads. The bitmap can change meanwhile.
            internal GuestSharedMemory Sent;

            internal readonly List<GdiClipRect> Damage = new();
            internal int Contexts;
            internal bool Sending;
            internal bool Ended;

            internal Surface(ulong Hwnd, bool Frame, RemoteGuestProcess Owner)
            {
                this.Hwnd = Hwnd;
                this.Frame = Frame;
                this.Owner = Owner;
            }

            internal bool IsIdle => Contexts == 0 && !Sending && Damage.Count == 0;
        }

        private readonly record struct WindowArea(int Width, int Height);

        private sealed record View(MemberIncarnation Drawer, string Location, long Bytes, GuestSharedMemory Memory);

        // Both least recently used first.
        private readonly List<Surface> Surfaces = new();
        private readonly List<View> Views = new();

        internal bool HasUnsent { get; private set; }

        internal NTSTATUS GetDc(BinaryEmulator Instance, ulong Hwnd, bool Frame)
        {
            Task<WindowArea?> Asked = Instance.WinHelper.TakeRetriedHostWork<Task<WindowArea?>>();
            if (!GuestSession.TryFindHandleBlockOwner(UserHandles.BlockOf(Hwnd), out MemberIncarnation Owner, out uint ProcessId) || Owner == GuestSession.OwnIncarnation)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            RemoteGuestProcess Target = RemoteGuestProcess.ForQuery(ProcessId, Owner, Instance);
            if (Asked == null)
            {
                AreaQuery Query = new AreaQuery(Target, Hwnd, Frame);
                RemoteCalls.Post(Instance, Query);
                Asked = Query.Answer.Task;
            }

            if (!Asked.IsCompleted)
                return Instance.WinHelper.TryRetrySyscallWhenDone(Asked) ? NTSTATUS.STATUS_PENDING : Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            if (Asked.Result is not WindowArea Area)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Surface Found = FindOrMakeSurface(Instance, Target, Hwnd, Frame, Area);
            ulong Hdc = Found == null ? 0 : Win32kHelper.CreateForeignDeviceContext(Instance, Found);
            if (Hdc == 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            Found.Contexts++;
            Instance.SetRawSyscallReturn(Hdc);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private Surface FindOrMakeSurface(BinaryEmulator Instance, RemoteGuestProcess Owner, ulong Hwnd, bool Frame, in WindowArea Area)
        {
            int Width = Math.Max(Area.Width, 1);
            int Height = Math.Max(Area.Height, 1);
            if (!Win32kHelper.IsBlitExtentValid(Width, Height))
                return null;

            for (int i = Surfaces.Count - 1; i >= 0; i--)
            {
                Surface Known = Surfaces[i];
                if (Known.Hwnd != Hwnd || Known.Frame != Frame)
                    continue;

                if (Known.Width == Width && Known.Height == Height && !Known.Ended)
                {
                    Surfaces.RemoveAt(i);
                    Surfaces.Add(Known);
                    return Known;
                }

                End(Instance, Known);
            }

            int Idle = 0;
            for (int i = Surfaces.Count - 1; i >= 0; i--)
            {
                if (Surfaces[i].IsIdle && ++Idle >= MaxIdleSurfaces)
                    End(Instance, Surfaces[i]);
            }

            Surface Made = new Surface(Hwnd, Frame, Owner)
            {
                Width = Width,
                Height = Height,
                Sent = GuestSharedMemory.Create((ulong)((long)Width * Height * PixelBytes), Lasting: true),
            };
            if (Made.Sent == null || !Win32kHelper.TryCreateForeignBitmap(Instance, Made))
            {
                Made.Sent?.Dispose();
                return null;
            }

            Surfaces.Add(Made);
            return Made;
        }

        // A surface with a context or a draw in flight goes when the last of them ends.
        private void End(BinaryEmulator Instance, Surface Surface)
        {
            Surface.Ended = true;
            Surface.Damage.Clear();
            if (!Surface.IsIdle || !Surfaces.Remove(Surface))
                return;

            Win32kHelper.FreeForeignBitmap(Instance, Surface);
            Surface.Sent.Dispose();
        }

        internal void ReleaseContext(BinaryEmulator Instance, Surface Surface)
        {
            Surface.Contexts--;
            if (Surface.Ended)
                End(Instance, Surface);
            else
                SendUnsent(Instance);
        }

        internal void AddDamage(BinaryEmulator Instance, Surface Surface, in GdiClipRect Rect)
        {
            if (Surface.Ended)
                return;

            Win32kHelper.UnionRect(Instance, Surface.Damage, Rect, MaxDamageRects);
            HasUnsent |= !Surface.Sending;
        }

        internal void SendUnsent(BinaryEmulator Instance)
        {
            if (!HasUnsent)
                return;

            HasUnsent = false;

            // A send that fails takes its surface out.
            for (int i = Surfaces.Count - 1; i >= 0; i--)
            {
                if (!Surfaces[i].Sending)
                    Send(Instance, Surfaces[i]);
            }
        }

        private void Send(BinaryEmulator Instance, Surface Surface)
        {
            int Count = Math.Min(Surface.Damage.Count, MaxRects);
            if (Count == 0)
                return;

            byte[] Location = Encoding.UTF8.GetBytes(Surface.Sent.Location);
            byte[] Input = new byte[HeaderBytes + Count * RectBytes + Location.Length];
            BinaryPrimitives.WriteInt32LittleEndian(Input, Surface.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(4), Surface.Height);
            BinaryPrimitives.WriteInt32LittleEndian(Input.AsSpan(8), Count);
            Location.CopyTo(Input, HeaderBytes + Count * RectBytes);
            for (int i = 0; i < Count; i++)
            {
                GdiClipRect Rect = Surface.Damage[i];
                if (!TryCopyOut(Instance, Surface, Rect))
                {
                    End(Instance, Surface);
                    return;
                }

                Win32kHelper.WriteGuestRect(Input.AsSpan(HeaderBytes + i * RectBytes), Rect);
            }

            Surface.Damage.RemoveRange(0, Count);
            Surface.Sending = true;
            RemoteCalls.Post(Instance, new DrawCall(this, Surface, Input));
        }

        private static unsafe bool TryCopyOut(BinaryEmulator Instance, Surface Surface, in GdiClipRect Rect)
        {
            long Stride = (long)Surface.Width * PixelBytes;
            int RowBytes = (Rect.Right - Rect.Left) * PixelBytes;
            for (int Y = Rect.Top; Y < Rect.Bottom; Y++)
            {
                long Offset = Y * Stride + (long)Rect.Left * PixelBytes;
                if (!Instance.ReadMemory(Surface.Bits + (ulong)Offset, new Span<byte>((byte*)Surface.Sent.Pointer + Offset, RowBytes), (uint)RowBytes))
                    return false;
            }

            return true;
        }

        private void Drawn(BinaryEmulator Instance, Surface Surface, bool Served)
        {
            Surface.Sending = false;
            if (Served && !Surface.Ended)
                Send(Instance, Surface);
            else
                End(Instance, Surface);
        }

        internal static NTSTATUS QueryArea(BinaryEmulator Instance, ulong Hwnd, bool Frame, Span<byte> Output, out int OutputLength)
        {
            OutputLength = 0;
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            int Width = (int)Window.Width;
            int Height = (int)Window.Height;
            if (!Frame)
                Win32kHelper.GetClientSize(Instance, Window, out Width, out Height);

            BinaryPrimitives.WriteInt32LittleEndian(Output, Width);
            BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(4), Height);
            OutputLength = AreaBytes;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal const int AreaBytes = 8;

        internal NTSTATUS Draw(BinaryEmulator Instance, in MemberIncarnation Drawer, ulong Hwnd, bool Frame, ReadOnlySpan<byte> Input)
        {
            if (Input.Length < HeaderBytes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int Width = BinaryPrimitives.ReadInt32LittleEndian(Input);
            int Height = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(4));
            int Count = BinaryPrimitives.ReadInt32LittleEndian(Input.Slice(8));
            if (!Win32kHelper.IsBlitExtentValid(Width, Height) || Count <= 0 || Count > MaxRects || Input.Length <= HeaderBytes + Count * RectBytes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<GdiClipRect> Rects = stackalloc GdiClipRect[MaxRects];
            for (int i = 0; i < Count; i++)
            {
                GdiClipRect Rect = Win32kHelper.ReadGuestRect(Input.Slice(HeaderBytes + i * RectBytes, RectBytes));
                if (Rect.Left < 0 || Rect.Top < 0 || Rect.Right > Width || Rect.Bottom > Height || Rect.Left >= Rect.Right || Rect.Top >= Rect.Bottom)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Rects[i] = Rect;
            }

            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            GuestSharedMemory Pixels = OpenView(Drawer, Encoding.UTF8.GetString(Input.Slice(HeaderBytes + Count * RectBytes)), (long)Width * Height * PixelBytes);
            if (Pixels == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Hwnd, Frame);
            if (Hdc == 0)
                return NTSTATUS.STATUS_NO_MEMORY;

            for (int i = 0; i < Count; i++)
                DrawRect(Instance, Hdc, Pixels, Width, Rects[i]);

            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static unsafe void DrawRect(BinaryEmulator Instance, ulong Hdc, GuestSharedMemory Pixels, int Stride, in GdiClipRect Rect)
        {
            int Width = Rect.Right - Rect.Left;
            int Height = Rect.Bottom - Rect.Top;
            uint[] Block = Win32kHelper.RentGuiPixels(Width * Height, out bool Pooled);
            for (int Y = 0; Y < Height; Y++)
                new ReadOnlySpan<uint>((uint*)Pixels.Pointer + (long)(Rect.Top + Y) * Stride + Rect.Left, Width).CopyTo(Block.AsSpan(Y * Width, Width));

            Win32kHelper.BlitOwnedBlockToDcPixels(Instance, Hdc, Rect.Left, Rect.Top, Width, Height, Block, Pooled, Width, Height, Win32kHelper.SrcCopyRop);
        }

        private GuestSharedMemory OpenView(in MemberIncarnation Drawer, string Location, long Bytes)
        {
            for (int i = Views.Count - 1; i >= 0; i--)
            {
                View Known = Views[i];
                if (Known.Location != Location || Known.Bytes != Bytes || Known.Drawer != Drawer)
                    continue;

                Views.RemoveAt(i);
                Views.Add(Known);
                return Known.Memory;
            }

            GuestSharedMemory Memory = GuestSharedMemory.Open(Location, (ulong)Bytes);
            if (Memory == null)
                return null;

            if (Views.Count == MaxViews)
                RemoveView(0);

            Views.Add(new View(Drawer, Location, Bytes, Memory));
            return Memory;
        }

        private void RemoveView(int Index)
        {
            Views[Index].Memory.Dispose();
            Views.RemoveAt(Index);
        }

        // The end of a member rings every doorbell, so the pump calls this after it.
        internal void ReleaseEnded(BinaryEmulator Instance)
        {
            if (Views.Count == 0 && Surfaces.Count == 0)
                return;

            List<View> EndedViews = null;
            List<Surface> EndedSurfaces = null;
            using (SessionLock Lock = GuestSession.TryAcquire())
            {
                if (!Lock.Held)
                {
                    SessionPump.Rescan();
                    return;
                }

                foreach (View View in Views)
                {
                    if (!GuestSession.HasMailboxLocked(View.Drawer))
                        (EndedViews ??= new List<View>()).Add(View);
                }

                foreach (Surface Surface in Surfaces)
                {
                    if (!GuestSession.HasMailboxLocked(Surface.Owner.Incarnation))
                        (EndedSurfaces ??= new List<Surface>()).Add(Surface);
                }
            }

            if (EndedViews != null)
            {
                foreach (View View in EndedViews)
                    RemoveView(Views.IndexOf(View));
            }

            if (EndedSurfaces != null)
            {
                foreach (Surface Surface in EndedSurfaces)
                    End(Instance, Surface);
            }
        }

        internal void Release()
        {
            while (Views.Count != 0)
                RemoveView(Views.Count - 1);

            // A draw whose answer comes later finds its surface ended.
            foreach (Surface Surface in Surfaces)
            {
                Surface.Ended = true;
                Surface.Damage.Clear();
                Surface.Sent.Dispose();
            }

            Surfaces.Clear();
        }

        private sealed class AreaQuery : RemoteCall
        {
            // No area when the window is gone.
            internal readonly TaskCompletionSource<WindowArea?> Answer = new(TaskCreationOptions.RunContinuationsAsynchronously);

            internal AreaQuery(RemoteGuestProcess Target, ulong Hwnd, bool Frame)
                : base(Target, SessionOperation.QueryWindowArea, Hwnd, Frame ? 1UL : 0UL, Array.Empty<byte>(), AreaBytes)
            {
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Area)
            {
                bool Known = Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS && Area.Length == AreaBytes;
                Answer.SetResult(Known ? new WindowArea(BinaryPrimitives.ReadInt32LittleEndian(Area), BinaryPrimitives.ReadInt32LittleEndian(Area.Slice(4))) : null);
                return NTSTATUS.STATUS_SUCCESS;
            }
        }

        private sealed class DrawCall : RemoteCall
        {
            private readonly ForeignWindows Windows;
            private readonly Surface Surface;

            internal DrawCall(ForeignWindows Windows, Surface Surface, byte[] Input)
                : base(Surface.Owner, SessionOperation.DrawWindow, Surface.Hwnd, Surface.Frame ? 1UL : 0UL, Input, 0)
            {
                this.Windows = Windows;
                this.Surface = Surface;
            }

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                Windows.Drawn(Instance, Surface, Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS);
                return NTSTATUS.STATUS_SUCCESS;
            }
        }
    }
}
