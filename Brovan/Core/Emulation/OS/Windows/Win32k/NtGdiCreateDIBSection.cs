using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateDIBSection : IWinSyscall
    {
        private const AccessMask SectionMapAccess = AccessMask.SectionMapRead | AccessMask.SectionMapWrite;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong SectionHandle = Instance.WinHelper.GetArg(1);
            uint Offset = (uint)Instance.WinHelper.GetArg(2);
            ulong HeaderAddress = Instance.WinHelper.GetArg(3);
            ulong BitsPointerOut = Instance.WinHelper.GetArg(8);

            uint Usage = (uint)Instance.WinHelper.GetArg(4);
            if (!Win32kHelper.TryReadDibHeader(Instance, HeaderAddress, out Win32kHelper.DibHeader Header) || Header.Planes != 1
                || !Win32kHelper.TryReadDibFormat(Instance, Hdc, Header, Usage, out Win32kBitmap Format))
            {
                return Fail(Instance);
            }

            int Width = Header.Width;
            int AbsoluteHeight = Header.Rows;
            ushort BitsPerPixel = Header.BitsPerPixel;
            bool TopDown = Header.TopDown;
            bool Parked = false;
            ulong Handle = SectionHandle != 0
                ? CreateOverSection(Instance, Width, AbsoluteHeight, BitsPerPixel, TopDown, SectionHandle, Offset, out Parked)
                : Win32kHelper.CreateBitmap(Instance, Width, AbsoluteHeight, 1, BitsPerPixel, true, TopDown);
            if (Parked)
                return NTSTATUS.STATUS_PENDING;

            if (Handle == 0 || !Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap))
                return Fail(Instance);

            Win32kHelper.SetBitmapFormat(Instance, Handle, Format);
            if (BitsPointerOut == 0 || !Instance.WinHelper.WritePointer(BitsPointerOut, Bitmap.BitsAddress))
            {
                Win32kHelper.DeleteBitmap(Instance, Handle);
                return Fail(Instance);
            }

            Instance.SetRawSyscallReturn(Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static ulong CreateOverSection(BinaryEmulator Instance, int Width, int Height, ushort BitsPerPixel, bool TopDown, ulong SectionHandle, uint Offset,
            out bool Parked)
        {
            Parked = false;
            if (!Win32kHelper.TryGetBitmapLayout(Width, Height, 1, BitsPerPixel, true, out int Stride, out uint BitsSize))
                return 0;

            if (!Instance.WinHelper.HandleManager.TryGetHandle(SectionHandle, out HandleEntry Entry) || Entry.Object is not WinSection Section)
                return 0;

            if ((NtMapViewOfSection.MapSectionAccess(Entry.Permissions) & SectionMapAccess) != SectionMapAccess)
                return 0;

            if (Section.IsImage)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage("[!] NtGdiCreateDIBSection: a DIB over an image section is not implemented.", LogFlags.Issues);
                return 0;
            }

            if (NtMapViewOfSection.CheckDataViewProtection(Section.Protection, WinSysHelper.PAGE_READWRITE) != NTSTATUS.STATUS_SUCCESS)
                return 0;

            // NT maps the view from the 64 KB boundary below the offset, just long enough for the bits.
            ulong Skew = Offset % WinSysHelper.AllocationGranularity;
            ulong ViewOffset = Offset - Skew;
            ulong RequestedSize = BitsSize + Skew;
            if (ViewOffset >= Section.Size || RequestedSize > Instance.AlignToPageSize(Section.Size) - ViewOffset)
                return 0;

            if (!SectionFill.EnsureFilled(Instance, Section, ViewOffset, Instance.AlignToPageSize(RequestedSize), out NTSTATUS FillStatus))
            {
                Parked = FillStatus == NTSTATUS.STATUS_PENDING;
                return 0;
            }

            NTSTATUS Status = NtMapViewOfSection.MapDataView(Instance, Section, ViewOffset, Instance.AlignToPageSize(RequestedSize), 0,
                WinSysHelper.PAGE_READWRITE, out ulong ViewBase);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return 0;

            ulong Handle = Win32kHelper.AddBitmap(Instance, new Win32kBitmap
            {
                Width = Width,
                Height = Height,
                Planes = 1,
                BitsPerPixel = BitsPerPixel,
                Stride = Stride,
                BitsAddress = ViewBase + Skew,
                BitsSize = BitsSize,
                DibSection = true,
                TopDown = TopDown,
                ViewBase = ViewBase,
                SectionHandle = SectionHandle,
                SectionOffset = Offset,
            });

            if (Handle == 0)
                Instance.WinHelper.UnmapViewOfSection(ViewBase);

            return Handle;
        }

        private static NTSTATUS Fail(BinaryEmulator Instance)
        {
            Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
