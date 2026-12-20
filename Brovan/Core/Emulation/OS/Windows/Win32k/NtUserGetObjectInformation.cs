using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // win32kfull!_GetUserObjectInformation
    internal class NtUserGetObjectInformation : IWinSyscall
    {
        private const uint UOI_FLAGS = 1;
        private const uint UOI_NAME = 2;
        private const uint UOI_TYPE = 3;
        private const uint UOI_USER_SID = 4;
        private const uint UOI_HEAPSIZE = 5;
        private const uint UOI_IO = 6;

        private const uint WSF_VISIBLE = 1;
        private const int FlagsSize = 12;
        private const int NameStackChars = 256;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong ObjectHandle = Helper.GetArg(0);
            uint Index = (uint)Helper.GetArg(1);
            ulong Info = Helper.GetArg(2);
            uint Length = (uint)Helper.GetArg(3);
            ulong LengthNeeded = Helper.GetArg(4);

            // NT: wow64win refuses a 32-bit caller's other classes before the kernel sees them.
            if (Instance.IsX86Guest && Index - 1 > UOI_IO - 1)
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Alignment = Index == UOI_FLAGS ? 4UL : 2UL;
            if (Length != 0 && ((Info & (Alignment - 1)) != 0 || !Instance.IsRegionMapped(Info, Length)))
                return FailWithError(Instance, ERROR_NOACCESS);

            if (LengthNeeded != 0 && !Instance.IsRegionMapped(LengthNeeded, sizeof(uint)))
                return FailWithError(Instance, ERROR_NOACCESS);

            // NT: a handle that does not resolve fails before the query, with no last error.
            IHandleObject Object = null;
            HandleEntry Entry = default;
            bool Pseudo = HandleManager.IsCurrentProcessPseudoHandle(ObjectHandle) || HandleManager.IsCurrentThreadPseudoHandle(ObjectHandle);
            if (!Pseudo)
            {
                if (!Helper.HandleManager.TryGetHandle(ObjectHandle, out Entry) || Entry.Object == null)
                {
                    Instance.SetBooleanSyscallReturn(false);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Object = Entry.Object;
            }

            bool Succeeded = Query(Instance, Object, Entry, Index, Info, Length, out uint Needed, out uint Error);
            if (!Succeeded && Error == ERROR_NOACCESS)
                return FailWithError(Instance, ERROR_NOACCESS);

            Span<byte> NeededBytes = stackalloc byte[sizeof(uint)];
            BinaryPrimitives.WriteUInt32LittleEndian(NeededBytes, Needed);
            if (LengthNeeded != 0 && !Instance.WriteMemory(LengthNeeded, NeededBytes))
                return FailWithError(Instance, ERROR_NOACCESS);

            if (!Succeeded)
                Instance.SetLastWinError(Error);

            Instance.SetBooleanSyscallReturn(Succeeded);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool Query(BinaryEmulator Instance, IHandleObject Object, in HandleEntry Entry, uint Index, ulong Info, uint Length,
            out uint Needed, out uint Error)
        {
            Needed = 0;
            Error = ERROR_INVALID_FUNCTION;

            WinWindowStation Station = Object as WinWindowStation;
            WinDesktop Desktop = Object as WinDesktop;
            if (Station == null && Desktop == null)
                return false;

            if (Station != null && (Index == UOI_HEAPSIZE || Index == UOI_IO))
                return false;

            AccessMask Required = Station != null ? WinWindowStation.ReadAttributes : WinDesktop.ReadObjects;
            if ((Entry.Permissions & Required) != Required)
            {
                Error = ERROR_ACCESS_DENIED;
                return false;
            }

            Station ??= Desktop.Station;
            switch (Index)
            {
                case UOI_FLAGS:
                {
                    Needed = FlagsSize;
                    if (Length < FlagsSize)
                        return Short(out Error);

                    Span<byte> Flags = stackalloc byte[FlagsSize];
                    Flags.Clear();
                    BinaryPrimitives.WriteUInt32LittleEndian(Flags, (Entry.Flags & ObjectHandleFlags.Inherit) != 0 ? 1u : 0u);
                    if (Desktop == null && Station.Interactive)
                        BinaryPrimitives.WriteUInt32LittleEndian(Flags.Slice(8), WSF_VISIBLE);
                    return Write(Instance, Info, Flags, out Error);
                }

                case UOI_NAME:
                    return WriteString(Instance, Desktop != null ? Desktop.Name : Station.Name, Info, Length, out Needed, out Error);

                case UOI_TYPE:
                    return WriteString(Instance, Desktop != null ? WinDesktop.TypeName : WinWindowStation.TypeName, Info, Length, out Needed, out Error);

                case UOI_USER_SID:
                {
                    if (Station.UserSid == null)
                        return true;

                    Needed = (uint)Station.UserSid.Length;
                    if (Length < Needed)
                        return Short(out Error);
                    return Write(Instance, Info, Station.UserSid, out Error);
                }

                case UOI_HEAPSIZE:
                case UOI_IO:
                {
                    Needed = sizeof(uint);
                    if (Length < sizeof(uint))
                        return Short(out Error);

                    Span<byte> Value = stackalloc byte[sizeof(uint)];
                    BinaryPrimitives.WriteUInt32LittleEndian(Value, Index == UOI_HEAPSIZE ? Desktop.HeapKilobytes : Desktop.IsInputDesktop ? 1u : 0u);
                    return Write(Instance, Info, Value, out Error);
                }

                default:
                    Error = ERROR_INVALID_PARAMETER;
                    return false;
            }
        }

        private static bool WriteString(BinaryEmulator Instance, string Text, ulong Info, uint Length, out uint Needed, out uint Error)
        {
            Needed = (uint)(Text.Length + 1) * sizeof(char);
            if (Length < Needed)
                return Short(out Error);

            Span<byte> Terminated = Text.Length < NameStackChars ? stackalloc byte[(int)Needed] : Instance.WinHelper.Shared.GetSpan(Needed);
            MemoryMarshal.AsBytes(Text.AsSpan()).CopyTo(Terminated);
            Terminated.Slice(Terminated.Length - sizeof(char)).Clear();
            return Write(Instance, Info, Terminated, out Error);
        }

        private static bool Write(BinaryEmulator Instance, ulong Info, ReadOnlySpan<byte> Data, out uint Error)
        {
            Error = ERROR_NOACCESS;
            return Instance.WriteMemory(Info, Data);
        }

        private static bool Short(out uint Error)
        {
            Error = ERROR_INSUFFICIENT_BUFFER;
            return false;
        }
    }
}
