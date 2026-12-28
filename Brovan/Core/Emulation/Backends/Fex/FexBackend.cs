using System;
using System.Text;

namespace Brovan.Core.Emulation
{
    public sealed class FexBackend : IEmulationBackend
    {
        public Fex Inner { get; }

        public FexBackend(Arch arch, Mode mode, int processors, bool contain, bool reducedX87 = false)
        {
            Inner = new Fex(arch, mode, processors, contain, GuestTimestampCounter.CyclesPerSecond, reducedX87);
            Arch = arch;
            Mode = mode;
        }

        public Arch Arch { get; }
        public Mode Mode { get; }
        public bool Disposed => Inner.Disposed;

        public bool NoHooks { get => Inner.NoHooks; set { } }

        public BackendError GetLastError() => Inner.GetLastError();

        public ulong MaxMappableAddress => Inner.MaxMappableAddress;

        public bool TimestampCounterIsEmulated => true;
        public CpuIdSource CpuIdSource => CpuIdSource.Table;
        public bool ConfigureCpuIdTable(ReadOnlySpan<CpuIdLeaf> leaves) => Inner.ConfigureCpuIdTable(leaves);

        public bool ConfigureEmulatedTimestampCounter(long hostStart, long hostFrequency, long qpcFrequency, ulong tscPerQpc, long skewCounts)
            => Inner.ConfigureTimestampCounter(hostStart, hostFrequency, qpcFrequency, tscPerQpc, skewCounts);

        public bool MapMemory(ulong address, ulong size, MemoryProtection protection) => Inner.MapMemory(address, size, protection);
        public bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, IntPtr hostPointer)
            => Inner.MapMemoryShared(address, size, protection, hostPointer);
        public IntPtr AllocateSharedStorage(ulong size) => Inner.AllocateSharedStorage(size);
        public IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner) => Inner.AdoptSharedStorage(hostPointer, size, owner);
        public IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner, Microsoft.Win32.SafeHandles.SafeFileHandle file, ulong fileOffset)
            => Inner.AdoptSharedStorage(hostPointer, size, owner, file, fileOffset);
        public bool ViewsAdoptedFiles => Inner.ViewsAdoptedFiles;
        public IntPtr AdoptViewableStorage(IntPtr hostPointer, ulong size, IDisposable owner, Microsoft.Win32.SafeHandles.SafeFileHandle file)
            => Inner.AdoptViewableStorage(hostPointer, size, owner, file);
        public IntPtr AdoptCopyOnWriteStorage(IntPtr hostPointer, ulong size, IDisposable owner, Microsoft.Win32.SafeHandles.SafeFileHandle file, ulong fileOffset)
            => Inner.AdoptCopyOnWriteStorage(hostPointer, size, owner, file, fileOffset);
        public void ReleaseSharedStorage(IntPtr storage) => Inner.ReleaseSharedStorage(storage);
        public bool UnmapMemory(ulong address, ulong size) => Inner.UnmapMemory(address, size);
        public bool SetMemoryProtection(ulong address, ulong size, MemoryProtection protection) => Inner.SetMemoryProtection(address, size, protection);
        public bool WatchWrites(ulong address, ulong size, MemoryProtection protection) => Inner.WatchWrites(address, size, protection);
        public bool QueryWrites(ulong address, ulong pageCount, Span<ulong> written) => Inner.QueryWrites(address, pageCount, written);
        public bool ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages) => Inner.ResetWrites(address, pageCount, pages);
        public bool InvalidateCodeRange(ulong address, ulong size) => Inner.InvalidateCodeRange(address, size);
        public bool WantsOrderedPlaces => Inner.WantsOrderedPlaces;
        public bool SetOrderedPlaces(ulong imageBase, ReadOnlySpan<OrderedRange> ranges, ReadOnlySpan<uint> places)
            => Inner.SetOrderedPlaces(imageBase, ranges, places);
        public IntPtr GetHostPointer(ulong address, ulong size) => Inner.GetHostPointer(address, size);
        public bool MirrorHostMemory(ulong address, ulong size, IntPtr hostPointer, MemoryProtection protection, out ulong token)
            => Inner.MirrorHostMemory(address, size, hostPointer, protection, out token);
        public bool FlushMirror(ulong address, ulong token, bool keepWritable = false) => Inner.FlushMirror(address, token, keepWritable);
        public bool InvalidateMirror(ulong address, ulong token) => Inner.InvalidateMirror(address, token);
        public bool UnmirrorHostMemory(ulong address, ulong token) => Inner.UnmirrorHostMemory(address, token);
        public IntPtr PinBacking(IntPtr hostPointer, ulong size) => Inner.PinBacking(hostPointer, size);
        public void UnpinBacking(IntPtr pin) => Inner.UnpinBacking(pin);

        public bool WriteMemory(ulong address, byte[] value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, byte[] value, int offset, int length) => Inner.WriteMemory(address, value, offset, length);
        public bool WriteMemory(ulong address, ReadOnlySpan<byte> value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, ulong value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, uint value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, int value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, ushort value, uint length = 0) => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, string value, Encoding encoding) => Inner.WriteMemory(address, value, encoding);
        public bool WriteMemoryByte(ulong address, byte value, uint length = 0) => Inner.WriteMemoryByte(address, value, length);

        public byte[] ReadMemory(ulong address, ulong length) => Inner.ReadMemory(address, length);
        public byte[] ReadMemory(ulong address, uint length) => Inner.ReadMemory(address, length);
        public bool ReadMemory(ulong address, Span<byte> value, uint length = 0) => Inner.ReadMemory(address, value, length);
        public ulong ReadMemoryULong(ulong address) => Inner.ReadMemoryULong(address);
        public uint ReadMemoryUInt(ulong address) => Inner.ReadMemoryUInt(address);
        public ushort ReadMemoryUShort(ulong address) => Inner.ReadMemoryUShort(address);
        public string ReadMemoryString(ulong address, int length, Encoding encoding) => Inner.ReadMemoryString(address, length, encoding);

        public bool WriteRegister(Registers register, ulong value) => Inner.WriteRegister(register, value);
        public bool WriteRegister(int register, ulong value) => Inner.WriteRegister(register, value);
        public bool WriteRegister32(Registers register, uint value) => Inner.WriteRegister32(register, value);
        public bool WriteRegister32(int register, uint value) => Inner.WriteRegister32(register, value);
        public bool WriteRegisterBatch(int[] registers, ulong[] values, int count) => Inner.WriteRegisterBatch(registers, values, count);
        public bool ReadRegisterBatch(int[] registers, ulong[] values, int count) => Inner.ReadRegisterBatch(registers, values, count);

        // FEX keeps its own descriptor table with NT's user selectors.
        public bool WriteGdtr(int Processor, ulong Base, uint Limit) => false;

        public bool WriteRegisterByte(Registers register, byte value) => Inner.WriteRegisterByte(register, value);
        public bool WriteRegisterByte(int register, byte value) => Inner.WriteRegisterByte(register, value);
        public bool WriteRegisterByte(Registers register, byte[] value) => Inner.WriteRegisterByte(register, value);
        public ulong ReadRegister(Registers register) => Inner.ReadRegister(register);
        public ulong ReadRegister(int register) => Inner.ReadRegister(register);
        public uint ReadRegister32(Registers register) => Inner.ReadRegister32(register);
        public uint ReadRegister32(int register) => Inner.ReadRegister32(register);
        public byte ReadRegisterByte(Registers register) => Inner.ReadRegisterByte(register);
        public byte ReadRegisterByte(int register) => Inner.ReadRegisterByte(register);

        public bool ReadXmmRegisters(ulong[] values) => Inner.TransferXmmRegisters(values, false);
        public bool WriteXmmRegisters(ulong[] values) => Inner.TransferXmmRegisters(values, true);
        public bool ReadX87State(ulong[] registers, ref ulong statusWord, ref ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, false);
        public bool WriteX87State(ulong[] registers, ulong statusWord, ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, true);

        public CPUFlags GetCPUFlags() => Inner.GetCPUFlags();
        public bool SetCPUFlags(CPUFlags flags) => Inner.SetCPUFlags(flags);

        public int ProcessorLimit => Inner.ProcessorLimit;
        public void UseHost(IBackendHost host) => Inner.UseHost(host);
        public void SelectWorker(int worker) => Inner.SelectWorker(worker);
        public void StopWorkerProcessor(int worker) => Inner.StopWorkerProcessor(worker);
        public void StopAllProcessors() => Inner.StopAllProcessors();
        public void EvictProcessors() => Inner.EvictProcessors();
        public ProcessorHold HoldProcessorsOutOfGuest() => Inner.HoldProcessorsOutOfGuest();
        public bool TryLimitSlice(int microseconds) => Inner.TryLimitSlice(microseconds);
        public bool HasDeferredFrees => Inner.HasDeferredFrees;
        public bool CompleteDeferredFrees(bool all) => Inner.CompleteDeferredFrees(all);

        public bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0) => Inner.Emulate(start, end, timeout, count);
        public bool StopEmulation() => Inner.StopEmulation();

        public IntPtr AddMemoryHook(ulong begin, ulong end, BackendHookType hookType, MemoryHookCallback callback)
            => Inner.AddMemoryHook(begin, end, hookType, callback);
        public IntPtr AddCodeHook(ulong begin, ulong end, CodeHookCallback callback) => Inner.AddCodeHook(begin, end, callback);
        public IntPtr AddInterruptHook(InterruptHookCallback callback) => Inner.AddInterruptHook(callback);
        public uint InterruptErrorCode => Inner.InterruptErrorCode;
        public void SetUserInterruptGates(Func<uint, bool> raisableFromUserMode) => Inner.SetUserInterruptGates(raisableFromUserMode);
        public IntPtr AddInstructionHook(BackendInstructionHook instruction, InstructionHookCallback callback)
            => Inner.AddInstructionHook(instruction, callback);
        public IntPtr AddInstructionBoolHook(BackendInstructionHook instruction, InstructionBoolHookCallback callback)
            => Inner.AddInstructionBoolHook(instruction, callback);
        public bool RemoveHook(IntPtr hook) => Inner.RemoveHook(hook);
        public bool RemoveHooks() => Inner.RemoveHooks();

        public bool IsRangeMapped(ulong address, ulong size) => Inner.IsRangeMapped(address, size);
        public bool IsRangeAccessible(ulong address, ulong size, bool write) => Inner.IsRangeAccessible(address, size, write);

        // FEX's translated code stays in memory for the run of the process.
        public void RestoreCodeCache() { }
        public void MaintainCodeCache() { }
        public void PersistCodeCache() { }

        public void Dispose() => Inner.Dispose();
    }
}
