using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace Brovan.Core.Emulation
{
    public sealed class KvmBackend : IEmulationBackend
    {
        public Kvm Inner { get; }

        public KvmBackend(Arch arch, Mode mode)
        {
            Inner = new Kvm(arch, mode);
            Arch = arch;
            Mode = mode;
        }

        public Arch Arch { get; }
        public Mode Mode { get; }
        public bool Disposed => Inner.Disposed;
        public bool NoHooks { get => Inner.NoHooks; set => Inner.NoHooks = value; }

        public BackendError GetLastError() => TranslateError(Inner.GetLastError());

        // Guest pages must stay below the internal page tables, which the partition maps above them.
        public ulong MaxMappableAddress => KvmConstants.GuestAddressEnd - 1;

        public bool TimestampCounterIsEmulated => false;
        public CpuIdSource CpuIdSource => CpuIdSource.Processor;
        public ulong TimestampCounterFrequency => Inner.TimestampCounterFrequency;
        public bool TryReadTimestampCounter(out ulong value) => Inner.TryReadTimestampCounter(out value);

        public bool MapMemory(ulong address, ulong size, MemoryProtection protection)
            => Inner.MapMemory(address, size, protection);

        public bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, System.IntPtr hostPointer)
            => Inner.MapMemoryShared(address, size, protection, hostPointer);

        public System.IntPtr AllocateSharedStorage(ulong size)
            => Inner.AllocateSharedStorage(size);

        public System.IntPtr AdoptSharedStorage(System.IntPtr hostPointer, ulong size, System.IDisposable owner)
            => Inner.AdoptSharedStorage(hostPointer, size, owner);

        public void ReleaseSharedStorage(System.IntPtr storage)
            => Inner.ReleaseSharedStorage(storage);

        public bool UnmapMemory(ulong address, ulong size)
            => Inner.UnmapMemory(address, size);

        public bool SetMemoryProtection(ulong address, ulong size, MemoryProtection protection)
            => Inner.SetMemoryProtection(address, size, protection);

        public bool WatchWrites(ulong address, ulong size, MemoryProtection protection)
            => Inner.WatchWrites(address, size);

        public bool QueryWrites(ulong address, ulong pageCount, Span<ulong> written)
            => Inner.QueryWrites(address, pageCount, written);

        public bool ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages)
            => Inner.ResetWrites(address, pageCount, pages);

        public bool MapMmio(ulong address, ulong size, MmioReadCallback read, MmioWriteCallback write)
            => Inner.MapMmio(address, size, read, write);

        public bool WriteMemory(ulong address, byte[] value, uint length = 0)
            => Inner.WriteMemory(address, value, length);

        public bool WriteMemory(ulong address, byte[] value, int offset, int length)
            => Inner.WriteMemory(address, value, offset, length);

        public bool WriteMemory(ulong address, ReadOnlySpan<byte> value, uint length = 0)
            => Inner.WriteMemory(address, value, length);

        public bool WriteMemory(ulong address, ulong value, uint length = 0)
            => Inner.WriteMemory(address, value, length);

        public bool WriteMemory(ulong address, uint value, uint length = 0)
            => Inner.WriteMemory(address, value, length);

        public bool WriteMemory(ulong address, int value, uint length = 0)
            => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, ushort value, uint length = 0)
            => Inner.WriteMemory(address, value, length);
        public bool WriteMemory(ulong address, string value, Encoding encoding)
            => Inner.WriteMemory(address, value, encoding);
        public bool WriteMemoryByte(ulong address, byte value, uint length = 0)
            => Inner.WriteMemoryByte(address, value, length);

        public byte[] ReadMemory(ulong address, ulong length)
            => Inner.ReadMemory(address, length);
        public byte[] ReadMemory(ulong address, uint length)
            => Inner.ReadMemory(address, length);
        public bool ReadMemory(ulong address, Span<byte> value, uint length = 0)
            => Inner.ReadMemory(address, value, length);
        public ulong ReadMemoryULong(ulong address)
            => Inner.ReadMemoryULong(address);
        public uint ReadMemoryUInt(ulong address)
            => Inner.ReadMemoryUInt(address);
        public ushort ReadMemoryUShort(ulong address)
            => Inner.ReadMemoryUShort(address);
        public string ReadMemoryString(ulong address, int length, Encoding encoding)
            => Inner.ReadMemoryString(address, length, encoding);

        public bool WriteRegister(Registers register, ulong value)
            => Inner.WriteRegister(register, value);
        public bool WriteRegister(int register, ulong value)
            => Inner.WriteRegister(register, value);
        public bool WriteRegister32(Registers register, uint value)
            => Inner.WriteRegister32(register, value);
        public bool WriteRegister32(int register, uint value)
            => Inner.WriteRegister32(register, value);
        public bool WriteRegisterBatch(int[] registers, ulong[] values, int count)
            => Inner.WriteRegisterBatch(registers, values, count);
        public bool ReadRegisterBatch(int[] registers, ulong[] values, int count)
            => Inner.ReadRegisterBatch(registers, values, count);
        public ulong SetSyscallReturnRegisters(ulong ReturnRip)
            => Inner.SetSyscallReturnRegisters(ReturnRip);
        public bool WriteGdtr(int Processor, ulong Base, uint Limit)
            => false;
        public bool WriteRegisterByte(Registers register, byte value)
            => Inner.WriteRegisterByte(register, value);
        public bool WriteRegisterByte(int register, byte value)
            => Inner.WriteRegisterByte(register, value);
        public bool WriteRegisterByte(Registers register, byte[] value)
            => Inner.WriteRegisterByte(register, value);

        public ulong ReadRegister(Registers register)
            => Inner.ReadRegister(register);
        public ulong ReadRegister(int register)
            => Inner.ReadRegister(register);
        public bool ReadXmmRegisters(ulong[] values)
            => Inner.TransferXmmRegisters(values, false);
        public bool WriteXmmRegisters(ulong[] values)
            => Inner.TransferXmmRegisters(values, true);
        public bool SupportsAvx => Inner.SupportsAvx;
        public bool ReadVectorState(ulong[] xmm, ulong[] ymmHigh)
            => Inner.TransferVectorState(xmm, ymmHigh, false);
        public bool WriteVectorState(ulong[] xmm, ulong[] ymmHigh)
            => Inner.TransferVectorState(xmm, ymmHigh, true);

        public bool ReadX87State(ulong[] registers, ref ulong statusWord, ref ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, false);
        public bool WriteX87State(ulong[] registers, ulong statusWord, ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, true);

        public bool SupportsThreadResidency => Inner.SupportsThreadResidency;
        public int ProcessorLimit => Inner.ProcessorLimit;
        public bool TryBindThread(uint threadId) => Inner.TryBindThread(threadId);
        public void UnbindThread(uint threadId) => Inner.UnbindThread(threadId);
        public bool IsThreadResident(uint threadId) => Inner.IsThreadResident(threadId);
        public void SelectThread(uint threadId) => Inner.SelectThread(threadId);

        public int? ProcessorIndex => Inner.ProcessorIndex;

        public void SetProcessorNumber(int own, int number) => Inner.SetProcessorNumber(own, number);
        public bool TryLimitSlice(int microseconds) => Inner.TryLimitSlice(microseconds);
        public void UseHost(IBackendHost host) => Inner.UseHost(host);
        public void StopThread(uint threadId) => Inner.StopThread(threadId);
        public void StopAllProcessors() => Inner.StopAllProcessors();
        public void EvictProcessors() => Inner.EvictProcessors();

        public ProcessorHold HoldProcessorsOutOfGuest() => Inner.HoldProcessorsOutOfGuest();
        public bool HasDeferredFrees => Inner.HasDeferredFrees;
        public bool CompleteDeferredFrees(bool all) => Inner.CompleteDeferredFrees(all);
        public IGuestKernel GuestKernel => Inner.GuestKernel;
        public uint ReadRegister32(Registers register)
            => Inner.ReadRegister32(register);
        public uint ReadRegister32(int register)
            => Inner.ReadRegister32(register);
        public byte ReadRegisterByte(Registers register)
            => Inner.ReadRegisterByte(register);
        public byte ReadRegisterByte(int register)
            => Inner.ReadRegisterByte(register);

        public CPUFlags GetCPUFlags() => Inner.GetCPUFlags();
        public bool SetCPUFlags(CPUFlags flags) => Inner.SetCPUFlags(flags);

        public bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0)
            => Inner.Emulate(start, end, timeout, count);
        public bool StopEmulation() => Inner.StopEmulation();

        public IntPtr AddMemoryHook(ulong begin, ulong end, BackendHookType hookType, MemoryHookCallback callback)
            => Inner.AddMemoryHook(begin, end, hookType, callback);

        public IntPtr AddCodeHook(ulong begin, ulong end, CodeHookCallback callback)
            => Inner.AddCodeHook(begin, end, callback);

        public IntPtr AddInterruptHook(InterruptHookCallback callback)
            => Inner.AddInterruptHook(callback);

        public uint InterruptErrorCode => Inner.InterruptErrorCode;

        public bool UmipEnabled => Inner.UmipEnabled;

        public void SetUserInterruptGates(Func<uint, bool> raisableFromUserMode)
            => Inner.SetUserInterruptGates(raisableFromUserMode);

        public IntPtr AddInstructionHook(BackendInstructionHook instruction, InstructionHookCallback callback)
            => Inner.AddInstructionHook(instruction, callback);

        public IntPtr AddInstructionBoolHook(BackendInstructionHook instruction, InstructionBoolHookCallback callback)
            => Inner.AddInstructionBoolHook(instruction, callback);

        public bool RemoveHook(IntPtr hook)
            => Inner.RemoveHook(hook);

        public bool RemoveHooks()
            => Inner.RemoveHooks();

        public IntPtr GetHostPointer(ulong address, ulong size)
            => Inner.GetHostPointer(address, size);

        public IntPtr PinBacking(IntPtr hostPointer, ulong size)
            => Inner.PinBacking(hostPointer, size);

        public void UnpinBacking(IntPtr pin)
            => Inner.UnpinBacking(pin);

        public bool IsRangeMapped(ulong address, ulong size)
            => Inner.IsRangeMapped(address, size);

        public bool IsRangeAccessible(ulong address, ulong size, bool write)
            => Inner.IsRangeAccessible(address, size, write);

        public void Dispose()
        {
            Inner?.Dispose();
        }

        private static BackendError TranslateError(KvmErrors e) => e switch
        {
            KvmErrors.Ok => BackendError.None,
            KvmErrors.NoMemory => BackendError.OutOfMemory,
            KvmErrors.InvalidArchitecture => BackendError.InvalidArchitecture,
            KvmErrors.InvalidMode => BackendError.InvalidMode,
            KvmErrors.InvalidArgument => BackendError.InvalidArgument,
            KvmErrors.MemoryReadUnmapped => BackendError.MemoryReadUnmapped,
            KvmErrors.MemoryWriteUnmapped => BackendError.MemoryWriteUnmapped,
            KvmErrors.MemoryFetchUnmapped => BackendError.MemoryFetchUnmapped,
            KvmErrors.MemoryReadProtected => BackendError.MemoryReadProtected,
            KvmErrors.MemoryWriteProtected => BackendError.MemoryWriteProtected,
            KvmErrors.MemoryFetchProtected => BackendError.MemoryFetchProtected,
            KvmErrors.InvalidInstruction => BackendError.InvalidInstruction,
            KvmErrors.HookError => BackendError.HookError,
            KvmErrors.ResourceError => BackendError.ResourceError,
            KvmErrors.Exception => BackendError.Exception,
            _ => BackendError.InternalError,
        };

        // KVM runs guest code on the CPU directly, so there is no translated code to keep.
        public void RestoreCodeCache() { }

        public void MaintainCodeCache() { }

        public void PersistCodeCache() { }
    }
}
