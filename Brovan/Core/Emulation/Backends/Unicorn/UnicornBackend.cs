using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Brovan.Core.Emulation
{
    public sealed class UnicornBackend : IEmulationBackend
    {
        public Unicorn Inner { get; }

        public UnicornBackend(Arch arch, Mode mode, string guestImagePath = null, string hostImagePath = null, int processors = 1)
        {
            // Has to precede uc_open. the code cache reserves the address range that the
            // translation buffer and the uc struct are then carved out of.
            UnicornCodeCache.Configure(guestImagePath, hostImagePath);

            Inner = new Unicorn(arch, mode, processors);
            Arch = arch;
            Mode = mode;
        }

        public Arch Arch { get; }
        public Mode Mode { get; }
        public bool Disposed => Inner.Disposed;
        public bool NoHooks { get => Inner.NoHooks; set => Inner.NoHooks = value; }

        public BackendError GetLastError() => TranslateError(Inner.GetLastError());

        public ulong MaxMappableAddress => ulong.MaxValue;

        public bool TimestampCounterIsEmulated => true;
        public CpuIdSource CpuIdSource => CpuIdSource.CoreHook;

        // x86 has no execute-only pages.
        private MemoryProtection ToHostProtection(MemoryProtection protection)
            => Arch == Arch.X86 && (protection & MemoryProtection.Execute) != 0 ? protection | MemoryProtection.Read : protection;

        public bool MapMemory(ulong address, ulong size, MemoryProtection protection)
            => Inner.MapMemory(address, size, ToHostProtection(protection));

        public bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, System.IntPtr hostPointer)
            => Inner.MapMemoryShared(address, size, ToHostProtection(protection), hostPointer);
        public bool MirrorHostMemory(ulong address, ulong size, System.IntPtr hostPointer, MemoryProtection protection, out ulong token, bool directStores = false)
            => Inner.MirrorHostMemory(address, size, hostPointer, ToHostProtection(protection), out token);
        public bool FlushMirror(ulong address, ulong token, bool keepWritable = false) => Inner.FlushMirror(address, token, keepWritable);
        public bool InvalidateMirror(ulong address, ulong token) => Inner.InvalidateMirror(address, token);
        public bool UnmirrorHostMemory(ulong address, ulong token) => Inner.UnmirrorHostMemory(address, token);
        public System.IntPtr AllocateSharedStorage(ulong size)
            => Inner.AllocateSharedStorage(size);

        public System.IntPtr AdoptSharedStorage(System.IntPtr hostPointer, ulong size, System.IDisposable owner)
            => Inner.AdoptSharedStorage(hostPointer, size, owner);

        public bool AdoptedStorageMissesFastPath => Inner.AdoptedStorageMissesFastPath;
        public void ReleaseSharedStorage(System.IntPtr storage)
            => Inner.ReleaseSharedStorage(storage);
        public bool UnmapMemory(ulong address, ulong size)
            => Inner.UnmapMemory(address, size);
        public bool SetMemoryProtection(ulong address, ulong size, MemoryProtection protection)
            => Inner.SetMemoryProtection(address, size, ToHostProtection(protection));
        public bool WatchWrites(ulong address, ulong size, MemoryProtection protection)
            => Inner.WatchWrites(address, size, ToHostProtection(protection));
        public bool QueryWrites(ulong address, ulong pageCount, Span<ulong> written)
            => Inner.QueryWrites(address, pageCount, written);
        public bool ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages)
            => Inner.ResetWrites(address, pageCount, pages);
        public bool InvalidateCodeRange(ulong address, ulong size)
            => Inner.InvalidateCodeRange(address, size);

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
        public bool WriteGdtr(int Processor, ulong Base, uint Limit)
            => Inner.WriteGdtr(Processor, Base, Limit);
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
        public uint ReadRegister32(Registers register)
            => Inner.ReadRegister32(register);
        public uint ReadRegister32(int register)
            => Inner.ReadRegister32(register);
        public byte ReadRegisterByte(Registers register)
            => Inner.ReadRegisterByte(register);
        public byte ReadRegisterByte(int register)
            => Inner.ReadRegisterByte(register);

        public bool ReadRegisterBatch(int[] registers, ulong[] values, int count)
            => Inner.ReadRegisterBatch(registers, values, count);
        public bool WriteRegisterBatch(int[] registers, ulong[] values, int count)
            => Inner.WriteRegisterBatch(registers, values, count);
        public bool ReadXmmRegisters(ulong[] values)
            => Inner.TransferXmmRegisters(values, false);
        public bool WriteXmmRegisters(ulong[] values)
            => Inner.TransferXmmRegisters(values, true);
        public bool ReadX87State(ulong[] registers, ref ulong statusWord, ref ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, false);
        public bool WriteX87State(ulong[] registers, ulong statusWord, ulong tagWord)
            => Inner.TransferX87State(registers, ref statusWord, ref tagWord, true);

        public CPUFlags GetCPUFlags() => Inner.GetCPUFlags();
        public bool SetCPUFlags(CPUFlags flags) => Inner.SetCPUFlags(flags);

        public bool ConfigureEmulatedTimestampCounter(long hostStart, long hostFrequency, long qpcFrequency, ulong tscPerQpc, long skewCounts)
            => Inner.ConfigureTimestampCounter(hostStart, hostFrequency, qpcFrequency, tscPerQpc, skewCounts);

        public bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0)
        {
            HookFailure = null;
            bool Result = Inner.Emulate(start, end, timeout, count);

            if (HookFailure == null)
                return Result;

            HookFailure = null;
            return false;
        }

        public bool TryLimitSlice(int microseconds) => Inner.TryLimitSlice(microseconds);

        public bool StopEmulation() => Inner.StopEmulation();

        public void SelectThread(uint threadId) => Inner.SelectThread(threadId);

        public void SelectWorker(int worker) => Inner.SelectWorker(worker);

        public void StopWorkerProcessor(int worker) => Inner.StopWorkerProcessor(worker);

        public void EvictProcessors() => Inner.EvictProcessors();

        public ProcessorHold HoldProcessorsOutOfGuest() => Inner.HoldProcessorsOutOfGuest();

        public void UseHost(IBackendHost host) => Inner.UseHost(host);

        public bool HasDeferredFrees => Inner.HasDeferredFrees;

        public bool CompleteDeferredFrees(bool all) => Inner.CompleteDeferredFrees(all);

        public bool IsInsideRun => Inner.IsInsideRun;

        public IntPtr AddMemoryHook(ulong begin, ulong end, BackendHookType hookType, MemoryHookCallback callback)
        {
            if (callback == null) return IntPtr.Zero;
            if ((hookType & BackendHookType.MemoryProtected) != 0)
                callback = CompleteWatchedAccesses(callback);
            var thunk = new MemoryThunk(Inner, callback);
            return Inner.AddHookWithHandle(begin, end, TranslateHookType(hookType), thunk.NativePtr, thunk);
        }

        // Unicorn: a store the callback lets through reuses the stale TLB entry and is lost. Stop and run the
        // instruction again.
        private MemoryHookCallback CompleteWatchedAccesses(MemoryHookCallback callback)
        {
            return (type, address, size, value) =>
            {
                bool protectedAccess = type == BackendMemoryAccessType.ReadProtected || type == BackendMemoryAccessType.WriteProtected ||
                    type == BackendMemoryAccessType.FetchProtected;
                if (!protectedAccess || !Inner.TryCompleteWatchedAccess(address, type))
                    return callback(type, address, size, value);

                Inner.StopEmulation();
                return false;
            };
        }

        public IntPtr AddCodeHook(ulong begin, ulong end, CodeHookCallback callback)
        {
            if (callback == null) return IntPtr.Zero;
            var thunk = new CodeThunk(Inner, callback);
            return Inner.AddHookWithHandle(begin, end, Hooks.UC_HOOK_CODE, thunk.NativePtr, thunk);
        }

        public IntPtr AddInterruptHook(InterruptHookCallback callback)
        {
            if (callback == null) return IntPtr.Zero;
            var thunk = new InterruptThunk(Inner, callback);
            return Inner.AddHookWithHandle(1, 0, Hooks.UC_HOOK_INTR, thunk.NativePtr, thunk);
        }

        public IntPtr AddInstructionHook(BackendInstructionHook instruction, InstructionHookCallback callback)
        {
            if (callback == null) return IntPtr.Zero;
            var thunk = new InstructionThunk(Inner, callback);
            if (instruction == BackendInstructionHook.Invalid)
                return Inner.AddHookWithHandle(0, 1, Hooks.UC_HOOK_INSN_INVALID, thunk.NativePtr, thunk);
            return Inner.AddHook(TranslateInstructionHook(instruction), thunk.NativePtr, thunk);
        }

        public IntPtr AddInstructionBoolHook(BackendInstructionHook instruction, InstructionBoolHookCallback callback)
        {
            if (callback == null) return IntPtr.Zero;
            var thunk = new InstructionBoolThunk(Inner, callback);
            return Inner.AddHook(TranslateInstructionHook(instruction), thunk.NativePtr, thunk);
        }

        public bool RemoveHook(IntPtr hook) => Inner.RemoveHook(hook);

        public bool RemoveHooks() => Inner.RemoveHooks();

        public bool IsRangeMapped(ulong address, ulong size)
            => Inner.IsRangeMapped(address, size);

        // Unicorn keeps no page records, and runs no call without KernelLock.
        public bool IsRangeAccessible(ulong address, ulong size, bool write) => false;

        public IntPtr GetHostPointer(ulong address, ulong size)
            => Inner.GetHostPointer(address, size);

        public IntPtr PinBacking(IntPtr hostPointer, ulong size)
            => Inner.PinBacking(hostPointer, size);

        public void UnpinBacking(IntPtr pin)
            => Inner.UnpinBacking(pin);

        public void Dispose()
        {
            Inner?.Dispose();
        }

        private static BackendError TranslateError(UCErrors e) => e switch
        {
            UCErrors.UC_ERR_OK => BackendError.None,
            UCErrors.UC_ERR_NOMEM => BackendError.OutOfMemory,
            UCErrors.UC_ERR_ARCH => BackendError.InvalidArchitecture,
            UCErrors.UC_ERR_MODE => BackendError.InvalidMode,
            UCErrors.UC_ERR_ARG => BackendError.InvalidArgument,
            UCErrors.UC_ERR_READ_UNMAPPED => BackendError.MemoryReadUnmapped,
            UCErrors.UC_ERR_WRITE_UNMAPPED => BackendError.MemoryWriteUnmapped,
            UCErrors.UC_ERR_FETCH_UNMAPPED => BackendError.MemoryFetchUnmapped,
            UCErrors.UC_ERR_READ_PROT => BackendError.MemoryReadProtected,
            UCErrors.UC_ERR_WRITE_PROT => BackendError.MemoryWriteProtected,
            UCErrors.UC_ERR_FETCH_PROT => BackendError.MemoryFetchProtected,
            UCErrors.UC_ERR_INSN_INVALID => BackendError.InvalidInstruction,
            UCErrors.UC_ERR_HOOK => BackendError.HookError,
            UCErrors.UC_ERR_RESOURCE => BackendError.ResourceError,
            UCErrors.UC_ERR_EXCEPTION => BackendError.Exception,
            _ => BackendError.InternalError,
        };

        private static Hooks TranslateHookType(BackendHookType t)
        {
            Hooks h = 0;
            if ((t & BackendHookType.MemoryReadUnmapped) != 0) h |= Hooks.UC_HOOK_MEM_READ_UNMAPPED;
            if ((t & BackendHookType.MemoryWriteUnmapped) != 0) h |= Hooks.UC_HOOK_MEM_WRITE_UNMAPPED;
            if ((t & BackendHookType.MemoryFetchUnmapped) != 0) h |= Hooks.UC_HOOK_MEM_FETCH_UNMAPPED;
            if ((t & BackendHookType.MemoryReadProtected) != 0) h |= Hooks.UC_HOOK_MEM_READ_PROT;
            if ((t & BackendHookType.MemoryWriteProtected) != 0) h |= Hooks.UC_HOOK_MEM_WRITE_PROT;
            if ((t & BackendHookType.MemoryFetchProtected) != 0) h |= Hooks.UC_HOOK_MEM_FETCH_PROT;
            if ((t & BackendHookType.MemoryRead) != 0) h |= Hooks.UC_HOOK_MEM_READ;
            if ((t & BackendHookType.MemoryWrite) != 0) h |= Hooks.UC_HOOK_MEM_WRITE;
            if ((t & BackendHookType.MemoryFetch) != 0) h |= Hooks.UC_HOOK_MEM_FETCH;
            if ((t & BackendHookType.MemoryReadAfter) != 0) h |= Hooks.UC_HOOK_MEM_READ_AFTER;
            return h;
        }

        private static INSTHooks TranslateInstructionHook(BackendInstructionHook i) => i switch
        {
            BackendInstructionHook.CpuId => INSTHooks.UC_X86_INS_CPUID,
            BackendInstructionHook.In => INSTHooks.UC_X86_INS_IN,
            BackendInstructionHook.Out => INSTHooks.UC_X86_INS_OUT,
            BackendInstructionHook.Rdtsc => INSTHooks.UC_X86_INS_RDTSC,
            BackendInstructionHook.Rdtscp => INSTHooks.UC_X86_INS_RDTSCP,
            BackendInstructionHook.Syscall => INSTHooks.UC_X86_INS_SYSCALL,
            BackendInstructionHook.Sysenter => INSTHooks.UC_X86_INS_SYSENTER,
            BackendInstructionHook.Hlt => INSTHooks.UC_X86_INS_HLT,
            _ => throw new ArgumentOutOfRangeException(nameof(i), i, null),
        };

        private static BackendMemoryAccessType TranslateMemoryType(MemoryType t) => t switch
        {
            MemoryType.UC_MEM_READ => BackendMemoryAccessType.Read,
            MemoryType.UC_MEM_WRITE => BackendMemoryAccessType.Write,
            MemoryType.UC_MEM_FETCH => BackendMemoryAccessType.Fetch,
            MemoryType.UC_MEM_READ_UNMAPPED => BackendMemoryAccessType.ReadUnmapped,
            MemoryType.UC_MEM_WRITE_UNMAPPED => BackendMemoryAccessType.WriteUnmapped,
            MemoryType.UC_MEM_FETCH_UNMAPPED => BackendMemoryAccessType.FetchUnmapped,
            MemoryType.UC_MEM_WRITE_PROT => BackendMemoryAccessType.WriteProtected,
            MemoryType.UC_MEM_READ_PROT => BackendMemoryAccessType.ReadProtected,
            MemoryType.UC_MEM_FETCH_PROT => BackendMemoryAccessType.FetchProtected,
            MemoryType.UC_MEM_READ_AFTER => BackendMemoryAccessType.ReadAfter,
            _ => BackendMemoryAccessType.Read,
        };

        // uc_emu_stop makes uc_emu_start return success, so a hook that threw has to fail the slice itself.
        [ThreadStatic]
        private static Exception HookFailure;

        private static void FailHook(Unicorn Engine, Exception Error)
        {
            HookFailure ??= Error;
            Helpers.Utils.LogError($"[Unicorn] Hook callback threw, stopping the run: {Error}");
            Engine.StopRun();
        }

        // A fault hook runs before its access, so it leaves the guest as an exit does. An access hook stays inside.
        private static bool IsFault(BackendMemoryAccessType Kind) => Kind is BackendMemoryAccessType.ReadUnmapped
            or BackendMemoryAccessType.WriteUnmapped or BackendMemoryAccessType.FetchUnmapped
            or BackendMemoryAccessType.ReadProtected or BackendMemoryAccessType.WriteProtected
            or BackendMemoryAccessType.FetchProtected;

        private delegate bool NativeMemoryDelegate(IntPtr uc, MemoryType type, ulong address, uint size, ulong value, IntPtr userData);
        private delegate void NativeCodeDelegate(IntPtr uc, ulong address, uint size, IntPtr userData);
        private delegate void NativeInterruptDelegate(IntPtr uc, uint interruptNumber);
        private delegate void NativeInstructionDelegate(IntPtr uc, IntPtr userData);
        private delegate bool NativeInstructionBoolDelegate(IntPtr uc, IntPtr userData);

        private sealed class MemoryThunk : IDisposable
        {
            private readonly MemoryHookCallback _user;
            private readonly NativeMemoryDelegate _thunk;
            private GCHandle _selfPin;
            public IntPtr NativePtr { get; }

            public MemoryThunk(Unicorn engine, MemoryHookCallback user)
            {
                _user = user;
                bool Checked = RankedLock.OrderChecked;
                _thunk = (_, type, address, size, value, _) =>
                {
                    BackendMemoryAccessType Kind = TranslateMemoryType(type);
                    bool Fault = IsFault(Kind);
                    GuestProcessor? Left = Fault ? engine.LeaveForExit() : null;
                    bool Inside = !Fault && Checked && engine.RunsSeveralWorkers && RankedLock.EnterInsideRun();
                    try
                    {
                        bool Handled = _user(Kind, address, size, value);
                        // The access uses the TLB entry it read before the hook and does not look it up again.
                        if (Fault && Handled && engine.RunsSeveralWorkers)
                        {
                            FailHook(engine, new InvalidOperationException($"A fault hook answered handled at 0x{address:X} while several workers run."));
                            return false;
                        }
                        return Handled;
                    }
                    catch (Exception Error)
                    {
                        FailHook(engine, Error);
                        return false;
                    }
                    finally
                    {
                        if (Inside)
                            RankedLock.LeaveInsideRun();
                        if (Left != null)
                            engine.EnterAfterExit(Left);
                    }
                };
                _selfPin = GCHandle.Alloc(this);
                NativePtr = Marshal.GetFunctionPointerForDelegate(_thunk);
            }
            public void Dispose() { if (_selfPin.IsAllocated) _selfPin.Free(); }
        }

        private sealed class CodeThunk : IDisposable
        {
            private readonly CodeHookCallback _user;
            private readonly NativeCodeDelegate _thunk;
            private GCHandle _selfPin;
            public IntPtr NativePtr { get; }

            public CodeThunk(Unicorn engine, CodeHookCallback user)
            {
                _user = user;
                bool Checked = RankedLock.OrderChecked;
                _thunk = (_, address, size, _) =>
                {
                    bool Inside = Checked && engine.RunsSeveralWorkers && RankedLock.EnterInsideRun();
                    try
                    {
                        _user(address, size);
                    }
                    catch (Exception Error)
                    {
                        FailHook(engine, Error);
                    }
                    finally
                    {
                        if (Inside)
                            RankedLock.LeaveInsideRun();
                    }
                };
                _selfPin = GCHandle.Alloc(this);
                NativePtr = Marshal.GetFunctionPointerForDelegate(_thunk);
            }
            public void Dispose() { if (_selfPin.IsAllocated) _selfPin.Free(); }
        }

        private sealed class InterruptThunk : IDisposable
        {
            private readonly InterruptHookCallback _user;
            private readonly NativeInterruptDelegate _thunk;
            private GCHandle _selfPin;
            public IntPtr NativePtr { get; }

            public InterruptThunk(Unicorn engine, InterruptHookCallback user)
            {
                _user = user;
                _thunk = (_, intno) =>
                {
                    GuestProcessor? Left = engine.LeaveForExit();
                    try
                    {
                        _user(intno);
                    }
                    catch (Exception Error)
                    {
                        FailHook(engine, Error);
                    }
                    finally
                    {
                        if (Left != null)
                            engine.EnterAfterExit(Left);
                    }
                };
                _selfPin = GCHandle.Alloc(this);
                NativePtr = Marshal.GetFunctionPointerForDelegate(_thunk);
            }
            public void Dispose() { if (_selfPin.IsAllocated) _selfPin.Free(); }
        }

        private sealed class InstructionThunk : IDisposable
        {
            private readonly InstructionHookCallback _user;
            private readonly NativeInstructionDelegate _thunk;
            private GCHandle _selfPin;
            public IntPtr NativePtr { get; }

            public InstructionThunk(Unicorn engine, InstructionHookCallback user)
            {
                _user = user;
                _thunk = (_, _) =>
                {
                    GuestProcessor? Left = engine.LeaveForExit();
                    try
                    {
                        _user();
                    }
                    catch (Exception Error)
                    {
                        FailHook(engine, Error);
                    }
                    finally
                    {
                        if (Left != null)
                            engine.EnterAfterExit(Left);
                    }
                };
                _selfPin = GCHandle.Alloc(this);
                NativePtr = Marshal.GetFunctionPointerForDelegate(_thunk);
            }
            public void Dispose() { if (_selfPin.IsAllocated) _selfPin.Free(); }
        }

        private sealed class InstructionBoolThunk : IDisposable
        {
            private readonly InstructionBoolHookCallback _user;
            private readonly NativeInstructionBoolDelegate _thunk;
            private GCHandle _selfPin;
            public IntPtr NativePtr { get; }

            public InstructionBoolThunk(Unicorn engine, InstructionBoolHookCallback user)
            {
                _user = user;
                _thunk = (_, _) =>
                {
                    GuestProcessor? Left = engine.LeaveForExit();
                    try
                    {
                        return _user();
                    }
                    catch (Exception Error)
                    {
                        FailHook(engine, Error);
                        return false;
                    }
                    finally
                    {
                        if (Left != null)
                            engine.EnterAfterExit(Left);
                    }
                };
                _selfPin = GCHandle.Alloc(this);
                NativePtr = Marshal.GetFunctionPointerForDelegate(_thunk);
            }
            public void Dispose() { if (_selfPin.IsAllocated) _selfPin.Free(); }
        }

        public void RestoreCodeCache() => UnicornCodeCache.TryLoad(Inner);

        public void MaintainCodeCache() => UnicornCodeCache.Maintain(Inner);

        public void PersistCodeCache() => UnicornCodeCache.TrySave(Inner);

        public void ReportStats() => Inner.ReportStats();

        public int ProcessorLimit => Inner.ProcessorCount;
    }
}
