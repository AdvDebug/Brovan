using System;
using System.Collections.Generic;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal sealed class MemoryHookEntry
    {
        public ulong Begin;
        public ulong End;
        public BackendHookType Type;
        public MemoryHookCallback Callback;
    }

    internal sealed class InstructionHookEntry
    {
        public BackendInstructionHook Type;
        public InstructionHookCallback Callback;
        public InstructionBoolHookCallback BoolCallback;
    }

    internal sealed class InterruptHookEntry
    {
        public InterruptHookCallback Callback;
    }

    internal enum HookAddResult
    {
        Added,
        Ignored,
        Refused
    }

    // Publishing new arrays lets exit handlers read a stable hook list without a lock.
    internal sealed class HookTable
    {
        public const BackendHookType FaultMemoryTypes = BackendHookType.MemoryUnmapped | BackendHookType.MemoryProtected;

        public const BackendHookType TrappedMemoryTypes =
            BackendHookType.MemoryRead | BackendHookType.MemoryWrite | BackendHookType.MemoryReadAfter;

        private const BackendHookType SupportedMemoryTypes = FaultMemoryTypes | TrappedMemoryTypes;

        // x86 vectors 32 and up are only reachable through int n.
        private const uint FirstSoftwareInterruptVector = 32;

        private MemoryHookEntry[] _memory = Array.Empty<MemoryHookEntry>();
        private InstructionHookEntry[] _instructions = Array.Empty<InstructionHookEntry>();
        private InterruptHookEntry[] _interrupts = Array.Empty<InterruptHookEntry>();
        // Hook IDs are never reused, so stale handles cannot remove a later registration.
        private readonly List<(IntPtr Id, object Entry)> _handles = new();
        private long _lastId;

        public IReadOnlyList<MemoryHookEntry> Memory => Volatile.Read(ref _memory);

        public InstructionHookEntry? Syscall { get; private set; }

        public bool HasInterruptHooks => Volatile.Read(ref _interrupts).Length != 0;

        private static void Append<T>(ref T[] list, T entry)
        {
            T[] grown = new T[list.Length + 1];
            Array.Copy(list, grown, list.Length);
            grown[list.Length] = entry;
            Volatile.Write(ref list, grown);
        }

        private static void Drop<T>(ref T[] list, T entry) where T : class
        {
            int index = Array.IndexOf(list, entry);
            if (index < 0)
                return;
            T[] shrunk = new T[list.Length - 1];
            Array.Copy(list, shrunk, index);
            Array.Copy(list, index + 1, shrunk, index, list.Length - index - 1);
            Volatile.Write(ref list, shrunk);
        }

        public static bool IsUnboundedRange(ulong begin, ulong end) => end == 0 || end < begin;

        // Exit handlers do not see every instruction.
        public static HookAddResult AddCode(bool noHooks) => noHooks ? HookAddResult.Ignored : HookAddResult.Refused;

        public IntPtr AddMemory(ulong begin, ulong end, BackendHookType type, MemoryHookCallback callback, bool noHooks,
            out HookAddResult result)
        {
            if (noHooks && (type & FaultMemoryTypes) == 0)
            {
                result = HookAddResult.Ignored;
                return IntPtr.Zero;
            }

            if ((type & ~SupportedMemoryTypes) != 0 || ((type & TrappedMemoryTypes) != 0 && IsUnboundedRange(begin, end)))
            {
                result = HookAddResult.Refused;
                return IntPtr.Zero;
            }

            MemoryHookEntry entry = new MemoryHookEntry { Begin = begin, End = end, Type = type, Callback = callback };
            IntPtr handle = Pin(entry);
            Append(ref _memory, entry);
            result = HookAddResult.Added;
            return handle;
        }

        public IntPtr AddInterrupt(InterruptHookCallback callback)
        {
            InterruptHookEntry entry = new InterruptHookEntry { Callback = callback };
            IntPtr handle = Pin(entry);
            Append(ref _interrupts, entry);
            return handle;
        }

        public IntPtr AddInstruction(BackendInstructionHook type, InstructionHookCallback callback)
        {
            InstructionHookEntry entry = new InstructionHookEntry { Type = type, Callback = callback };
            IntPtr handle = Pin(entry);
            if (type == BackendInstructionHook.Syscall)
            {
                InstructionHookEntry? previous = Syscall;
                Syscall = entry;
                if (previous != null)
                    Unpin(previous);
            }
            else
            {
                Append(ref _instructions, entry);
            }
            return handle;
        }

        public IntPtr AddInstructionBool(BackendInstructionHook type, InstructionBoolHookCallback callback)
        {
            InstructionHookEntry entry = new InstructionHookEntry { Type = type, BoolCallback = callback };
            IntPtr handle = Pin(entry);
            Append(ref _instructions, entry);
            return handle;
        }

        public bool HasInstructionHook(BackendInstructionHook type)
        {
            InstructionHookEntry[] instructions = Volatile.Read(ref _instructions);
            for (int i = 0; i < instructions.Length; i++)
            {
                if (instructions[i].Type == type)
                    return true;
            }
            return false;
        }

        public bool Remove(IntPtr hook, out object? removed)
        {
            for (int i = 0; i < _handles.Count; i++)
            {
                if (_handles[i].Id != hook)
                    continue;

                removed = _handles[i].Entry;
                _handles.RemoveAt(i);

                switch (removed)
                {
                    case MemoryHookEntry memory:
                        Drop(ref _memory, memory);
                        break;
                    case InterruptHookEntry interrupt:
                        Drop(ref _interrupts, interrupt);
                        break;
                    case InstructionHookEntry instruction:
                        Drop(ref _instructions, instruction);
                        if (ReferenceEquals(Syscall, instruction))
                            Syscall = null;
                        break;
                }
                return true;
            }

            removed = null;
            return false;
        }

        public void Clear()
        {
            _handles.Clear();
            Volatile.Write(ref _memory, Array.Empty<MemoryHookEntry>());
            Volatile.Write(ref _instructions, Array.Empty<InstructionHookEntry>());
            Volatile.Write(ref _interrupts, Array.Empty<InterruptHookEntry>());
            Syscall = null;
        }

        public void InvokeSyscall()
        {
            InstructionHookEntry? hook = Syscall;
            if (hook == null)
                return;
            if (hook.Callback != null)
                hook.Callback();
            else
                hook.BoolCallback?.Invoke();
        }

        // A hook with no return value always consumes the instruction.
        public bool InvokeInstruction(BackendInstructionHook type)
        {
            bool consumed = false;
            InstructionHookEntry[] instructions = Volatile.Read(ref _instructions);
            for (int i = 0; i < instructions.Length; i++)
            {
                InstructionHookEntry entry = instructions[i];
                if (entry.Type != type)
                    continue;

                if (entry.Callback != null)
                {
                    entry.Callback();
                    consumed = true;
                }
                else if (entry.BoolCallback != null && entry.BoolCallback())
                {
                    consumed = true;
                }
            }
            return consumed;
        }

        public bool InvokeFault(BackendHookType required, BackendMemoryAccessType type, ulong address, uint size, ulong value,
            out bool ran)
        {
            ran = false;
            MemoryHookEntry[] memory = Volatile.Read(ref _memory);
            for (int i = 0; i < memory.Length; i++)
            {
                MemoryHookEntry entry = memory[i];
                if ((entry.Type & required) == 0)
                    continue;
                if (!IsUnboundedRange(entry.Begin, entry.End) && (entry.Begin > address || entry.End < address))
                    continue;

                ran = true;
                if (entry.Callback(type, address, size, value))
                    return true;
            }
            return false;
        }

        public void InvokeAccess(BackendHookType required, BackendMemoryAccessType type, ulong address, uint size, ulong value)
        {
            MemoryHookEntry[] memory = Volatile.Read(ref _memory);
            for (int i = 0; i < memory.Length; i++)
            {
                MemoryHookEntry entry = memory[i];
                if ((entry.Type & required) == 0)
                    continue;
                if (entry.Begin > address || entry.End < address)
                    continue;
                entry.Callback(type, address, size, value);
            }
        }

        public bool InvokeInterrupt(uint vector)
        {
            bool handled = false;
            InterruptHookEntry[] interrupts = Volatile.Read(ref _interrupts);
            for (int i = 0; i < interrupts.Length; i++)
                handled |= interrupts[i].Callback(vector);
            return handled || (interrupts.Length != 0 && vector >= FirstSoftwareInterruptVector);
        }

        private IntPtr Pin(object entry)
        {
            IntPtr id = (IntPtr)(++_lastId);
            _handles.Add((id, entry));
            return id;
        }

        private void Unpin(object entry)
        {
            for (int i = 0; i < _handles.Count; i++)
            {
                if (ReferenceEquals(_handles[i].Entry, entry))
                {
                    _handles.RemoveAt(i);
                    return;
                }
            }
        }
    }
}
