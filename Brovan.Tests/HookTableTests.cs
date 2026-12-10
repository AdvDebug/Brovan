using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class HookTableTests
    {
        [Fact]
        public void ReplacedSyscallHookHandleDoesNotRemoveItsSuccessor()
        {
            HookTable Table = new HookTable();
            IntPtr First = Table.AddInstruction(BackendInstructionHook.Syscall, () => { });
            InstructionHookCallback Second = () => { };
            IntPtr Current = Table.AddInstruction(BackendInstructionHook.Syscall, Second);

            Assert.NotEqual(First, Current);
            Assert.False(Table.Remove(First, out _));
            Assert.Same(Second, Table.Syscall?.Callback);
            Table.Clear();
        }

        [Fact]
        public void ReplacedSyscallHookHandleDoesNotRemoveALaterHook()
        {
            HookTable Table = new HookTable();
            IntPtr First = Table.AddInstruction(BackendInstructionHook.Syscall, () => { });
            Table.AddInstruction(BackendInstructionHook.Syscall, () => { });
            IntPtr Later = Table.AddMemory(0x1000, 0x1FFF, BackendHookType.MemoryUnmapped, (_, _, _, _) => true, false, out _);

            Assert.False(Table.Remove(First, out _));
            Assert.Single(Table.Memory);
            Assert.True(Table.Remove(Later, out _));
            Table.Clear();
        }

        [Fact]
        public void MemoryHookListIsASnapshot()
        {
            HookTable Table = new HookTable();
            IntPtr Hook = Table.AddMemory(0x1000, 0x1FFF, BackendHookType.MemoryUnmapped, (_, _, _, _) => true, false, out HookAddResult Added);
            Assert.Equal(HookAddResult.Added, Added);

            IReadOnlyList<MemoryHookEntry> Before = Table.Memory;
            Assert.True(Table.Remove(Hook, out _));
            Assert.Equal(1, Before.Count);
            Assert.Equal(0, Table.Memory.Count);
        }

        [Fact]
        public void FlagsIsTheLowSixteenBitsOfRflags()
        {
            GpRegisterAccess Flags = GpRegisterAccess.Classify(Registers.UC_X86_REG_FLAGS);
            Assert.Equal(GpRegisterName.Rflags, Flags.Name);
            Assert.Equal(0x0246UL, Flags.Read(0x0020_0246UL));
            Assert.Equal(0x0020_0A87UL, Flags.Write(0x0020_0246UL, 0x0A87UL));
        }
    }
}
