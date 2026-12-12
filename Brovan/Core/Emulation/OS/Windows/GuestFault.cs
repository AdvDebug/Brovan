using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Iced.Intel;
using Decoder = Iced.Intel.Decoder;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class GuestFault
    {
        private const int MaxFrames = 32;
        private const int CodeBeforeBytes = 0x40;
        private const int CodeAfterBytes = 0x40;
        private const int InstructionsBefore = 8;
        private const int InstructionsAfter = 6;
        private const int StackDumpBytes = 0x100;
        private const int MaxModules = 256;
        private const uint ExceptionAccessRead = 0;
        private const uint ExceptionAccessWrite = 1;
        private const uint ExceptionAccessExecute = 8;

        private readonly CpuContext Context = new();
        private NTSTATUS Status;
        private ulong Address;
        private int ParameterCount;
        private ulong AccessKind;
        private ulong AccessAddress;
        private EmulatedThread Thread;
        private bool HasContext;

        internal ulong FaultAddress => Address;

        internal ulong Sequence { get; private set; }

        // Runs on every dispatch.
        internal void Record(BinaryEmulator Instance, NTSTATUS Status, ulong Address, ulong[] Parameters, ulong Sequence)
        {
            this.Sequence = Sequence;
            this.Status = Status;
            this.Address = Address;
            ParameterCount = Parameters.Length;
            AccessKind = Parameters.Length > 0 ? Parameters[0] : 0;
            AccessAddress = Parameters.Length > 1 ? Parameters[1] : 0;
            Thread = Instance.CurrentThread;
            HasContext = Instance.ReadGprBatch(Context);
        }

        internal bool Matches(uint EndStatus) => EndStatus != 0 && Address != 0 && (uint)Status == EndStatus;

        internal string Describe(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            bool Wide = Helper.PointerSize == 8;
            StringBuilder Text = new StringBuilder(4096);

            Text.Append("exception: 0x").Append(((uint)Status).ToString("X8", CultureInfo.InvariantCulture));
            if (Enum.IsDefined(Status))
                Text.Append(' ').Append(Status);
            Text.Append('\n');
            Text.Append("address: ").Append(Instance.DescribeAddress(Address)).Append('\n');
            AppendAccess(Text, Wide);
            if (Thread != null)
                Text.Append("thread: ").Append(Thread.ThreadId).Append('\n');

            if (HasContext)
            {
                AppendRegisters(Text, Wide);
                AppendStack(Text, Instance, Wide);
            }

            AppendCode(Text, Instance, Wide);
            if (HasContext)
                AppendStackMemory(Text, Instance, Wide);
            AppendModules(Text, Instance, Helper);
            return Text.ToString();
        }

        private void AppendAccess(StringBuilder Text, bool Wide)
        {
            bool AccessFault = Status == NTSTATUS.STATUS_ACCESS_VIOLATION || Status == NTSTATUS.STATUS_IN_PAGE_ERROR
                || Status == NTSTATUS.STATUS_GUARD_PAGE_VIOLATION;
            if (!AccessFault || ParameterCount < 2)
                return;

            string Kind = AccessKind switch
            {
                ExceptionAccessRead => "read of",
                ExceptionAccessWrite => "write to",
                ExceptionAccessExecute => "execution of",
                _ => "access " + AccessKind.ToString(CultureInfo.InvariantCulture) + " to",
            };
            Text.Append("access: ").Append(Kind).Append(' ').Append(Hex(AccessAddress, Wide)).Append('\n');
        }

        private void AppendRegisters(StringBuilder Text, bool Wide)
        {
            Text.Append("registers:\n");
            if (Wide)
            {
                AppendRow(Text, Wide, ("rax", Context.RAX), ("rbx", Context.RBX), ("rcx", Context.RCX), ("rdx", Context.RDX));
                AppendRow(Text, Wide, ("rsi", Context.RSI), ("rdi", Context.RDI), ("rbp", Context.RBP), ("rsp", Context.RSP));
                AppendRow(Text, Wide, ("r8", Context.R8), ("r9", Context.R9), ("r10", Context.R10), ("r11", Context.R11));
                AppendRow(Text, Wide, ("r12", Context.R12), ("r13", Context.R13), ("r14", Context.R14), ("r15", Context.R15));
                AppendRow(Text, Wide, ("rip", Context.RIP), ("rflags", Context.RFLAGS));
                return;
            }

            AppendRow(Text, Wide, ("eax", Context.RAX), ("ebx", Context.RBX), ("ecx", Context.RCX), ("edx", Context.RDX));
            AppendRow(Text, Wide, ("esi", Context.RSI), ("edi", Context.RDI), ("ebp", Context.RBP), ("esp", Context.RSP));
            AppendRow(Text, Wide, ("eip", Context.RIP), ("eflags", Context.RFLAGS));
        }

        private static void AppendRow(StringBuilder Text, bool Wide, params (string Name, ulong Value)[] Registers)
        {
            Text.Append(' ');
            foreach ((string Name, ulong Value) in Registers)
                Text.Append(' ').Append(Name).Append('=').Append(Hex(Value, Wide));
            Text.Append('\n');
        }

        private void AppendStack(StringBuilder Text, BinaryEmulator Instance, bool Wide)
        {
            List<StackFrameRecord> Frames = new List<StackFrameRecord>(MaxFrames);
            PeStackUnwinder.Walk(Instance, Thread, Context, MaxFrames, Frames);
            Text.Append("stack:\n");
            for (int Index = 0; Index < Frames.Count; Index++)
            {
                StackFrameRecord Frame = Frames[Index];
                Text.Append("  #").Append(Index.ToString("D2", CultureInfo.InvariantCulture)).Append(' ')
                    .Append(Instance.DescribeAddress(Frame.Ip)).Append(Frame.Unwound ? "" : " ?").Append('\n');
            }
        }

        // The code before the fault comes from the earliest decode that reaches the fault address exactly.
        private void AppendCode(StringBuilder Text, BinaryEmulator Instance, bool Wide)
        {
            ulong Start = Address > CodeBeforeBytes ? Address - CodeBeforeBytes : 0;
            Span<byte> Bytes = stackalloc byte[CodeBeforeBytes + CodeAfterBytes];
            int Before = (int)(Address - Start);
            int Length = Before + CodeAfterBytes;
            if (!Instance.ReadMemory(Start, Bytes.Slice(0, Length)))
            {
                Start = Address;
                Before = 0;
                Length = CodeAfterBytes;
                if (!Instance.ReadMemory(Start, Bytes.Slice(0, Length)))
                {
                    Text.Append("code: not readable at ").Append(Hex(Address, Wide)).Append('\n');
                    return;
                }
            }

            byte[] Code = Bytes.Slice(0, Length).ToArray();
            int Bitness = Wide ? 64 : 32;
            List<Instruction> Lead = new List<Instruction>();
            for (int Offset = 0; Offset < Before; Offset++)
            {
                Lead.Clear();
                Decoder Probe = Decoder.Create(Bitness, new ByteArrayCodeReader(Code, Offset, Before - Offset), Start + (ulong)Offset);
                while (Probe.IP < Address)
                {
                    Probe.Decode(out Instruction Item);
                    if (Item.IsInvalid)
                        break;
                    Lead.Add(Item);
                }

                if (Probe.IP == Address && Lead.Count > 0 && !Lead[^1].IsInvalid)
                    break;
                Lead.Clear();
            }

            NasmFormatter Formatter = new NasmFormatter();
            Formatter.Options.FirstOperandCharIndex = 8;
            StringOutput Output = new StringOutput();
            Text.Append("code:\n");
            for (int Index = Math.Max(0, Lead.Count - InstructionsBefore); Index < Lead.Count; Index++)
                AppendInstruction(Text, Formatter, Output, Lead[Index], Code, Start, Wide, false);

            Decoder Forward = Decoder.Create(Bitness, new ByteArrayCodeReader(Code, Before, Length - Before), Address);
            for (int Count = 0; Count < InstructionsAfter && Forward.IP < Address + CodeAfterBytes; Count++)
            {
                Forward.Decode(out Instruction Item);
                AppendInstruction(Text, Formatter, Output, Item, Code, Start, Wide, Item.IP == Address);
                if (Item.IsInvalid)
                    break;
            }
        }

        private static void AppendInstruction(StringBuilder Text, NasmFormatter Formatter, StringOutput Output, in Instruction Item,
            byte[] Code, ulong Start, bool Wide, bool Faulting)
        {
            Text.Append(Faulting ? "=> " : "   ").Append(Hex(Item.IP, Wide)).Append("  ");
            int First = (int)(Item.IP - Start);
            int Count = Math.Min(Item.Length, Code.Length - First);
            for (int Index = 0; Index < 10; Index++)
                Text.Append(Index < Count ? Code[First + Index].ToString("X2", CultureInfo.InvariantCulture) + " " : "   ");

            if (Item.IsInvalid)
            {
                Text.Append("(bad)\n");
                return;
            }

            Formatter.Format(Item, Output);
            Text.Append(Output.ToStringAndReset()).Append('\n');
        }

        private void AppendStackMemory(StringBuilder Text, BinaryEmulator Instance, bool Wide)
        {
            int Slot = Wide ? 8 : 4;
            Span<byte> Bytes = stackalloc byte[StackDumpBytes];
            ulong Sp = Context.RSP;
            if (!Instance.ReadMemory(Sp, Bytes))
                return;

            Text.Append("stack memory:\n");
            int PerRow = Wide ? 2 : 4;
            for (int Row = 0; Row < StackDumpBytes; Row += Slot * PerRow)
            {
                Text.Append("  ").Append(Hex(Sp + (ulong)Row, Wide)).Append(':');
                for (int Column = 0; Column < PerRow; Column++)
                {
                    int At = Row + Column * Slot;
                    ulong Value = Wide ? BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(At)) : BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(At));
                    Text.Append(' ').Append(Hex(Value, Wide));
                }
                Text.Append('\n');
            }
        }

        private static void AppendModules(StringBuilder Text, BinaryEmulator Instance, WinSysHelper Helper)
        {
            Text.Append("modules:\n");
            List<WinModule> Modules = Helper.WinModules;
            bool Wide = Helper.PointerSize == 8;
            for (int Index = 0; Index < Modules.Count && Index < MaxModules; Index++)
            {
                WinModule Module = Modules[Index];
                Text.Append("  ").Append(Hex(Module.MappedBase, Wide)).Append(' ').Append(Hex(Module.SizeOfImage, false));
                Text.Append(ImageResources.TryReadFileVersion(new MappedImage(Instance, Module.MappedBase), out ushort Build, out ushort Revision)
                    ? " " + Build.ToString(CultureInfo.InvariantCulture) + "." + Revision.ToString(CultureInfo.InvariantCulture)
                    : " -");
                if (TryReadTimeStamp(Instance, Module.MappedBase, out uint Stamp))
                    Text.Append(" stamp ").Append(Stamp.ToString("X8", CultureInfo.InvariantCulture));
                Text.Append(' ').Append(Module.Name).Append('\n');
            }
        }

        // IMAGE_FILE_HEADER.TimeDateStamp, which with SizeOfImage names the build on a symbol server.
        private static bool TryReadTimeStamp(BinaryEmulator Instance, ulong Base, out uint Stamp)
        {
            Stamp = 0;
            Span<byte> Field = stackalloc byte[4];
            if (!Instance.ReadMemory(Base + 0x3C, Field))
                return false;

            uint NtHeaders = BinaryPrimitives.ReadUInt32LittleEndian(Field);
            if (NtHeaders > 0x1000 || !Instance.ReadMemory(Base + NtHeaders + 8, Field))
                return false;

            Stamp = BinaryPrimitives.ReadUInt32LittleEndian(Field);
            return true;
        }

        private static string Hex(ulong Value, bool Wide) =>
            "0x" + Value.ToString(Wide ? "X16" : "X8", CultureInfo.InvariantCulture);
    }
}
