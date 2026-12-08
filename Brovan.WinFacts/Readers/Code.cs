using Iced.Intel;

namespace Brovan.WinFacts.Readers
{
    // The instructions of one function, found by following its branches from the entry. Calls are not followed, a jump
    // to the start of another public symbol is a tail call, and a jump table is followed through each of its entries.
    internal sealed class Function
    {
        private const int MaxInstructions = 50000;
        private const int MaxTableEntries = 1024;

        private readonly SortedList<ulong, Instruction> ByAddress = new();
        private readonly Dictionary<ulong, ulong[]> Next = new();

        internal ulong Address { get; }
        internal string Name { get; }
        internal IList<Instruction> Instructions => ByAddress.Values;
        internal List<JumpTable> Tables { get; } = new();

        private Function(ulong Address, string Name)
        {
            this.Address = Address;
            this.Name = Name;
        }

        internal static Function Decode(PeImage Image, PdbPublics Publics, uint Rva)
        {
            Function Function = new(Image.ImageBase + Rva, Publics.NameAt(Rva));
            ImageCodeReader Reader = new(Image);
            Decoder Decoder = Decoder.Create(Image.Is64 ? 64 : 32, Reader);
            Stack<ulong> Pending = new();
            Pending.Push(Function.Address);
            while (Pending.Count > 0)
            {
                ulong Ip = Pending.Pop();
                while (!Function.ByAddress.ContainsKey(Ip))
                {
                    if (Function.ByAddress.Count >= MaxInstructions)
                        throw new FactException($"{Function.Name}: more than {MaxInstructions} instructions");

                    Reader.Position = Ip - Image.ImageBase;
                    Decoder.IP = Ip;
                    Instruction Instruction = Decoder.Decode();
                    if (Instruction.IsInvalid)
                        throw new FactException($"{Function.Name}: invalid instruction at 0x{Ip - Image.ImageBase:X}");

                    Function.ByAddress.Add(Ip, Instruction);
                    Function.Next[Ip] = Array.Empty<ulong>();
                    Ip = Instruction.NextIP;
                    FlowControl Flow = Instruction.FlowControl;
                    if (Flow is FlowControl.Return or FlowControl.Interrupt or FlowControl.Exception)
                        break;

                    if (Flow == FlowControl.ConditionalBranch)
                    {
                        Function.Next[Instruction.IP] = new[] { Instruction.NextIP, Instruction.NearBranchTarget };
                        Pending.Push(Instruction.NearBranchTarget);
                        continue;
                    }

                    if (Flow == FlowControl.UnconditionalBranch)
                    {
                        ulong Target = Instruction.NearBranchTarget;
                        if (Target != Function.Address && Publics.NameAt((uint)(Target - Image.ImageBase)) != null)
                            break;

                        Function.Next[Instruction.IP] = new[] { Target };
                        Ip = Target;
                        continue;
                    }

                    if (Flow == FlowControl.IndirectBranch)
                    {
                        if (Instruction.Op0Kind is OpKind.Register or OpKind.Memory && Function.TryReadTable(Image, Instruction, out JumpTable Table))
                        {
                            Function.Tables.Add(Table);
                            Function.Next[Instruction.IP] = Table.Targets.Distinct().ToArray();
                            foreach (ulong Target in Table.Targets)
                                Pending.Push(Target);
                        }

                        break;
                    }

                    if (Instruction.Mnemonic == Mnemonic.Int3)
                        break;

                    Function.Next[Instruction.IP] = new[] { Instruction.NextIP };
                }
            }

            return Function;
        }

        internal bool TryGet(ulong Address, out Instruction Instruction) => ByAddress.TryGetValue(Address, out Instruction);

        internal IReadOnlyList<ulong> Successors(ulong Address) => Next[Address];

        internal HashSet<ulong> Dominated(ulong Start)
        {
            HashSet<ulong> Avoiding = Reach(Address, Start);
            HashSet<ulong> Region = Reach(Start, null);
            Region.ExceptWith(Avoiding);
            return Region;
        }

        internal List<Instruction> FindPath(ulong Start, IReadOnlySet<ulong> Region, int MaxLength, Func<List<Instruction>, bool> Found)
        {
            Dictionary<ulong, ulong> From = new() { [Start] = Start };
            Queue<ulong> Pending = new();
            Pending.Enqueue(Start);
            while (Pending.Count > 0)
            {
                ulong Ip = Pending.Dequeue();
                List<Instruction> Path = new();
                for (ulong Step = Ip; ; Step = From[Step])
                {
                    Path.Add(ByAddress[Step]);
                    if (Step == Start)
                        break;
                }

                Path.Reverse();
                if (Found(Path))
                    return Path;

                if (Path.Count == MaxLength)
                    continue;

                foreach (ulong Successor in Next[Ip])
                {
                    if (Region.Contains(Successor) && From.TryAdd(Successor, Ip))
                        Pending.Enqueue(Successor);
                }
            }

            return null;
        }

        internal List<(ulong Ip, int Offset, int Bytes)> ReadsThrough(ulong Start, Register Base, bool Is64)
        {
            InstructionInfoFactory Info = new();
            List<(ulong, int, int)> Reads = new();
            foreach ((ulong Ip, HashSet<Register> Holding) in Aliases(Start, Base, Is64))
            {
                foreach (UsedMemory Memory in Info.GetInfo(ByAddress[Ip]).GetUsedMemory())
                {
                    if (Memory.Access is OpAccess.Read or OpAccess.ReadWrite or OpAccess.CondRead or OpAccess.ReadCondWrite &&
                        Holding.Contains(Memory.Base.GetFullRegister()) && Memory.Index == Register.None)
                        Reads.Add((Ip, (int)Memory.Displacement, Memory.MemorySize.GetSize()));
                }
            }

            return Reads;
        }

        // The registers that hold Value's value at Start, per instruction, on any path until they are written. The value also
        // moves through frame slots addressed by the frame pointer, which 32-bit code spills registers to.
        internal Dictionary<ulong, HashSet<Register>> Aliases(ulong Start, Register Value, bool Is64)
        {
            Register[] Volatile = Is64 ? VolatileRegisters64 : VolatileRegisters32;
            InstructionInfoFactory Info = new();
            Dictionary<ulong, HashSet<Register>> Holding = new();
            HashSet<(ulong, string)> Seen = new();
            Stack<(ulong Ip, HashSet<Register> Aliases, HashSet<long> Slots)> Pending = new();
            Pending.Push((Start, new HashSet<Register> { Value.GetFullRegister() }, new HashSet<long>()));
            while (Pending.Count > 0)
            {
                (ulong Ip, HashSet<Register> Aliases, HashSet<long> Slots) = Pending.Pop();
                if (Aliases.Count + Slots.Count == 0 || !ByAddress.TryGetValue(Ip, out Instruction Instruction)
                    || !Seen.Add((Ip, string.Join(",", Aliases.Order()) + "|" + string.Join(",", Slots.Order()))))
                    continue;

                if (!Holding.TryGetValue(Ip, out HashSet<Register> Here))
                    Holding[Ip] = Here = new HashSet<Register>();

                Here.UnionWith(Aliases);
                InstructionInfo Used = Info.GetInfo(Instruction);
                HashSet<Register> After = new(Aliases);
                HashSet<long> SlotsAfter = new(Slots);
                bool Move = Instruction.Mnemonic == Mnemonic.Mov;
                bool FromAlias = Move && Instruction.Op1Kind == OpKind.Register && Instruction.Op1Register.GetSize() >= 4 &&
                    Aliases.Contains(Instruction.Op1Register.GetFullRegister());
                bool FromSlot = Move && Instruction.Op1Kind == OpKind.Memory && IsFrameSlot(Instruction) && Slots.Contains((long)Instruction.MemoryDisplacement64);
                if (Move && Instruction.Op0Kind == OpKind.Memory && IsFrameSlot(Instruction))
                {
                    if (FromAlias)
                        SlotsAfter.Add((long)Instruction.MemoryDisplacement64);
                    else
                        SlotsAfter.Remove((long)Instruction.MemoryDisplacement64);
                }

                foreach (UsedRegister Register in Used.GetUsedRegisters())
                {
                    if (Register.Access is OpAccess.Write or OpAccess.ReadWrite or OpAccess.CondWrite or OpAccess.ReadCondWrite)
                        After.Remove(Register.Register.GetFullRegister());
                }

                if (Move && Instruction.Op0Kind == OpKind.Register && Instruction.Op0Register.GetSize() >= 4 &&
                    (FromSlot || FromAlias && Instruction.Op0Register.GetSize() == Instruction.Op1Register.GetSize()))
                    After.Add(Instruction.Op0Register.GetFullRegister());

                if (Instruction.FlowControl is FlowControl.Call or FlowControl.IndirectCall)
                    After.ExceptWith(Volatile);

                foreach (ulong Successor in Next[Ip])
                    Pending.Push((Successor, After, SlotsAfter));
            }

            return Holding;
        }

        private static bool IsFrameSlot(in Instruction Instruction)
            => Instruction.MemoryBase is Register.EBP or Register.RBP && Instruction.MemoryIndex == Register.None;

        private static readonly Register[] VolatileRegisters64 =
            { Register.RAX, Register.RCX, Register.RDX, Register.R8, Register.R9, Register.R10, Register.R11 };

        private static readonly Register[] VolatileRegisters32 = { Register.RAX, Register.RCX, Register.RDX };

        internal HashSet<ulong> Reachable(ulong From) => Reach(From, null);

        private HashSet<ulong> Reach(ulong From, ulong? Excluded)
        {
            HashSet<ulong> Seen = new();
            Stack<ulong> Pending = new();
            Pending.Push(From);
            while (Pending.Count > 0)
            {
                ulong Ip = Pending.Pop();
                if (Ip == Excluded || !Next.ContainsKey(Ip) || !Seen.Add(Ip))
                    continue;

                foreach (ulong Successor in Next[Ip])
                    Pending.Push(Successor);
            }

            return Seen;
        }

        // MSVC x64: cmp idx, n / ja default / lea base, [__ImageBase] / mov r32, [base + idx*4 + table] / add r, base / jmp r.
        // MSVC x86: cmp idx, n / ja default / jmp [idx*4 + table], whose entries are addresses.
        private bool TryReadTable(PeImage Image, in Instruction Jump, out JumpTable Table)
        {
            Table = null;
            int Index = ByAddress.IndexOfKey(Jump.IP);
            bool Absolute = Jump.Op0Kind == OpKind.Memory;
            Register Case;
            uint TableRva;
            if (Absolute)
            {
                if (Image.Is64 || Jump.MemoryBase != Register.None || Jump.MemoryIndexScale != 4 || Jump.MemoryDisplacement32 < Image.ImageBase)
                    return false;

                Case = Jump.MemoryIndex;
                TableRva = (uint)(Jump.MemoryDisplacement32 - Image.ImageBase);
            }
            else if (!TryReadTableLoad(Jump, Index, out Case, out TableRva))
            {
                return false;
            }

            uint? Count = null;
            for (int i = Index - 1; i >= Math.Max(0, Index - 12); i--)
            {
                Instruction Previous = ByAddress.Values[i];
                if (Previous.Mnemonic == Mnemonic.Cmp && Previous.Op0Kind == OpKind.Register &&
                    Previous.Op0Register.GetFullRegister() == Case.GetFullRegister() && Previous.Op1Kind.IsImmediate())
                {
                    Count = (uint)Previous.GetImmediate(1) + 1;
                    break;
                }
            }

            if (Count is not uint Entries || Entries > MaxTableEntries)
                return false;

            List<ulong> Targets = new((int)Entries);
            for (uint i = 0; i < Entries; i++)
            {
                uint Entry = Image.ReadUInt32(TableRva + i * 4);
                Targets.Add(Absolute ? Entry : Image.ImageBase + Entry);
            }

            Table = new JumpTable(Jump.IP, Case, Targets);
            return true;
        }

        private bool TryReadTableLoad(in Instruction Jump, int Index, out Register Case, out uint TableRva)
        {
            Register Target = Jump.Op0Register;
            Register Base = Register.None;
            Case = Register.None;
            TableRva = 0;
            for (int i = Index - 1; i >= Math.Max(0, Index - 8); i--)
            {
                Instruction Previous = ByAddress.Values[i];
                if (Previous.Mnemonic == Mnemonic.Add && Previous.Op0Kind == OpKind.Register && Previous.Op0Register == Target &&
                    Previous.Op1Kind == OpKind.Register)
                {
                    Base = Previous.Op1Register;
                    continue;
                }

                if (Base != Register.None && Previous.Op0Kind == OpKind.Register &&
                    Previous.Op0Register.GetFullRegister() == Target.GetFullRegister() && Previous.Op1Kind == OpKind.Memory &&
                    Previous.MemoryBase == Base && Previous.MemoryIndexScale == 4)
                {
                    Case = Previous.MemoryIndex;
                    TableRva = (uint)Previous.MemoryDisplacement64;
                    break;
                }
            }

            return Case != Register.None;
        }
    }

    internal sealed record JumpTable(ulong Jump, Register Case, List<ulong> Targets);

    internal static class InstructionExtensions
    {
        internal static bool IsImmediate(this OpKind Kind)
            => Kind is OpKind.Immediate8 or OpKind.Immediate16 or OpKind.Immediate32 or OpKind.Immediate64 or OpKind.Immediate8to16 or
                OpKind.Immediate8to32 or OpKind.Immediate8to64 or OpKind.Immediate32to64;
    }

    internal sealed class ImageCodeReader : CodeReader
    {
        private const int PageSize = 0x1000;

        private readonly PeImage Image;
        private readonly Dictionary<ulong, byte[]> Pages = new();

        internal ulong Position;

        internal ImageCodeReader(PeImage Image)
        {
            this.Image = Image;
        }

        public override int ReadByte()
        {
            ulong Page = Position & ~(ulong)(PageSize - 1);
            if (!Pages.TryGetValue(Page, out byte[] Bytes))
            {
                Bytes = new byte[PageSize];
                if (Page > uint.MaxValue || !Image.TryReadRva((uint)Page, Bytes))
                    Bytes = null;

                Pages[Page] = Bytes;
            }

            if (Bytes == null)
                return -1;

            return Bytes[(int)(Position++ - Page)];
        }
    }
}
