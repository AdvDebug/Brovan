using System;
using System.Collections.Generic;
using Brovan.Core.Settings;
using static Brovan.Core.Emulation.OS.Windows.Spirv;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class SpirvShaderData
    {
        private readonly record struct Source(uint Variable, uint Index);
        private readonly Dictionary<uint, uint> _sets = new(), _bindings = new(), _types = new(), _constants = new(), _tables = new();
        private readonly Dictionary<uint, Source> _sources = new();
        private readonly HashSet<uint> _texelValues = new();
        private readonly HashSet<uint> _builtIns = new(), _texels = new(), _ints = new();
        private readonly List<uint> _annotations = new(), _globals = new(), _body = new();
        private uint _next, _uint, _bool, _element, _pointer, _slot, _storage;

        internal static uint[]? Rewrite(uint[] code, GenState st, IntPtr layout, uint slot, bool vertex, bool texels, ref uint tables, ref bool usesBase)
        {
            if (code.Length < 5 || code[0] != Magic || code[3] == 0 || code[3] > 0x3FFFFF)
                throw new InvalidOperationException("BrovVulk: invalid shader header.");
            bool relevant = false;
            for (int i = 5; i < code.Length;)
            {
                int size = (int)(code[i] >> 16), op = (int)(code[i] & 65535);
                if (size < 1 || size > code.Length - i)
                    throw new InvalidOperationException("BrovVulk: invalid shader instruction.");
                if (vertex && op == OpDecorate && size >= 4 && code[i + 2] == DecorationBuiltIn && code[i + 3] is BuiltInInstanceIndex or BuiltInBaseInstance
                    || texels && op == OpTypeImage && size >= 9 && code[i + 3] == DimBuffer)
                    relevant = true;
                i += size;
            }
            if (!relevant)
                return null;
            return new SpirvShaderData { _next = code[3], _slot = slot }.Build(code, st, layout, vertex, texels, ref tables, ref usesBase);
        }

        private uint[]? Build(uint[] code, GenState st, IntPtr layout, bool vertex, bool texels, ref uint tables, ref bool usesBase)
        {
            int declarations = -1, functions = -1;
            for (int i = 5; i < code.Length; i += (int)(code[i] >> 16))
            {
                int op = (int)(code[i] & 65535);
                ReadOnlySpan<uint> row = code.AsSpan(i, (int)(code[i] >> 16));
                if (declarations < 0 && SpirvBounds.IsTypeDeclaration(op))
                    declarations = i;
                if (op == OpFunction && functions < 0)
                    functions = i;
                if (row.Length >= 3 && _texels.Contains(row[1]) && (functions >= 0 || op == OpVariable))
                    _texelValues.Add(row[2]);
                if (row.Length >= 3 && _ints.Contains(row[1]))
                    _types[row[2]] = row[1];
                switch (op)
                {
                    case OpDecorate when row.Length >= 4:
                        if (row[2] == DecorationBuiltIn && vertex && row[3] is BuiltInInstanceIndex or BuiltInBaseInstance)
                            _builtIns.Add(row[1]);
                        if (row[2] == DecorationDescriptorSet)
                            _sets[row[1]] = row[3];
                        if (row[2] == DecorationBinding)
                            _bindings[row[1]] = row[3];
                        break;
                    case OpTypeInt when row.Length == 4 && row[2] == 32:
                        _ints.Add(row[1]);
                        if (row[3] == 0)
                            _uint = row[1];
                        break;
                    case OpTypeBool when row.Length == 2:
                        _bool = row[1];
                        break;
                    case OpTypeImage when texels && row.Length >= 9 && row[3] == DimBuffer:
                    case OpTypeSampledImage when row.Length == 3 && _texels.Contains(row[2]):
                    case OpTypePointer when row.Length == 4 && _texels.Contains(row[3]):
                    case OpTypeArray or OpTypeRuntimeArray when row.Length >= 3 && _texels.Contains(row[2]):
                        _texels.Add(row[1]);
                        break;
                    case OpVariable when row.Length >= 4 && _texels.Contains(row[1]):
                        _sources[row[2]] = new Source(row[2], 0);
                        break;
                }
            }
            if (declarations < 0 || functions < declarations)
                throw new InvalidOperationException("BrovVulk: missing shader declarations.");
            if (_uint == 0)
                Emit(_globals, OpTypeInt, _uint = _next++, 32, 0);
            if (_bool == 0)
                Emit(_globals, OpTypeBool, _bool = _next++);
            _storage = code[1] >= 0x10300 ? StorageStorageBuffer : StorageUniform;

            for (int i = functions; i < code.Length; i += (int)(code[i] >> 16))
            {
                int op = (int)(code[i] & 65535);
                ReadOnlySpan<uint> row = code.AsSpan(i, (int)(code[i] >> 16));
                if (_body.Count > MemoryBudget.VulkanRetainedBytes / 8 || _next > 0x3FFFFF - 32)
                    throw new InvalidOperationException("BrovVulk: shader translation limit.");
                if (op == OpLoad && row.Length >= 4 && _builtIns.Contains(row[3]))
                {
                    usesBase = true;
                    uint original = _next++;
                    CopyResult(row, original);
                    uint add = Cast(Read(_slot, Constant(0)), row[1]);
                    Emit(_body, OpIAdd, row[1], row[2], original, add);
                    continue;
                }
                if (row.Length >= 3 && _texels.Contains(row[1]) && op is OpLoad or OpAccessChain or OpInBoundsAccessChain or OpCopyObject or OpImage or OpSampledImage)
                {
                    if (row.Length < 4 || !_sources.TryGetValue(row[3], out Source src))
                        throw new InvalidOperationException("BrovVulk: unknown texel image source.");
                    if (op is OpAccessChain or OpInBoundsAccessChain)
                    {
                        if (row.Length != 5 || src.Index != 0)
                            throw new InvalidOperationException("BrovVulk: nested texel descriptor array.");
                        src = src with { Index = row[4] };
                    }
                    _sources[row[2]] = src;
                }
                int image = op == OpImageWrite ? 1 : op is OpImageRead or OpImageFetch or OpImageQuerySize or OpImageTexelPointer or OpImageSparseRead or OpImageSparseFetch ? 3 : 0;
                if (image != 0 && row.Length > image && _texelValues.Contains(row[image]))
                {
                    if (!_sources.TryGetValue(row[image], out Source source))
                        throw new InvalidOperationException("BrovVulk: unsupported texel descriptor source.");
                    if (!_sets.TryGetValue(source.Variable, out uint set) || !_bindings.TryGetValue(source.Variable, out uint binding) || set >= _slot)
                        throw new InvalidOperationException("BrovVulk: missing texel binding.");
                    tables |= 1u << (int)set;
                    uint start = st.TexelBinding(layout, set, binding);
                    uint index = Constant(start);
                    if (source.Index != 0)
                    {
                        uint element = Unsigned(source.Index);
                        index = start == 0 ? element : Binary(OpIAdd, _uint, index, element);
                    }
                    uint prefix = Read(set, index);
                    if (op == OpImageQuerySize)
                    {
                        uint original = _next++;
                        CopyResult(row, original);
                        Emit(_body, OpISub, row[1], row[2], original, Cast(prefix, row[1]));
                    }
                    else
                    {
                        int coord = image + 1;
                        if (row.Length <= coord)
                            throw new InvalidOperationException("BrovVulk: missing texel coordinate.");
                        uint original = Unsigned(row[coord]);
                        uint sum = Binary(OpIAdd, _uint, original, prefix);
                        uint valid = Binary(OpUGreaterThanEqual, _bool, sum, original);
                        uint adjusted = _next++;
                        Emit(_body, OpSelect, _uint, adjusted, valid, sum, Constant(uint.MaxValue));
                        _body.AddRange(row[..coord]);
                        _body.Add(adjusted);
                        _body.AddRange(row[(coord + 1)..]);
                    }
                    continue;
                }
                _body.AddRange(row);
            }
            if (_tables.Count == 0)
                return null;
            List<uint> result = new();
            result.AddRange(code.AsSpan(0, 5));
            result[3] = _next;
            for (int i = 5; i < declarations; i += (int)(code[i] >> 16))
            {
                int size = (int)(code[i] >> 16);
                int first = result.Count;
                result.AddRange(code.AsSpan(i, size));
                if ((code[i] & 65535) == OpEntryPoint && code[1] >= 0x10400)
                {
                    if (size + _tables.Count > ushort.MaxValue)
                        throw new InvalidOperationException("BrovVulk: entry point too large.");
                    result[first] += (uint)_tables.Count << 16;
                    result.AddRange(_tables.Values);
                }
            }
            result.AddRange(_annotations);
            result.AddRange(code.AsSpan(declarations, functions - declarations));
            result.AddRange(_globals);
            result.AddRange(_body);
            return result.ToArray();
        }

        private void CopyResult(ReadOnlySpan<uint> row, uint result)
        {
            _body.Add(row[0]);
            _body.Add(row[1]);
            _body.Add(result);
            _body.AddRange(row[3..]);
        }

        private uint Constant(uint value)
        {
            if (!_constants.TryGetValue(value, out uint id))
            {
                id = _next++;
                Emit(_globals, OpConstant, _uint, id, value);
                _constants.Add(value, id);
            }
            return id;
        }

        private uint Binary(int op, uint type, uint left, uint right)
        {
            uint id = _next++;
            Emit(_body, op, type, id, left, right);
            return id;
        }

        private uint Unsigned(uint value)
        {
            if (!_types.TryGetValue(value, out uint type))
                throw new InvalidOperationException("BrovVulk: expected a 32-bit texel index.");
            return type == _uint ? value : Convert(value, _uint);
        }

        private uint Cast(uint value, uint type)
        {
            if (!_ints.Contains(type))
                throw new InvalidOperationException("BrovVulk: expected a 32-bit shader value.");
            return type == _uint ? value : Convert(value, type);
        }

        private uint Convert(uint value, uint type)
        {
            uint id = _next++;
            Emit(_body, OpBitcast, type, id, value);
            return id;
        }

        private uint Read(uint binding, uint index)
        {
            if (_pointer == 0)
            {
                uint array = _next++, block = _next++;
                _pointer = _next++;
                _element = _next++;
                Emit(_globals, OpTypeRuntimeArray, array, _uint);
                Emit(_globals, OpTypeStruct, block, array);
                Emit(_globals, OpTypePointer, _pointer, _storage, block);
                Emit(_globals, OpTypePointer, _element, _storage, _uint);
                Emit(_annotations, OpDecorate, array, DecorationArrayStride, 4);
                Emit(_annotations, OpDecorate, block, _storage == StorageUniform ? DecorationBufferBlock : DecorationBlock);
                Emit(_annotations, OpMemberDecorate, block, 0, DecorationOffset, 0);
                Emit(_annotations, OpMemberDecorate, block, 0, DecorationNonWritable);
            }
            if (!_tables.TryGetValue(binding, out uint table))
            {
                table = _next++;
                _tables.Add(binding, table);
                Emit(_globals, OpVariable, _pointer, table, _storage);
                Emit(_annotations, OpDecorate, table, DecorationDescriptorSet, _slot);
                Emit(_annotations, OpDecorate, table, DecorationBinding, binding);
            }
            uint address = _next++, value = _next++;
            Emit(_body, OpAccessChain, _element, address, table, Constant(0), index);
            Emit(_body, OpLoad, _uint, value, address);
            return value;
        }
    }
}
