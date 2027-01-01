using System;
using System.Collections.Generic;
using static Brovan.Core.Emulation.OS.Windows.Spirv;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class SpirvMinLod : SpirvRewriter
    {
        private const uint OperandBias = 0x1;
        private const uint OperandGrad = 0x4;
        private const uint OperandMinLod = 0x80;
        // NonPrivateTexel, VolatileTexel, SignExtend, ZeroExtend and Nontemporal.
        private const uint OperandsWithoutId = 0x7C00;

        private const uint ExtExp2 = 29;
        private const uint ExtFMin = 37;
        private const uint ExtFMax = 40;
        private const uint ExtLength = 66;
        private const uint ExtFAbs = 4;

        private const float MostLevels = 64;
        private const float NoLength = 1e-20f;

        // "GLSL.std.450" with its terminator.
        private static readonly uint[] ExtendedName = { 0x4C534C47, 0x6474732E, 0x3035342E, 0 };

        private readonly record struct ImageShape(uint Type, uint Dim, bool Arrayed);

        private readonly Dictionary<uint, ImageShape> _images = new(), _sampled = new();
        private readonly Dictionary<uint, uint> _floatWidth = new(), _typeOf = new();
        private readonly Dictionary<(uint Component, uint Count), uint> _vectors = new();
        private readonly Dictionary<(uint Type, uint Bits), uint> _constants = new();
        private readonly HashSet<uint> _nonUniform = new();
        private uint _float, _uint, _bool, _extended;

        internal static bool Uses(ReadOnlySpan<uint> code)
        {
            if (code.Length < 5 || code[0] != Magic)
                return false;
            for (int i = 5; i + 1 < code.Length && code[i] == ((2u << 16) | OpCapability); i += 2)
            {
                if (code[i + 1] == CapabilityMinLod)
                    return true;
            }
            return false;
        }

        internal static uint[]? Rewrite(ReadOnlySpan<uint> code) => new SpirvMinLod { _next = code[3] }.Build(code);

        private uint[]? Build(ReadOnlySpan<uint> code)
        {
            int declarations = -1, functions = -1;
            bool imported = false;
            for (int i = 5; i < code.Length; i += (int)(code[i] >> 16))
            {
                int size = (int)(code[i] >> 16), op = (int)(code[i] & 0xFFFF);
                if (size < 1 || size > code.Length - i || size < SpirvBounds.MinimumLength(op))
                    return null;
                ReadOnlySpan<uint> row = code.Slice(i, size);
                if (declarations < 0 && SpirvBounds.IsTypeDeclaration(op))
                    declarations = i;
                if (op == OpFunction && functions < 0)
                    functions = i;
                if (functions < 0)
                    Declare(row, op, ref imported);
                if (declarations >= 0 && size >= 3 && (_floatWidth.ContainsKey(row[1]) || _sampled.ContainsKey(row[1])) && !SpirvBounds.IsTypeDeclaration(op))
                    _typeOf[row[2]] = row[1];
            }
            if (declarations < 0 || functions < declarations || _float == 0)
                return null;

            if (!imported)
                _extended = _next++;
            for (int i = functions; i < code.Length; i += (int)(code[i] >> 16))
            {
                ReadOnlySpan<uint> row = code.Slice(i, (int)(code[i] >> 16));
                if (!HasRoom(64) || !Copy(row, (int)(code[i] & 0xFFFF)))
                    return null;
            }

            List<uint> result = new(code.Length + _body.Count / 4);
            result.AddRange(code[..5]);
            for (int i = 5; i < declarations; i += (int)(code[i] >> 16))
            {
                int op = (int)(code[i] & 0xFFFF);
                if (op == OpCapability && code[i + 1] == CapabilityMinLod)
                {
                    Emit(result, OpCapability, CapabilityImageQuery);
                    continue;
                }
                if (op == OpMemoryModel && !imported)
                    Emit(result, OpExtInstImport, _extended, ExtendedName[0], ExtendedName[1], ExtendedName[2], ExtendedName[3]);
                result.AddRange(code.Slice(i, (int)(code[i] >> 16)));
            }
            return Finish(result, code[declarations..functions]);
        }

        private void Declare(ReadOnlySpan<uint> row, int op, ref bool imported)
        {
            switch (op)
            {
                case OpExtInstImport when row[2..].SequenceEqual(ExtendedName):
                    _extended = row[1];
                    imported = true;
                    break;
                case OpDecorate when row[2] == DecorationNonUniform:
                    _nonUniform.Add(row[1]);
                    break;
                case OpTypeFloat when row.Length == 3 && row[2] == 32:
                    _float = row[1];
                    _floatWidth[row[1]] = 1;
                    break;
                case OpTypeInt when row[2] == 32 && row[3] == 0:
                    _uint = row[1];
                    break;
                case OpTypeBool:
                    _bool = row[1];
                    break;
                case OpTypeVector:
                    _vectors[(row[2], row[3])] = row[1];
                    if (row[2] == _float)
                        _floatWidth[row[1]] = row[3];
                    break;
                case OpTypeImage:
                    _images[row[1]] = new ImageShape(row[1], row[3], row[5] != 0);
                    break;
                case OpTypeSampledImage when _images.TryGetValue(row[2], out ImageShape shape):
                    _sampled[row[1]] = shape;
                    break;
            }
        }

        private bool Copy(ReadOnlySpan<uint> row, int op)
        {
            bool implied = op is OpImageSampleImplicitLod or OpImageSampleDrefImplicitLod or OpImageSparseSampleImplicitLod or OpImageSparseSampleDrefImplicitLod;
            bool compares = op is OpImageSampleDrefImplicitLod or OpImageSampleDrefExplicitLod or OpImageSparseSampleDrefImplicitLod or OpImageSparseSampleDrefExplicitLod;
            int mask = compares ? 6 : 5;
            if (!implied && op is not (OpImageSampleExplicitLod or OpImageSampleDrefExplicitLod or OpImageSparseSampleExplicitLod or OpImageSparseSampleDrefExplicitLod)
                || row.Length <= mask || (row[mask] & OperandMinLod) == 0)
            {
                _body.AddRange(row);
                // HLSL has no projected sample, so a module with a clamp on one is left to the driver.
                return op is < OpImageSampleProjImplicitLod or > OpImageSampleProjDrefExplicitLod || row.Length <= 5 || !NamesMinLod(row, op);
            }

            uint operands = row[mask], bias = 0, clamp = 0, dx = 0, dy = 0;
            List<uint> kept = new();
            int at = mask + 1;
            for (uint left = operands; left != 0; left &= left - 1)
            {
                uint bit = left & (0 - left);
                int ids = bit == OperandGrad ? 2 : (bit & OperandsWithoutId) != 0 ? 0 : 1;
                if (at + ids > row.Length)
                    return false;
                if (bit == OperandBias)
                    bias = row[at];
                else if (bit == OperandMinLod)
                    clamp = row[at];
                else if (bit == OperandGrad)
                    (dx, dy) = (row[at], row[at + 1]);
                else
                    kept.AddRange(row.Slice(at, ids));
                at += ids;
            }

            if (!_typeOf.TryGetValue(row[3], out uint sampledType) || !_sampled.TryGetValue(sampledType, out ImageShape image) || image.Dim > DimCube
                || !_typeOf.TryGetValue(row[4], out uint coordinateType) || !_floatWidth.TryGetValue(coordinateType, out uint given) || implied == (dx != 0))
                return false;

            uint width = image.Dim == DimCube ? 3 : image.Dim + 1;
            uint place = given == width ? row[4] : Shrink(row[4], width);
            if (implied)
                (dx, dy) = ClampImplied(row[3], image, width, place, bias, clamp);
            else
                (dx, dy) = ClampGiven(row[3], image, width, place, dx, dy, clamp);

            uint header = (uint)(mask + 3 + kept.Count) << 16;
            _body.Add(header | (uint)(implied ? op + 1 : op));
            _body.AddRange(row[1..mask]);
            _body.Add((operands & ~(OperandBias | OperandMinLod)) | OperandGrad);
            _body.Add(dx);
            _body.Add(dy);
            _body.AddRange(kept);
            return true;
        }

        private static bool NamesMinLod(ReadOnlySpan<uint> row, int op)
        {
            int mask = op is OpImageSampleProjDrefImplicitLod or OpImageSampleProjDrefExplicitLod ? 6 : 5;
            return row.Length > mask && (row[mask] & OperandMinLod) != 0;
        }

        // The level is the logarithm of the gradients plus the biases, so a factor of 2^n on both adds n and keeps the anisotropy.
        private (uint Dx, uint Dy) ClampImplied(uint sampled, ImageShape image, uint width, uint place, uint bias, uint clamp)
        {
            uint vector = Vector(_float, width);
            uint dx = Typed(OpDPdx, vector, place), dy = Typed(OpDPdy, vector, place);
            uint query = Typed(OpImageQueryLod, Vector(_float, 2), sampled, place);
            uint level = Typed(OpCompositeExtract, _float, query, 1);
            uint raise = Extended(_float, ExtFMax, bias != 0 ? bias : Constant(0), Typed(OpFSub, _float, clamp, level));
            uint bounded = Extended(_float, ExtFMin, raise, Constant(MostLevels));
            uint factor = Extended(_float, ExtExp2, bounded);
            dx = Scale(vector, dx, factor);
            dy = Scale(vector, dy, factor);
            if (image.Dim == DimCube)
                return (dx, dy);

            uint flat = Typed(OpFOrdGreaterThanEqual, Bool(), raise, Constant(MostLevels));
            return AddWhereFlat(sampled, image, width, vector, dx, dy, flat, flat, Extended(_float, ExtExp2, clamp));
        }

        // The bias of the sampler is unknown here, because only an implied level can be asked for.
        private (uint Dx, uint Dy) ClampGiven(uint sampled, ImageShape image, uint width, uint place, uint dx, uint dy, uint clamp)
        {
            uint vector = Vector(_float, width);
            uint least = Extended(_float, ExtExp2, clamp);
            uint size;
            if (image.Dim == DimCube)
            {
                uint largest = Extended(_float, ExtFAbs, Typed(OpCompositeExtract, _float, place, 0));
                for (uint i = 1; i < 3; i++)
                    largest = Extended(_float, ExtFMax, largest, Extended(_float, ExtFAbs, Typed(OpCompositeExtract, _float, place, i)));
                uint half = Typed(OpFMul, _float, SizeOf(sampled, image, 1)[0], Constant(0.5f));
                size = Repeat(vector, Typed(OpFDiv, _float, half, largest), width);
            }
            else
                size = Join(vector, SizeOf(sampled, image, width));

            uint dxLength = Extended(_float, ExtLength, Typed(OpFMul, vector, dx, size));
            uint dyLength = Extended(_float, ExtLength, Typed(OpFMul, vector, dy, size));
            uint newDx = Scale(vector, dx, Extended(_float, ExtFMax, Constant(1), Typed(OpFDiv, _float, least, Extended(_float, ExtFMax, dxLength, Constant(NoLength)))));
            uint newDy = Scale(vector, dy, Extended(_float, ExtFMax, Constant(1), Typed(OpFDiv, _float, least, Extended(_float, ExtFMax, dyLength, Constant(NoLength)))));
            if (image.Dim == DimCube)
                return (newDx, newDy);

            return AddWhereFlat(sampled, image, width, vector, newDx, newDy, Typed(OpFOrdLessThan, Bool(), dxLength, Constant(NoLength)),
                Typed(OpFOrdLessThan, Bool(), dyLength, Constant(NoLength)), least);
        }

        // A coordinate that is the same in every pixel has gradients of zero, which no factor raises.
        private (uint Dx, uint Dy) AddWhereFlat(uint sampled, ImageShape image, uint width, uint vector, uint dx, uint dy, uint dxFlat, uint dyFlat, uint least)
        {
            uint[] size = SizeOf(sampled, image, width);
            uint x = Typed(OpSelect, _float, dxFlat, Typed(OpFDiv, _float, least, size[0]), Constant(0));
            dx = Typed(OpFAdd, vector, dx, Along(vector, width, 0, x));
            if (width == 1)
                return (dx, dy);

            uint y = Typed(OpSelect, _float, dyFlat, Typed(OpFDiv, _float, least, size[1]), Constant(0));
            return (dx, Typed(OpFAdd, vector, dy, Along(vector, width, 1, y)));
        }

        private uint[] SizeOf(uint sampled, ImageShape image, uint count)
        {
            uint texels = (image.Dim == DimCube ? 2 : image.Dim + 1) + (image.Arrayed ? 1u : 0u);
            uint picture = Typed(OpImage, image.Type, sampled);
            if (_nonUniform.Contains(sampled))
                Emit(_annotations, OpDecorate, picture, DecorationNonUniform);
            uint size = Typed(OpImageQuerySizeLod, Vector(Uint(), texels), picture, Constant(Uint(), 0));
            uint[] parts = new uint[count];
            for (uint i = 0; i < count; i++)
                parts[i] = Typed(OpConvertUToF, _float, texels == 1 ? size : Typed(OpCompositeExtract, Uint(), size, i));
            return parts;
        }

        private uint Along(uint vector, uint width, uint axis, uint value)
        {
            if (width == 1)
                return value;
            uint[] parts = new uint[width];
            Array.Fill(parts, Constant(0));
            parts[axis] = value;
            return Join(vector, parts);
        }

        private uint Repeat(uint vector, uint value, uint width)
        {
            uint[] parts = new uint[width];
            Array.Fill(parts, value);
            return Join(vector, parts);
        }

        private uint Join(uint vector, uint[] parts) => parts.Length == 1 ? parts[0] : Typed(OpCompositeConstruct, vector, parts);

        private uint Shrink(uint value, uint width)
        {
            if (width == 1)
                return Typed(OpCompositeExtract, _float, value, 0);
            return width == 2 ? Typed(OpVectorShuffle, Vector(_float, 2), value, value, 0, 1) : Typed(OpVectorShuffle, Vector(_float, 3), value, value, 0, 1, 2);
        }

        private uint Scale(uint vector, uint value, uint factor) => Typed(vector == _float ? OpFMul : OpVectorTimesScalar, vector, value, factor);

        private uint Typed(int op, uint type, params ReadOnlySpan<uint> operands)
        {
            uint id = _next++;
            _body.Add(((uint)(operands.Length + 3) << 16) | (uint)op);
            _body.Add(type);
            _body.Add(id);
            _body.AddRange(operands);
            return id;
        }

        private uint Extended(uint type, uint instruction, params ReadOnlySpan<uint> operands)
        {
            uint id = _next++;
            _body.Add(((uint)(operands.Length + 5) << 16) | OpExtInst);
            _body.Add(type);
            _body.Add(id);
            _body.Add(_extended);
            _body.Add(instruction);
            _body.AddRange(operands);
            return id;
        }

        private uint Vector(uint component, uint count)
        {
            if (count == 1)
                return component;
            if (!_vectors.TryGetValue((component, count), out uint id))
            {
                id = _next++;
                Emit(_globals, OpTypeVector, id, component, count);
                _vectors.Add((component, count), id);
            }
            return id;
        }

        private uint Uint()
        {
            if (_uint == 0)
                Emit(_globals, OpTypeInt, _uint = _next++, 32, 0);
            return _uint;
        }

        private uint Bool()
        {
            if (_bool == 0)
                Emit(_globals, OpTypeBool, _bool = _next++);
            return _bool;
        }

        private uint Constant(float value) => Constant(_float, BitConverter.SingleToUInt32Bits(value));

        private uint Constant(uint type, uint bits)
        {
            if (!_constants.TryGetValue((type, bits), out uint id))
            {
                id = _next++;
                Emit(_globals, OpConstant, type, id, bits);
                _constants.Add((type, bits), id);
            }
            return id;
        }
    }
}
