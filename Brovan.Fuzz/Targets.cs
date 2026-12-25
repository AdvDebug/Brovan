// Allocations in the fuzz loop can trip the memory oracle.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Fuzz;

internal static class Oracle
{
    public static bool Rejects(Exception e) =>
        e is InvalidOperationException
          or IndexOutOfRangeException
          or ArgumentException
          or OverflowException
          or NullReferenceException;

    // FailFast bypasses the target's exception handler.
    public static void Fail(string message)
    {
        Console.Error.WriteLine($"[fuzz] {message}");
        Console.Error.Flush();
        Environment.FailFast($"Brovan.Fuzz: {message}");
    }
}

internal sealed class InputFile
{
    private readonly SafeFileHandle _handle;

    public string Path { get; }

    public InputFile()
    {
        int fd = NativeUnixImports.MemfdCreate("brovan-fuzz-input", 0);
        if (fd < 0)
            Oracle.Fail($"memfd_create failed with errno {Marshal.GetLastWin32Error()}");
        _handle = new SafeFileHandle((IntPtr)fd, true);
        Path = $"/proc/self/fd/{fd}";
    }

    public string Write(ReadOnlySpan<byte> data)
    {
        RandomAccess.SetLength(_handle, data.Length);
        RandomAccess.Write(_handle, data, 0);
        return Path;
    }
}

internal sealed unsafe class GuardedRegion : IDisposable
{
    private const nuint Page = 4096;

    private IntPtr _region;
    private nuint _total;
    private byte* _guard;

    public int Capacity { get; }

    public GuardedRegion(int capacity)
    {
        nuint span = ((nuint)capacity + Page - 1) / Page * Page;
        if (span == 0) span = Page;
        Capacity = (int)span;
        _total = span + Page;

        _region = Native.mmap(IntPtr.Zero, _total, Native.PROT_READ | Native.PROT_WRITE,
                              Native.MAP_PRIVATE | Native.MAP_ANONYMOUS, -1, 0);
        if (_region == IntPtr.Zero || _region == new IntPtr(-1))
            throw new InvalidOperationException("guarded region mmap failed");

        Native.mprotect(_region + (int)span, Page, Native.PROT_NONE);
        _guard = (byte*)_region + (int)span;
    }

    /// <summary>Copies the payload so its last byte sits against the guard page.</summary>
    public byte* Place(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > Capacity)
            payload = payload[..Capacity];
        byte* dst = _guard - payload.Length;
        payload.CopyTo(new Span<byte>(dst, payload.Length));
        return dst;
    }

    public void Dispose()
    {
        if (_region != IntPtr.Zero) { Native.munmap(_region, _total); _region = IntPtr.Zero; _guard = null; }
    }

    private static class Native
    {
        internal const int PROT_NONE = 0, PROT_READ = 1, PROT_WRITE = 2;
        internal const int MAP_PRIVATE = 2, MAP_ANONYMOUS = 0x20;
        [DllImport("libc", SetLastError = true)]
        internal static extern IntPtr mmap(IntPtr addr, nuint length, int prot, int flags, int fd, nint offset);
        [DllImport("libc", SetLastError = true)]
        internal static extern int mprotect(IntPtr addr, nuint len, int prot);
        [DllImport("libc", SetLastError = true)]
        internal static extern int munmap(IntPtr addr, nuint length);
    }
}

// Edge coverage cannot distinguish struct kinds or uninstrumented driver results.
internal static unsafe class Feedback
{
    public const uint StructRead = 1, CommandResult = 2, CommandOutput = 3, ValidationMessage = 4;

    public static void Add(uint kind, uint a, uint b)
    {
        byte* map = SharpFuzz.Common.Trace.SharedMem;
        if (map == null)
            return;
        uint h = kind * 0x9E3779B1u ^ a * 0x85EBCA77u ^ b * 0xC2B2AE3Du;
        map[(h ^ h >> 16) & 0xFFFF]++;
    }

    public static uint Bucket(int bytes) => bytes < 64 ? (uint)bytes : 64 + (uint)BitOperations.Log2((uint)bytes);
}

internal static class StructTarget
{
    private static readonly GenReader Reader = new();

    // RebuildAt only reads the handle tables and allocates from the arena, so one is reusable.
    private static readonly GenState State = new();

    private static byte[] _payload = new byte[1 << 16];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
            return;

        int sid = (data[0] | (data[1] << 8)) % Grammar.StructCount;
        ReadOnlySpan<byte> body = data[2..];

        if (body.Length > _payload.Length)
            _payload = new byte[Math.Max(body.Length, _payload.Length * 2)];
        body.CopyTo(_payload);

        Reader.Reset(_payload, 0, body.Length);
        uint outcome = 0;
        try
        {
            BrovVulkGenStruct.Rebuild(sid, Reader, State);
        }
        catch (Exception e) when (Oracle.Rejects(e))
        {
            outcome = e is IndexOutOfRangeException ? 2u : 1u;
        }
        finally
        {
            State.FreeCallAllocs();
        }
        Feedback.Add(Feedback.StructRead, (uint)sid, Feedback.Bucket(Reader.Offset) | outcome << 8);
    }
}

/// <summary>The SPIR-V entry points reached from vkCreateShaderModule and the pipeline stand-ins.</summary>
internal static class SpirvTarget
{
    private const int MaxModuleBytes = 1 << 20;
    private static readonly GuardedRegion Region = new(MaxModuleBytes);
    private static readonly uint[] Generated = new uint[MaxModuleBytes / 4];
    private static readonly Choices Pick = new();
    private static readonly BrovVulkAddressSpace? Addresses = BrovVulkAddressSpace.TryCreate();
    private static readonly HashSet<uint> UsedSets = new();

    private static readonly uint[] StageOfModel =
    {
        (uint)BrovVulkConstants.VK_SHADER_STAGE_VERTEX_BIT, (uint)BrovVulkConstants.VK_SHADER_STAGE_TESSELLATION_CONTROL_BIT,
        (uint)BrovVulkConstants.VK_SHADER_STAGE_TESSELLATION_EVALUATION_BIT, (uint)BrovVulkConstants.VK_SHADER_STAGE_GEOMETRY_BIT,
        (uint)BrovVulkConstants.VK_SHADER_STAGE_FRAGMENT_BIT, (uint)BrovVulkConstants.VK_SHADER_STAGE_COMPUTE_BIT,
    };

    // Byte 0: bit 0 generates the module from the rest of the input, bit 1 also runs SpirvBounds.
    // Byte 1 picks the entry points.
    public static unsafe void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
            return;

        byte source = data[0];
        byte mode = data[1];
        ReadOnlySpan<byte> body = data[2..];
        uint model = (uint)((mode >> 2) & 0x07) % (uint)StageOfModel.Length;
        Pick.Reset(body);

        uint* w;
        int words;
        if ((source & 1) != 0)
        {
            words = SpirvGenerator.Build(Pick, Generated, model);
            w = (uint*)Region.Place(MemoryMarshal.AsBytes(Generated.AsSpan(0, words)));
        }
        else
        {
            words = Math.Min(body.Length, Region.Capacity) / 4;
            if (words < 5)
                return;

            w = (uint*)Region.Place(body[..(words * 4)]);

            // Without the magic every parser returns at once, so keep most inputs carrying it.
            if ((mode & 0x80) == 0)
                w[0] = Spirv.Magic;
        }

        try
        {
            Drive(w, words, mode, model);
            if ((source & 2) != 0)
            {
                UsedSets.Clear();
                SpirvBounds.Bound(w, words, "main"u8, StageOfModel[model], Layout, Addresses, UsedSets, out _);
            }
        }
        catch (Exception e) when (Oracle.Rejects(e))
        {
        }
    }

    // Answers for any set and binding, so a module passes the layout check and reaches the rewrite.
    private static bool Layout(uint set, uint binding, out long count, out int type)
    {
        count = Pick.Bool(90) ? 1 + Pick.Below(8) : Pick.Count();
        type = Pick.Bool(95) ? Pick.Below(11) : BrovVulkConstants.VK_DESCRIPTOR_TYPE_INLINE_UNIFORM_BLOCK;
        return Pick.Bool(95);
    }

    private static unsafe void Drive(uint* w, int words, byte mode, uint model)
    {
        switch (mode & 0x03)
        {
            case 0:
            {
                SpirvRelocation where = new((mode & 0x04) != 0 ? 4 : -1,
                                            (mode & 0x08) != 0 ? 8 : -1,
                                            (mode & 0x10) != 0 ? 12 : -1);
                Spirv.Relocate(w, words, where, out _);
                break;
            }
            case 1:
            {
                SpirvInterface? iface = Spirv.ParseInterface(w, words, model, null);
                if (iface != null)
                    SpirvPassThrough.Build(iface, (mode & 0x20) != 0, (mode & 0x40) != 0, true, true);
                break;
            }
            case 2:
            {
                int location = (mode >> 2) & 0x0F;
                int elements = 1 + ((mode >> 6) & 0x03);
                SpirvClipDiscard.Build(w, words, location, elements);
                break;
            }
            default:
            {
                // A pipeline create relocates in place and then parses the result.
                Spirv.Relocate(w, words, new SpirvRelocation(4, 8, 12), out SpirvModuleInfo info);
                if (!info.Left)
                    Spirv.ParseInterface(w, words, 0, null);
                break;
            }
        }
    }
}

/// <summary>
/// Builds a valid-shaped SPIR-V module from choices: capabilities, one entry point, a type graph that can
/// repeat a wrap enough times to fill the module, decorated variables and a function that uses them.
/// </summary>
internal static class SpirvGenerator
{
    private const uint Version15 = 0x10500;
    private const uint CapabilityTessellation = 3;
    private const uint CapabilityFloat64 = 10;
    private const uint ModeOriginUpperLeft = 7;
    private const uint ModeLocalSize = 17;
    private const uint StoragePushConstant = 9;
    private const uint MemoryAccessAligned = 2;
    private const int Reserve = 4096;

    private static readonly uint[] Storages =
    {
        Spirv.StorageOutput, Spirv.StorageInput, Spirv.StorageUniform, Spirv.StorageStorageBuffer,
        Spirv.StoragePhysicalStorageBuffer, Spirv.StorageFunction, StoragePushConstant, Spirv.StorageUniformConstant,
    };

    private static readonly uint[] BuiltIns =
    {
        Spirv.BuiltInPosition, Spirv.BuiltInPointSize, Spirv.BuiltInClipDistance, Spirv.BuiltInCullDistance,
        Spirv.BuiltInLayer, Spirv.BuiltInViewportIndex,
    };

    private static readonly uint[] ExtraCapabilities =
    {
        Spirv.CapabilityClipDistance, Spirv.CapabilityCullDistance, Spirv.CapabilityInt64, CapabilityFloat64,
        Spirv.CapabilityGeometryPointSize, Spirv.CapabilityMultiViewport, Spirv.CapabilityPhysicalStorageBufferAddresses,
    };

    private static readonly List<uint> Head = new(), Annotations = new(), Globals = new(), Body = new();
    private static readonly List<uint> Types = new(), Interface = new(), Variables = new();
    private static readonly Dictionary<uint, uint> PointeeOf = new();
    private static uint _next;

    private static uint Id() => _next++;

    private static void Op(List<uint> to, int op, params uint[] operands)
    {
        to.Add((uint)(operands.Length + 1) << 16 | (uint)op);
        to.AddRange(operands);
    }

    private static int Used => 5 + Head.Count + Annotations.Count + Globals.Count + Body.Count + 16;

    public static int Build(Choices pick, uint[] output, uint model)
    {
        Head.Clear(); Annotations.Clear(); Globals.Clear(); Body.Clear();
        Types.Clear(); Interface.Clear(); Variables.Clear(); PointeeOf.Clear();
        _next = 1;
        int capacity = output.Length;

        bool psb = false;
        Op(Head, Spirv.OpCapability, Spirv.CapabilityShader);
        if (model == Spirv.ModelGeometry)
            Op(Head, Spirv.OpCapability, Spirv.CapabilityGeometry);
        if (model is Spirv.ModelTessellationControl or Spirv.ModelTessellationEvaluation)
            Op(Head, Spirv.OpCapability, CapabilityTessellation);
        foreach (uint capability in ExtraCapabilities)
        {
            if (!pick.Bool(25))
                continue;
            Op(Head, Spirv.OpCapability, capability);
            psb |= capability == Spirv.CapabilityPhysicalStorageBufferAddresses;
        }
        Op(Head, Spirv.OpMemoryModel, psb ? Spirv.AddressingPhysicalStorageBuffer64 : 0, 1);

        uint main = Id();
        uint voidType = Id(), function = Id(), f32 = Id(), i32 = Id(), u32 = Id(), u64 = Id();
        Op(Globals, Spirv.OpTypeVoid, voidType);
        Op(Globals, Spirv.OpTypeFunction, function, voidType);
        Op(Globals, Spirv.OpTypeFloat, f32, 32);
        Op(Globals, Spirv.OpTypeInt, i32, 32, 1);
        Op(Globals, Spirv.OpTypeInt, u32, 32, 0);
        Types.Add(f32); Types.Add(i32); Types.Add(u32);
        if (psb)
            Op(Globals, Spirv.OpTypeInt, u64, 64, 0);

        uint length = Constant(u32, pick.Bool(80) ? 1 + (uint)pick.Below(8) : pick.Count());
        uint zero = Constant(u32, 0);

        int typeOps = 1 + pick.Below(24);
        for (int k = 0; k < typeOps && Used + Reserve < capacity; k++)
            AddType(pick, length, capacity);

        int variables = 1 + pick.Below(8);
        for (int k = 0; k < variables; k++)
            AddVariable(pick, model, psb, u64);

        Op(Body, Spirv.OpFunction, voidType, main, 0, function);
        Op(Body, Spirv.OpLabel, Id());
        foreach (uint variable in Variables)
        {
            uint pointee = PointeeOf[variable];
            if (pick.Bool(60))
            {
                uint loaded = Id();
                Op(Body, Spirv.OpLoad, pointee, loaded, variable);
                if (pick.Bool(50))
                    Op(Body, Spirv.OpStore, variable, loaded);
            }
            if (pick.Bool(30))
            {
                uint member = pick.Pick(Types);
                uint pointer = Pointer(pick.Pick(Storages), member);
                Op(Body, Spirv.OpAccessChain, pointer, Id(), variable, zero);
            }
        }
        if (psb && pick.Bool(70))
        {
            uint target = pick.Pick(Types);
            uint pointer = Pointer(Spirv.StoragePhysicalStorageBuffer, target);
            uint address = Id(), cast = Id();
            Op(Globals, Spirv.OpConstant, u64, address, pick.U32(), pick.U32());
            Op(Body, Spirv.OpConvertUToPtr, pointer, cast, address);
            uint loaded = Id();
            Op(Body, Spirv.OpLoad, target, loaded, cast, MemoryAccessAligned, 1u << pick.Below(5));
            if (pick.Bool(50))
                Op(Body, Spirv.OpStore, cast, loaded, MemoryAccessAligned, 1u << pick.Below(5));
        }
        Op(Body, Spirv.OpReturn);
        Op(Body, Spirv.OpFunctionEnd);

        List<uint> entry = new() { model, main, 0x6E69616D, 0 };
        entry.AddRange(Interface);
        Op(Head, Spirv.OpEntryPoint, entry.ToArray());
        if (model == Spirv.ModelFragment)
            Op(Head, Spirv.OpExecutionMode, main, ModeOriginUpperLeft);
        if (model == Spirv.ModelGLCompute)
            Op(Head, Spirv.OpExecutionMode, main, ModeLocalSize, 1, 1, 1);
        if (model == Spirv.ModelTessellationEvaluation && pick.Bool(50))
            Op(Head, Spirv.OpExecutionMode, main, pick.Bool(50) ? Spirv.ModeIsolines : Spirv.ModePointMode);

        int at = 0;
        void Emit(List<uint> words)
        {
            int n = Math.Min(words.Count, capacity - at);
            words.CopyTo(0, output, at, n);
            at += n;
        }
        output[at++] = Spirv.Magic;
        output[at++] = Version15;
        output[at++] = 0;
        output[at++] = _next;
        output[at++] = 0;
        Emit(Head);
        Emit(Annotations);
        Emit(Globals);
        Emit(Body);
        return at;
    }

    private static uint Constant(uint type, uint value)
    {
        uint id = Id();
        Op(Globals, Spirv.OpConstant, type, id, value);
        return id;
    }

    private static uint Pointer(uint storage, uint pointee)
    {
        uint id = Id();
        Op(Globals, Spirv.OpTypePointer, id, storage, pointee);
        return id;
    }

    // Wraps lean on the newest type, so a few bytes can describe a long chain or a wide shared graph.
    private static void AddType(Choices pick, uint length, int capacity)
    {
        uint newest = Types[^1];
        switch (pick.Below(8))
        {
            case 0:
            {
                uint id = Id();
                Op(Globals, Spirv.OpTypeVector, id, pick.Pick(Types.GetRange(0, 3)), 2 + (uint)pick.Below(3));
                Types.Add(id);
                break;
            }
            case 1:
            {
                uint column = Id(), id = Id();
                Op(Globals, Spirv.OpTypeVector, column, Types[0], 2 + (uint)pick.Below(3));
                Op(Globals, Spirv.OpTypeMatrix, id, column, 2 + (uint)pick.Below(3));
                Types.Add(id);
                break;
            }
            case 2:
            {
                uint id = Id();
                Op(Globals, Spirv.OpTypeArray, id, pick.Bool(70) ? newest : pick.Pick(Types), length);
                Types.Add(id);
                break;
            }
            case 3:
            {
                uint id = Id();
                Op(Globals, Spirv.OpTypeRuntimeArray, id, pick.Pick(Types));
                Types.Add(id);
                break;
            }
            case 4:
            {
                uint id = Id();
                uint[] operands = new uint[2 + pick.Below(6)];
                operands[0] = id;
                for (int m = 1; m < operands.Length; m++)
                    operands[m] = pick.Bool(50) ? newest : pick.Pick(Types);
                Op(Globals, Spirv.OpTypeStruct, operands);
                Decorate(pick, id, operands.Length - 1);
                Types.Add(id);
                break;
            }
            case 5:
            {
                // Each level holds the one below it twice, so the expanded tree doubles per level.
                int levels = pick.Below(64);
                for (int k = 0; k < levels && Used + Reserve < capacity; k++)
                {
                    uint id = Id();
                    Op(Globals, Spirv.OpTypeStruct, id, Types[^1], Types[^1]);
                    Types.Add(id);
                }
                break;
            }
            default:
            {
                bool asArray = pick.Bool(50);
                int room = (capacity - Used - Reserve) / (asArray ? 4 : 3);
                int levels = pick.Bool(50) ? pick.Below(64) : (int)(pick.U32() % (uint)Math.Max(1, room));
                for (int k = 0; k < levels; k++)
                {
                    uint id = Id();
                    if (asArray)
                        Op(Globals, Spirv.OpTypeArray, id, Types[^1], length);
                    else
                        Op(Globals, Spirv.OpTypeStruct, id, Types[^1]);
                    Types.Add(id);
                }
                break;
            }
        }
    }

    private static void Decorate(Choices pick, uint structType, int members)
    {
        if (pick.Bool(50))
            Op(Annotations, Spirv.OpDecorate, structType, Spirv.DecorationBlock);
        for (uint m = 0; m < members; m++)
        {
            if (pick.Bool(40))
                Op(Annotations, Spirv.OpMemberDecorate, structType, m, Spirv.DecorationOffset, m * 16);
            if (pick.Bool(25))
                Op(Annotations, Spirv.OpMemberDecorate, structType, m, Spirv.DecorationBuiltIn, pick.Pick(BuiltIns));
        }
    }

    private static void AddVariable(Choices pick, uint model, bool psb, uint u64)
    {
        uint storage = pick.Pick(Storages);
        if (storage == Spirv.StoragePhysicalStorageBuffer && !psb)
            storage = Spirv.StorageStorageBuffer;
        uint pointee = pick.Bool(50) ? Types[^1] : pick.Pick(Types);
        uint pointer = Pointer(storage, pointee);
        uint variable = Id();
        Op(Globals, Spirv.OpVariable, pointer, variable, storage);
        PointeeOf[variable] = pointee;
        Variables.Add(variable);

        if (storage is Spirv.StorageInput or Spirv.StorageOutput)
        {
            Interface.Add(variable);
            if (pick.Bool(30))
                Op(Annotations, Spirv.OpDecorate, variable, Spirv.DecorationBuiltIn, pick.Pick(BuiltIns));
            else
                Op(Annotations, Spirv.OpDecorate, variable, Spirv.DecorationLocation, (uint)pick.Below(32));
            if (pick.Bool(10))
                Op(Annotations, Spirv.OpDecorate, variable, Spirv.DecorationXfbBuffer, (uint)pick.Below(4));
        }
        else if (storage is Spirv.StorageUniform or Spirv.StorageStorageBuffer or Spirv.StorageUniformConstant)
        {
            Op(Annotations, Spirv.OpDecorate, variable, Spirv.DecorationDescriptorSet, (uint)pick.Below(4));
            Op(Annotations, Spirv.OpDecorate, variable, Spirv.DecorationBinding, (uint)pick.Below(8));
        }
    }
}

internal static class IoctlTarget
{
    private const uint IoctlBrovVulkGen = 0x80002004;

    private static FuzzGuest? _guest;
    private static BrovVulkDevice? _device;
    private static long _iterations;

    private static byte[] _input = new byte[1 << 16];
    private static readonly byte[] Output = new byte[1 << 16];

    // Rewind forgets handles without destroying host objects.
    private const long RecycleEvery = 4000;

    private static readonly List<(uint Id, string Type, IntPtr Ptr)> Made = new();
    private static readonly Dictionary<string, uint> FirstOfType = new(StringComparer.Ordinal);
    private static uint _mark;

    [Flags]
    private enum Restore : byte
    {
        None = 0,
        Recording = 1,
        Sync = 2,
    }

    private static readonly Restore[] Restores = new Restore[BrovVulkApi.CommandCount];

    private static readonly uint DestroyInstanceId = (uint)Grammar.CommandId("vkDestroyInstance");
    private static readonly uint DestroyDeviceId = (uint)Grammar.CommandId("vkDestroyDevice");

    public static uint NextId => _mark;

    public static uint HandleOf(string type) => FirstOfType.TryGetValue(type, out uint id) ? id : 0;

    public static void Init()
    {
        if (_device != null)
            return;

        // Generated core imports use vulkan-1.dll on every host.
        NativeLibraryResolver.Register();

        // Reset recording to close render passes, queries and conditional rendering.
        for (int id = 0; id < Restores.Length; id++)
        {
            if (Grammar.ShapeOf(id) is ["h:VkCommandBuffer", ..])
                Restores[id] = Restore.Recording;
        }
        Restores[Grammar.CommandId("vkResetCommandPool")] |= Restore.Recording;
        foreach (string name in new[] { "vkQueueSubmit", "vkQueueSubmit2", "vkQueueBindSparse", "vkSetEvent" })
            Restores[Grammar.CommandId(name)] |= Restore.Recording | Restore.Sync;

        VulkanBootstrap.TryInitialise();
        Recycle();
    }

    public static void Prepare()
    {
        Init();
        Console.Error.WriteLine(VulkanBootstrap.Available
            ? $"[ioctl] host Vulkan device ready, the bootstrap made handle ids 1 to {NextId - 1}"
              + (VulkanBootstrap.Surface != IntPtr.Zero ? "" : ", no headless surface")
              + (VulkanBootstrap.Validating ? ", the validation layer refuses invalid calls" : ", no validation layer, so invalid calls reach the driver")
            : "[ioctl] no host Vulkan device, only the framing and the reader are reachable");
    }

    // The loader aborts on a second destroy of a bootstrap object.
    private static void Recycle(string? destroyed = null)
    {
        _guest ??= new FuzzGuest();
        // The arena behind a dropped GenState is unmanaged, so the collector never returns it.
        _device?.GenState.Dispose();
        _device = new BrovVulkDevice();
        if (destroyed == "VkInstance")
            VulkanBootstrap.Restart();
        else
            VulkanBootstrap.ReopenDevice(destroyed != "VkDevice");

        Made.Clear();
        FirstOfType.Clear();
        foreach ((uint id, string type) in VulkanBootstrap.Register(_device.GenState))
            Keep(id, type);
        Bootstrap.Run();
        _mark = _device.GenState.NextHostId;
        _madeSinceRecycle = 0;
        _memorySinceRecycle = 0;
    }

    private static void Keep(uint id, string type)
    {
        if (id == 0)
            return;
        Made.Add((id, type, _device!.GenState.Lookup(id, type)));
        FirstOfType.TryAdd(type, id);
    }

    public static byte[] Frame(uint command, byte[] payload)
    {
        byte[] frame = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, command);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4), (uint)payload.Length);
        payload.CopyTo(frame, 8);
        return frame;
    }

    internal static int Send(byte[] frame, out ReadOnlySpan<byte> written) => Send(frame, frame.Length, out written);

    private static int Send(byte[] input, int inputLength, out ReadOnlySpan<byte> written)
    {
        DeviceData dd = new() { InputBuffer = input, InputLength = (uint)inputLength, OutputBuffer = Output, OutputLength = (uint)Output.Length };
        _device!.HandleIoctl(IoctlBrovVulkGen, ref dd, _guest!);
        byte[] output = dd.OutputBuffer ?? Array.Empty<byte>();
        int length = (int)Math.Min(dd.Information, (ulong)output.Length);
        written = length > 4 ? output.AsSpan(4, length - 4) : default;
        return length >= 4 ? BinaryPrimitives.ReadInt32LittleEndian(output) : int.MinValue;
    }

    internal static uint Create(string type, string command, byte[] frame)
    {
        int result = Send(frame, out ReadOnlySpan<byte> written);
        uint id = result >= 0 && written.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(written) : 0;
        if (id == 0)
            Console.Error.WriteLine($"[ioctl] bootstrap {command} failed with {result}");
        Keep(id, type);
        return id;
    }

    // A first byte of 0 is followed by the knobs and one raw frame. That form never depends on the
    // program's weights, so seed and regression files decode the same way across changes to them.
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || _device == null || _guest == null)
            return;

        if (Interlocked.Increment(ref _iterations) % RecycleEvery == 0
            || _madeSinceRecycle > MaxMadeBeforeRecycle || _memorySinceRecycle > MaxMemoryBeforeRecycle)
            Recycle();

        _restore = Restore.None;
        if (data[0] == 0)
            RunFrame(data[1..]);
        else
            IoctlProgram.Run(data[1..]);
        Settle();
    }

    private static void RunFrame(ReadOnlySpan<byte> data)
    {
        if (data.Length < 13)
            return;

        ApplyKnobs(data[0], BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(1, 4)));
        ReadOnlySpan<byte> body = data[5..];
        if (body.Length > _input.Length)
            _input = new byte[Math.Max(body.Length, _input.Length * 2)];
        body.CopyTo(_input);
        SendOp(_input, body.Length);
    }

    private static void ApplyKnobs(byte knobs, uint standIns)
    {
        _guest!.AllowShareBacking = (knobs & 1) != 0;
        _guest.Flags = (knobs & 2) != 0 ? LogFlags.Issues : default;
        _guest.ResetDirty((knobs >> 2) % FuzzGuest.WindowCount);
        VulkanBootstrap.SetStandIns(_device!.GenState, (int)standIns);
    }

    private const uint MaxMadeBeforeRecycle = 20000;
    private const ulong MaxMemoryBeforeRecycle = 256UL << 20;

    private static Restore _restore;
    private static uint _madeSinceRecycle;
    private static ulong _memorySinceRecycle;
    private static int _frames;

    // Handles made by the running input. Settle forgets them, so they never join Made.
    private static readonly List<(uint Id, string Type)> InputMade = new();
    private static readonly List<uint> GuestIdsIssued = new();
    private static uint _nextGuestId = BrovVulkGenDispatch.GuestIdBase;

    // Every frame of an input passes here. The bootstrap and Settle use Send directly.
    private static int SendOp(byte[] input, int length)
    {
        CapSwapchainImages(input.AsSpan(0, length));
        ReadOnlySpan<byte> frame = input.AsSpan(0, length);
        if (length < 4)
            return int.MinValue;

        // Vulkan requires devices to be destroyed before their instance.
        uint command = BinaryPrimitives.ReadUInt32LittleEndian(frame);
        uint bootstrapDevice = HandleOf("VkDevice");
        if (bootstrapDevice != 0 && MayDestroyInstance(frame, HandleOf("VkInstance")))
            Send(Frame(DestroyDeviceId, BitConverter.GetBytes(bootstrapDevice)), out _);

        GenState st = _device!.GenState;
        uint firstNew = st.NextHostId;
        long allocatedBefore = st.AllocatedBytes;

        int result = int.MinValue;
        ReadOnlySpan<byte> written = default;
        int number = _frames++;
        if (VulkanBootstrap.Echo)
            Console.Error.WriteLine($"[frame] {number} sent");
        try
        {
            result = Send(input, length, out written);
        }
        catch (Exception e) when (Oracle.Rejects(e))
        {
        }
        if (VulkanBootstrap.Echo)
            Console.Error.WriteLine($"[frame] {number} {Outcome(command, result)}");

        AllocationGuard.Check(st.AllocatedBytes - allocatedBefore, length, command);

        uint known = command < (uint)BrovVulkApi.CommandCount || command >= BrovVulkGenDispatch.PostedBatchId ? command : uint.MaxValue;
        Feedback.Add(Feedback.CommandResult, known, (uint)result);
        Feedback.Add(Feedback.CommandOutput, known, Feedback.Bucket(written.Length));

        _restore |= command == BrovVulkDevice.BatchId || command == BrovVulkGenDispatch.PostedBatchId
            ? Restore.Recording | Restore.Sync
            : command < (uint)Restores.Length ? Restores[command] : Restore.None;

        _madeSinceRecycle += st.NextHostId - firstNew;
        for (uint id = firstNew; id < st.NextHostId; id++)
        {
            if (st.TypeOf(id) is string type)
                InputMade.Add((id, type));
        }
        foreach (uint id in GuestIdsIssued)
        {
            if (st.TypeOf(id) is string type)
                InputMade.Add((id, type));
        }
        GuestIdsIssued.Clear();
        return result;
    }

    internal static int SendOp(byte[] frame) => SendOp(frame, frame.Length);

    // Lavapipe reports no image limit for a headless surface, and its size calculation overflows on a huge count.
    private static void CapSwapchainImages(Span<byte> frame)
    {
        const uint Most = 64;
        const int CountOffset = 16;
        Span<byte> type = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(type, BrovVulkConstants.VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR);

        int found;
        while ((found = frame.IndexOf(type)) >= 0 && frame.Length - found >= CountOffset + 4)
        {
            frame = frame.Slice(found + CountOffset);
            if (BinaryPrimitives.ReadUInt32LittleEndian(frame) > Most)
                BinaryPrimitives.WriteUInt32LittleEndian(frame, Most);
        }
    }

    // A batch can skip a command that BrovVulk refused and still succeed.
    private static string Outcome(uint command, int result)
        => command >= (uint)BrovVulkApi.CommandCount ? "batch"
            : result is int.MinValue or BrovVulkConstants.VK_ERROR_INITIALIZATION_FAILED ? "refused" : "forwarded";

    internal static void NoteDeviceMemory(ulong bytes) => _memorySinceRecycle += bytes;

    internal static void PickKnobs(Choices pick) => ApplyKnobs(pick.Byte(), pick.U32());

    internal static uint IssueGuestId()
    {
        uint id = _nextGuestId++;
        GuestIdsIssued.Add(id);
        return id;
    }

    // Mostly a live handle of the asked type, sometimes null, another type or a dead id.
    internal static uint PickHandle(Choices pick, string type)
    {
        byte roll = pick.Byte();
        if (roll < 8)
            return 0;
        if (roll < 16)
        {
            int any = pick.Below(Made.Count + InputMade.Count);
            return any < Made.Count ? Made[any].Id : InputMade[any - Made.Count].Id;
        }
        if (roll < 24)
            return _mark + (uint)pick.Below(64);

        GenState st = _device!.GenState;
        bool firstLive = FirstOfType.TryGetValue(type, out uint first) && st.TypeOf(first) == type;
        int live = firstLive ? 1 : 0;
        foreach ((uint id, string t) in InputMade)
        {
            if (t == type && st.TypeOf(id) == type)
                live++;
        }
        if (live == 0)
            return 0;

        int chosen = pick.Below(live);
        if (firstLive && chosen-- == 0)
            return first;
        foreach ((uint id, string t) in InputMade)
        {
            if (t == type && st.TypeOf(id) == type && chosen-- == 0)
                return id;
        }
        return 0;
    }

    internal static string? PickLiveType(Choices pick)
    {
        int count = FirstOfType.Count + InputMade.Count;
        if (count == 0)
            return null;
        int at = pick.Below(count);
        string type = at >= FirstOfType.Count ? InputMade[at - FirstOfType.Count].Type : FirstOfType.Keys.ElementAt(at);
        uint id = at >= FirstOfType.Count ? InputMade[at - FirstOfType.Count].Id : FirstOfType[type];
        return _device!.GenState.TypeOf(id) == type ? type : null;
    }

    internal static (uint Id, string Type)? PickMade(Choices pick)
    {
        if (InputMade.Count == 0)
            return null;
        return InputMade[pick.Below(InputMade.Count)];
    }

    // Unframed batch commands can start at any byte. Framed commands include a length word.
    private static bool MayDestroyInstance(ReadOnlySpan<byte> body, uint instance)
    {
        for (int at = 0; at + 8 <= body.Length; at++)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(at, 4)) != DestroyInstanceId)
                continue;
            if (BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(at + 4, 4)) == instance
                || (at + 12 <= body.Length && BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(at + 8, 4)) == instance))
                return true;
        }
        return false;
    }

    // Each input must replay without earlier inputs.
    private static void Settle()
    {
        InputMade.Clear();
        GuestIdsIssued.Clear();
        _nextGuestId = BrovVulkGenDispatch.GuestIdBase;

        GenState st = _device!.GenState;
        st.Rewind(_mark);

        foreach ((uint id, string type, IntPtr ptr) in Made)
        {
            if (st.IdOf(ptr, type) != id)
            {
                Recycle(type);
                return;
            }
        }

        if (st.HasLostDevice)
        {
            Recycle();
            return;
        }

        if ((_restore & Restore.Sync) != 0)
            Bootstrap.Resync();
        if (_restore != Restore.None)
            Bootstrap.Record();
        Bootstrap.Unmap(st);
    }

    internal static IntPtr PtrOf(string type) => _device!.GenState.Lookup(HandleOf(type), type);
}

/// <summary>Decodes an ioctl input as up to 32 operations on the handles the input itself makes.</summary>
internal static class IoctlProgram
{
    private const int MaxOps = 32;
    private const int MaxBatch = 8;
    private const int MaxRawBytes = 512;
    private const int FrameHeaderBytes = 8;

    private static readonly Choices Pick = new();

    private static readonly int AllocateMemoryId = Grammar.CommandId("vkAllocateMemory");

    private static readonly int[] Shaped = Enumerable.Range(0, Grammar.CommandCount)
        .Where(id => BrovVulkWireShapes.Shapes[id] != null).ToArray();

    private static readonly int[] Creators = Shaped.Where(id => Grammar.Creates(id) != null)
        .Append(AllocateMemoryId).ToArray();

    private static readonly int[] Postable = BrovVulkGenDispatch.MayPost.Select(id => (int)id).Order().ToArray();

    private static readonly Dictionary<string, int[]> UsersOf = Shaped
        .SelectMany(id => Grammar.ShapeOf(id).Where(t => t.StartsWith("h:", StringComparison.Ordinal)).Select(t => (Type: t[2..], Id: id)))
        .GroupBy(u => u.Type).ToDictionary(g => g.Key, g => g.Select(u => u.Id).Distinct().ToArray());

    // vkDestroyX ends an X. vkFreeX ends the type of its last handle argument (memory, command buffers, sets).
    private static readonly Dictionary<string, int> DestroyOf = Shaped
        .Select(id => (Id: id, Name: BrovVulkApi.CommandNames[id], Ended: Ended(id)))
        .Where(c => c.Ended != null)
        .GroupBy(c => c.Ended!).ToDictionary(g => g.Key, g => g.First().Id);

    private static string? Ended(int id)
    {
        string name = BrovVulkApi.CommandNames[id];
        if (name.StartsWith("vkDestroy", StringComparison.Ordinal))
            return "Vk" + name["vkDestroy".Length..];
        if (!name.StartsWith("vkFree", StringComparison.Ordinal))
            return null;
        string? last = null;
        foreach (string token in Grammar.ShapeOf(id))
        {
            if (token.StartsWith("h:", StringComparison.Ordinal))
                last = token[2..];
            else if (token.StartsWith("a:h:", StringComparison.Ordinal))
                last = token[4..];
        }
        return last;
    }

    public static void Run(ReadOnlySpan<byte> data)
    {
        Choices pick = Pick;
        pick.Reset(data);
        Picker picker = new(pick, type => IoctlTarget.PickHandle(pick, type), IoctlTarget.IssueGuestId);
        IoctlTarget.PickKnobs(pick);

        int ops = 1 + pick.Below(MaxOps);
        for (int op = 0; op < ops && !pick.Exhausted; op++)
        {
            switch (pick.Below(16))
            {
                case < 9:
                {
                    int id = PickCommand(pick);
                    IoctlTarget.SendOp(IoctlTarget.Frame((uint)id, Payload(id, pick, picker)));
                    break;
                }
                case < 11:
                    SendBatch(pick, picker, BrovVulkDevice.BatchId, pick.Below(MaxBatch - 1) + 2);
                    break;
                case < 13:
                    SendBatch(pick, picker, BrovVulkGenDispatch.PostedBatchId, pick.Below(MaxBatch) + 1);
                    break;
                case 13:
                    Destroy(pick);
                    break;
                default:
                {
                    uint id = pick.Bool(50) ? (uint)PickCommand(pick) : pick.U32();
                    byte[] payload = new byte[pick.Below(MaxRawBytes)];
                    pick.Fill(payload);
                    IoctlTarget.SendOp(IoctlTarget.Frame(id, payload));
                    break;
                }
            }
        }
    }

    // Creates grow the handle pool, users of a live type chain on it, the rest keeps reach wide.
    private static int PickCommand(Choices pick)
    {
        int roll = pick.Below(100);
        if (roll < 35)
            return pick.Pick(Creators);
        if (roll < 80 && IoctlTarget.PickLiveType(pick) is string type && UsersOf.TryGetValue(type, out int[]? users))
            return pick.Pick(users);
        return pick.Pick(Shaped);
    }

    private static byte[] Payload(int id, Choices pick, Picker picker)
    {
        if (id != AllocateMemoryId)
            return Grammar.Command(id, picker.Handle, pick: picker);

        ulong size = pick.Bool(80) ? 1UL << pick.Below(21) : pick.Value(8);
        IoctlTarget.NoteDeviceMemory(Math.Min(size, 1UL << 30));
        return Bootstrap.AllocateMemoryPayload(picker.Handle("VkDevice"), size);
    }

    private static void SendBatch(Choices pick, Picker picker, uint batchId, int count)
    {
        bool posted = batchId == BrovVulkGenDispatch.PostedBatchId;
        List<(int Id, byte[] Payload)> commands = new();
        int bytes = FrameHeaderBytes + 4;
        for (int k = 0; k < count; k++)
        {
            int id = posted ? pick.Pick(Postable) : PickCommand(pick);
            byte[] payload = Payload(id, pick, picker);
            int size = (posted ? 8 : 4) + payload.Length;
            if (bytes + size > Grammar.MaxFrameBytes)
                break;
            bytes += size;
            commands.Add((id, payload));
        }

        WireWriter w = new WireWriter().U32((uint)commands.Count);
        foreach ((int id, byte[] payload) in commands)
        {
            w.U32((uint)id);
            if (posted)
                w.U32((uint)payload.Length);
            w.Raw(payload);
        }
        IoctlTarget.SendOp(IoctlTarget.Frame(batchId, w.Done()));
    }

    private static void Destroy(Choices pick)
    {
        (uint Id, string Type)? made = IoctlTarget.PickMade(pick);
        if (made == null || !DestroyOf.TryGetValue(made.Value.Type, out int id))
            return;
        (uint handle, string type) = made.Value;
        Picker ending = new(pick, t => t == type ? handle : IoctlTarget.PickHandle(pick, t), IoctlTarget.IssueGuestId);
        IoctlTarget.SendOp(IoctlTarget.Frame((uint)id, Grammar.Command(id, ending.Handle, pick: ending)));
    }
}

internal static class Bootstrap
{
    private const uint UsageAllBufferBits = 0x1FF;
    private const uint UsageColorImageBits = 0x1F;
    private const ulong MemoryBytes = 1 << 20;
    private const uint Queries = 4;

    private static byte[]? _reset, _begin, _idle;
    private static IntPtr _fence, _event, _queryPool;
    private static readonly List<(uint Memory, byte[] Unmap)> Memories = new();

    private static int Off(string path)
    {
        int at = 0;
        foreach (string member in path.Split('/'))
            at += BrovVulkLayout.MemberOffset[member];
        return at;
    }

    private static byte[] Frame(string command, Dictionary<string, ulong>? set = null, Func<string, uint>? count = null)
    {
        Func<int, byte[]>? body = null;
        if (set != null)
        {
            Dictionary<int, ulong> values = new();
            foreach ((string path, ulong value) in set)
                values[Off(path)] = value;
            body = sid => Grammar.Struct(sid, values);
        }

        int id = Grammar.CommandId(command);
        return IoctlTarget.Frame((uint)id, Grammar.Command(id, IoctlTarget.HandleOf, body, count));
    }

    private static uint Create(string type, string command, Dictionary<string, ulong>? set = null, Func<string, uint>? count = null) =>
        IoctlTarget.Create(type, command, Frame(command, set, count));

    public static void Run()
    {
        _reset = _begin = _idle = null;
        _fence = _event = _queryPool = IntPtr.Zero;
        Memories.Clear();
        if (!VulkanBootstrap.Available)
            return;

        Create("VkCommandPool", "vkCreateCommandPool", new()
        {
            ["VkCommandPoolCreateInfo.flags"] = BrovVulkConstants.VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        });
        uint commandBuffer = Create("VkCommandBuffer", "vkAllocateCommandBuffers", new()
        {
            ["VkCommandBufferAllocateInfo.commandPool"] = IoctlTarget.HandleOf("VkCommandPool"),
            ["VkCommandBufferAllocateInfo.commandBufferCount"] = 1,
        }, _ => 1);
        if (commandBuffer != 0)
        {
            _reset = Frame("vkResetCommandBuffer");
            _begin = Frame("vkBeginCommandBuffer");
            Record();
        }
        _idle = Frame("vkQueueWaitIdle");

        Create("VkFence", "vkCreateFence");
        Create("VkSemaphore", "vkCreateSemaphore");
        Create("VkEvent", "vkCreateEvent");
        Create("VkSampler", "vkCreateSampler");
        Create("VkDescriptorSetLayout", "vkCreateDescriptorSetLayout");
        Create("VkPipelineLayout", "vkCreatePipelineLayout");
        Create("VkPipelineCache", "vkCreatePipelineCache");
        Create("VkQueryPool", "vkCreateQueryPool", new() { ["VkQueryPoolCreateInfo.queryCount"] = Queries });

        Create("VkBuffer", "vkCreateBuffer", new()
        {
            ["VkBufferCreateInfo.size"] = 1 << 16,
            ["VkBufferCreateInfo.usage"] = UsageAllBufferBits,
        });
        Create("VkImage", "vkCreateImage", new()
        {
            ["VkImageCreateInfo.imageType"] = BrovVulkConstants.VK_IMAGE_TYPE_2D,
            ["VkImageCreateInfo.format"] = BrovVulkConstants.VK_FORMAT_R8G8B8A8_UNORM,
            ["VkImageCreateInfo.extent/VkExtent3D.width"] = 64,
            ["VkImageCreateInfo.extent/VkExtent3D.height"] = 64,
            ["VkImageCreateInfo.extent/VkExtent3D.depth"] = 1,
            ["VkImageCreateInfo.mipLevels"] = 1,
            ["VkImageCreateInfo.arrayLayers"] = 1,
            ["VkImageCreateInfo.samples"] = 1,
            ["VkImageCreateInfo.usage"] = UsageColorImageBits,
        });

        Bind("vkBindBufferMemory", AllocateMemory());
        Bind("vkBindImageMemory", AllocateMemory());

        Create("VkImageView", "vkCreateImageView", new()
        {
            ["VkImageViewCreateInfo.image"] = IoctlTarget.HandleOf("VkImage"),
            ["VkImageViewCreateInfo.viewType"] = BrovVulkConstants.VK_IMAGE_VIEW_TYPE_2D,
            ["VkImageViewCreateInfo.format"] = BrovVulkConstants.VK_FORMAT_R8G8B8A8_UNORM,
            ["VkImageViewCreateInfo.subresourceRange/VkImageSubresourceRange.aspectMask"] = BrovVulkConstants.VK_IMAGE_ASPECT_COLOR_BIT,
            ["VkImageViewCreateInfo.subresourceRange/VkImageSubresourceRange.levelCount"] = 1,
            ["VkImageViewCreateInfo.subresourceRange/VkImageSubresourceRange.layerCount"] = 1,
        });

        _fence = IoctlTarget.PtrOf("VkFence");
        _event = IoctlTarget.PtrOf("VkEvent");
        _queryPool = IoctlTarget.PtrOf("VkQueryPool");
    }

    // Custom wire adds the guest bounce range after the allocation info.
    public static byte[] AllocateMemoryPayload(uint device, ulong size)
    {
        int sid = Grammar.StructOf(BrovVulkConstants.VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);
        byte[] info = Grammar.Struct(sid, new Dictionary<int, ulong> { [Off("VkMemoryAllocateInfo.allocationSize")] = size });
        return new WireWriter().U32(device).U32(1).Raw(info).U64(0).U64(0).Done();
    }

    private static uint AllocateMemory()
    {
        byte[] payload = AllocateMemoryPayload(IoctlTarget.HandleOf("VkDevice"), MemoryBytes);
        uint memory = IoctlTarget.Create("VkDeviceMemory", "vkAllocateMemory",
                                         IoctlTarget.Frame((uint)Grammar.CommandId("vkAllocateMemory"), payload));
        if (memory != 0)
        {
            byte[] unmap = new WireWriter().U32(IoctlTarget.HandleOf("VkDevice")).U32(memory).Done();
            Memories.Add((memory, IoctlTarget.Frame((uint)Grammar.CommandId("vkUnmapMemory"), unmap)));
        }
        return memory;
    }

    private static void Bind(string command, uint memory)
    {
        int id = Grammar.CommandId(command);
        byte[] payload = Grammar.Command(id, t => t == "VkDeviceMemory" ? memory : IoctlTarget.HandleOf(t));
        int result = IoctlTarget.Send(IoctlTarget.Frame((uint)id, payload), out _);
        if (result < 0)
            Console.Error.WriteLine($"[ioctl] bootstrap {command} failed with {result}");
    }

    public static void Record()
    {
        if (_reset == null || _begin == null)
            return;
        IoctlTarget.Send(_reset, out _);
        IoctlTarget.Send(_begin, out _);
    }

    public static void Unmap(GenState st)
    {
        foreach ((uint memory, byte[] unmap) in Memories)
        {
            if (st.HasMapping(memory))
                IoctlTarget.Send(unmap, out _);
        }
    }

    public static void Resync()
    {
        if (_idle == null)
            return;
        // Vulkan forbids resetting a pending command buffer.
        IoctlTarget.Send(_idle, out _);
        VulkanBootstrap.ResetSync(_fence, _event, _queryPool, Queries);
    }
}

// Without these the ioctl target reaches the framing and the reader and nothing else.
internal static unsafe class VulkanBootstrap
{
    public static bool Available { get; private set; }
    public static IntPtr Instance, PhysicalDevice, Device, Queue, Surface;

    private const string VK = "libvulkan.so.1";
    [DllImport(VK)] private static extern int vkCreateInstance(void* ci, IntPtr alloc, out IntPtr instance);
    [DllImport(VK)] private static extern int vkEnumeratePhysicalDevices(IntPtr inst, ref uint count, IntPtr* pds);
    [DllImport(VK)] private static extern int vkCreateDevice(IntPtr pd, void* ci, IntPtr alloc, out IntPtr dev);
    [DllImport(VK)] private static extern void vkDestroyDevice(IntPtr dev, IntPtr alloc);
    [DllImport(VK)] private static extern int vkDeviceWaitIdle(IntPtr dev);
    [DllImport(VK)] private static extern void vkGetDeviceQueue(IntPtr dev, uint family, uint index, out IntPtr queue);
    [DllImport(VK)] private static extern int vkEnumerateInstanceVersion(out uint version);
    [DllImport(VK)] private static extern int vkEnumerateInstanceExtensionProperties(IntPtr layer, ref uint count, IntPtr props);
    [DllImport(VK)] private static extern int vkEnumerateDeviceExtensionProperties(IntPtr pd, IntPtr layer, ref uint count, IntPtr props);
    [DllImport("libc")] private static extern int setenv(string name, string value, int overwrite);

    private const string ValidationLayer = "VK_LAYER_KHRONOS_validation";
    private const int LayerPropertiesSize = 520;
    private const uint AllMessageTypes = BrovVulkConstants.VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT
                                       | BrovVulkConstants.VK_DEBUG_UTILS_MESSAGE_TYPE_VALIDATION_BIT_EXT
                                       | BrovVulkConstants.VK_DEBUG_UTILS_MESSAGE_TYPE_PERFORMANCE_BIT_EXT;

    public static bool Validating { get; private set; }

    public static bool Echo;

    public static void TryInitialise()
    {
        if (Instance != IntPtr.Zero)
            return;

        Available = false;
        try
        {
            // The loader leaves a device dispatch slot NULL unless the instance asked for the core
            // version the command was promoted in. BrovVulkGenDispatch raises it the same way.
            uint api = (1u << 22) | (1u << 12);
            if (vkEnumerateInstanceVersion(out uint loader) >= 0 && loader > api)
                api = loader;

            byte* app = stackalloc byte[48]; new Span<byte>(app, 48).Clear();
            *(uint*)(app + 44) = api;

            IntPtr instExt = Extensions(IntPtr.Zero, out uint instExtCount);

            // Returning VK_TRUE from the messenger stops invalid calls before the driver. A message the
            // layer drops past its duplicate limit never reaches the messenger, so the limit is off.
            Validating = HasLayer(ValidationLayer);
            IntPtr layerName = Marshal.StringToHGlobalAnsi(ValidationLayer);
            IntPtr* layers = stackalloc IntPtr[1];
            layers[0] = layerName;
            if (Validating)
            {
                setenv("VK_KHRONOS_VALIDATION_DEBUG_ACTION", "VK_DBG_LAYER_ACTION_IGNORE", 1);
                setenv("VK_LAYER_ENABLE_MESSAGE_LIMIT", "false", 1);
            }

            byte* ici = stackalloc byte[64]; new Span<byte>(ici, 64).Clear();
            *(int*)ici = 1;
            *(void**)(ici + 24) = app;
            *(uint*)(ici + 32) = Validating ? 1u : 0u;
            *(IntPtr**)(ici + 40) = Validating ? layers : null;
            *(uint*)(ici + 48) = instExtCount;
            *(IntPtr*)(ici + 56) = instExt;
            int created = vkCreateInstance(ici, IntPtr.Zero, out IntPtr inst);
            if (created != 0)
            {
                *(uint*)(ici + 48) = 0;
                *(IntPtr*)(ici + 56) = IntPtr.Zero;
                created = vkCreateInstance(ici, IntPtr.Zero, out inst);
            }
            if (created != 0 && Validating)
            {
                Validating = false;
                *(uint*)(ici + 32) = 0;
                *(IntPtr**)(ici + 40) = null;
                created = vkCreateInstance(ici, IntPtr.Zero, out inst);
            }
            Marshal.FreeHGlobal(layerName);
            if (created != 0)
                return;

            if (Validating)
                Validating = OpenMessenger(inst);

            uint n = 0;
            vkEnumeratePhysicalDevices(inst, ref n, null);
            if (n == 0)
                return;
            IntPtr* pds = stackalloc IntPtr[(int)n];
            vkEnumeratePhysicalDevices(inst, ref n, pds);

            Instance = inst;
            PhysicalDevice = pds[0];
        }
        catch
        {
            // No loader or no ICD. The target still covers framing and the reader.
            Available = false;
        }
    }

    private static bool HasLayer(string name)
    {
        uint n = 0;
        if (BrovVulkApi.vkEnumerateInstanceLayerProperties((IntPtr)(&n), IntPtr.Zero) < 0 || n == 0 || n > 4096)
            return false;
        IntPtr props = Marshal.AllocHGlobal((int)n * LayerPropertiesSize);
        try
        {
            if (BrovVulkApi.vkEnumerateInstanceLayerProperties((IntPtr)(&n), props) < 0)
                return false;
            for (uint k = 0; k < n; k++)
                if (Marshal.PtrToStringAnsi(props + (int)(k * LayerPropertiesSize)) == name)
                    return true;
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(props);
        }
    }

    private static bool OpenMessenger(IntPtr instance)
    {
        IntPtr proc = BrovVulkProc.OwnedProc(instance, false, "vkCreateDebugUtilsMessengerEXT");
        if (proc == IntPtr.Zero)
            return false;

        byte* ci = stackalloc byte[48]; new Span<byte>(ci, 48).Clear();
        *(uint*)ci = BrovVulkConstants.VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT;
        *(uint*)(ci + 20) = BrovVulkConstants.VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT;
        *(uint*)(ci + 24) = AllMessageTypes;
        *(IntPtr*)(ci + 32) = (IntPtr)(delegate* unmanaged[Cdecl]<uint, uint, IntPtr, IntPtr, uint>)&OnValidation;

        IntPtr messenger;
        return ((delegate* unmanaged[Cdecl]<IntPtr, void*, IntPtr, IntPtr*, int>)proc)(instance, ci, IntPtr.Zero, &messenger) == 0;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvCdecl) })]
    private static uint OnValidation(uint severity, uint types, IntPtr data, IntPtr user)
    {
        if (data == IntPtr.Zero)
            return 1;
        Feedback.Add(Feedback.ValidationMessage, *(uint*)(data + 32), 0);
        if (Echo)
            Console.Error.WriteLine("[validation] " + Marshal.PtrToStringAnsi(*(IntPtr*)(data + 40)));
        return 1;
    }

    public static void ReopenDevice(bool destroyOld)
    {
        if (Instance == IntPtr.Zero)
            return;
        if (Device != IntPtr.Zero && destroyOld)
        {
            vkDeviceWaitIdle(Device);
            vkDestroyDevice(Device, IntPtr.Zero);
        }
        Device = Queue = IntPtr.Zero;
        Available = OpenDevice();
        OpenSurface();
    }

    public static void Restart()
    {
        Instance = PhysicalDevice = Device = Queue = Surface = IntPtr.Zero;
        TryInitialise();
        ReopenDevice(false);
    }

    // Every surface-taking query dereferences the handle in the loader, so without a real one in the
    // table each of them stops at its handle lookup. VK_EXT_headless_surface needs no window system.
    private static void OpenSurface()
    {
        if (Instance == IntPtr.Zero)
            return;

        IntPtr proc = BrovVulkProc.OwnedProc(Instance, false, "vkCreateHeadlessSurfaceEXT");
        if (proc == IntPtr.Zero)
            return;

        byte* ci = stackalloc byte[24]; new Span<byte>(ci, 24).Clear();
        *(uint*)ci = BrovVulkConstants.VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT;

        // The one this replaces is left alone. vkDestroySurfaceKHR is reachable from an input, so the
        // harness cannot tell whether its own handle is still live, and the object is a few hundred
        // bytes against -rss_limit_mb.
        IntPtr surface = IntPtr.Zero;
        if (((delegate* unmanaged[Cdecl]<IntPtr, void*, IntPtr, IntPtr*, int>)proc)(Instance, ci, IntPtr.Zero, &surface) == 0)
            Surface = surface;
    }

    private static bool OpenDevice()
    {
        float prio = 1f;
        byte* q = stackalloc byte[40]; new Span<byte>(q, 40).Clear();
        *(int*)q = 2; *(uint*)(q + 24) = 1; *(void**)(q + 32) = &prio;

        // The loader aborts the process when a command from an extension the device did not enable
        // reaches a NULL driver slot.
        IntPtr devExt = Extensions(PhysicalDevice, out uint devExtCount);

        byte* hostQueryReset = stackalloc byte[24]; new Span<byte>(hostQueryReset, 24).Clear();
        *(uint*)hostQueryReset = BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_HOST_QUERY_RESET_FEATURES;
        *(uint*)(hostQueryReset + 16) = 1;

        byte* dci = stackalloc byte[72]; new Span<byte>(dci, 72).Clear();
        *(int*)dci = 3; *(void**)(dci + 8) = hostQueryReset; *(uint*)(dci + 20) = 1; *(void**)(dci + 24) = q;
        *(uint*)(dci + 48) = devExtCount;
        *(IntPtr*)(dci + 56) = devExt;
        if (vkCreateDevice(PhysicalDevice, dci, IntPtr.Zero, out IntPtr dev) != 0)
        {
            *(uint*)(dci + 48) = 0;
            *(IntPtr*)(dci + 56) = IntPtr.Zero;
            if (vkCreateDevice(PhysicalDevice, dci, IntPtr.Zero, out dev) != 0)
                return false;
        }

        Device = dev;
        vkGetDeviceQueue(dev, 0, 0, out Queue);
        return true;
    }

    private const int ExtensionPropertiesSize = 260;

    private static IntPtr Extensions(IntPtr physicalDevice, out uint count)
    {
        count = 0;
        if (Cached.TryGetValue(physicalDevice, out (IntPtr Names, uint Count) hit))
        {
            count = hit.Count;
            return hit.Names;
        }

        uint n = 0;
        if (Enumerate(physicalDevice, ref n, IntPtr.Zero) < 0 || n == 0 || n > 4096)
            return IntPtr.Zero;

        IntPtr props = Marshal.AllocHGlobal((int)n * ExtensionPropertiesSize);
        IntPtr names;
        try
        {
            if (Enumerate(physicalDevice, ref n, props) < 0)
                return IntPtr.Zero;
            names = Marshal.AllocHGlobal((int)n * IntPtr.Size);
            for (uint k = 0; k < n; k++)
                *(IntPtr*)(names + (int)(k * (uint)IntPtr.Size)) =
                    Marshal.StringToHGlobalAnsi(Marshal.PtrToStringAnsi(props + (int)(k * ExtensionPropertiesSize)));
        }
        finally
        {
            Marshal.FreeHGlobal(props);
        }

        Cached[physicalDevice] = (names, n);
        count = n;
        return names;
    }

    private static readonly Dictionary<IntPtr, (IntPtr Names, uint Count)> Cached = new();

    private static int Enumerate(IntPtr physicalDevice, ref uint count, IntPtr props) =>
        physicalDevice == IntPtr.Zero
            ? vkEnumerateInstanceExtensionProperties(IntPtr.Zero, ref count, props)
            : vkEnumerateDeviceExtensionProperties(physicalDevice, IntPtr.Zero, ref count, props);

    public static (uint Id, string Type)[] Register(GenState st)
    {
        if (!Available)
            return Array.Empty<(uint, string)>();
        uint instanceId = st.Register(Instance, "VkInstance", 0);
        uint physicalId = st.Register(PhysicalDevice, "VkPhysicalDevice", instanceId);
        uint deviceId = st.Register(Device, "VkDevice", physicalId);
        uint queueId = st.Register(Queue, "VkQueue", deviceId);
        st.SetDevicePhysical(Device, PhysicalDevice);
        uint surfaceId = st.Register(Surface, "VkSurfaceKHR", instanceId);

        return new[]
        {
            (instanceId, "VkInstance"), (physicalId, "VkPhysicalDevice"), (deviceId, "VkDevice"),
            (queueId, "VkQueue"), (surfaceId, "VkSurfaceKHR"),
        };
    }

    public static void ResetSync(IntPtr fence, IntPtr evt, IntPtr queryPool, uint queries)
    {
        if (Device == IntPtr.Zero)
            return;
        if (fence != IntPtr.Zero)
            BrovVulkApi.vkResetFences(Device, 1, (IntPtr)(&fence));
        if (evt != IntPtr.Zero)
            BrovVulkApi.vkResetEvent(Device, evt);
        if (queryPool != IntPtr.Zero)
            BrovVulkApi.vkResetQueryPool(Device, queryPool, 0, queries);
    }

    public static void SetStandIns(GenState st, int bits)
    {
        if (Available)
            st.SetDeviceStandIns(Device, bits);
    }
}
