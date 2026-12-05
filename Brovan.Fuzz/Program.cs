using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;

namespace Brovan.Fuzz;

internal delegate void FuzzBody(ReadOnlySpan<byte> data);

// Keep this table safe to load before coverage is initialized.
internal sealed record FuzzTarget(string Name, FuzzBody Run, Action? Prepare, Func<IEnumerable<byte[]>> Seeds, Func<string> Dictionary,
    Func<IEnumerable<(string Name, byte[] Data)>> Regressions);

internal static class Program
{
    private static readonly FuzzTarget[] Targets =
    {
        new("struct", StructTarget.Run, null, Corpus.Struct, Grammar.Dictionary, Regressions.None),
        new("spirv", SpirvTarget.Run, null, Corpus.Spirv, Grammar.Dictionary, Regressions.Spirv),
        new("ioctl", IoctlTarget.Run, IoctlTarget.Prepare, Corpus.Ioctl, Grammar.Dictionary, Regressions.Ioctl),
        new("binary", BinaryTarget.Run, null, BinaryTarget.Seeds, BinaryTarget.Dictionary, Regressions.None),
        new("media", MediaTarget.Run, null, MediaTarget.Seeds, MediaTarget.Dictionary, Regressions.None),
        new("shell-link", ShellLinkTarget.Run, null, ShellLinkTarget.Seeds, ShellLinkTarget.Dictionary, Regressions.None),
    };

    private static FuzzTarget Find(string name)
    {
        foreach (FuzzTarget target in Targets)
        {
            if (target.Name == name)
                return target;
        }
        throw new ArgumentException($"unknown target '{name}' ({string.Join(" | ", Targets.Select(t => t.Name))})");
    }

    internal static void Execute(FuzzTarget target, ReadOnlySpan<byte> data)
    {
        target.Run(data);
        MemoryGuard.Check();
    }

    // Unlike Environment.Exit, this does not run managed shutdown.
    [DllImport("libc", EntryPoint = "_exit")]
    private static extern void HardExit(int code);

    // Keep Brovan.dll references out of Main. Its initializer needs the coverage map.
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: Brovan.Fuzz <libfuzzer|run|seed|dict|replay|audit> ...");
            return 2;
        }

        MemoryGuard.LimitData();

        // --target_arg carries exactly one argument, so the target is part of the command word.
        if (args[0].StartsWith("libfuzzer:", StringComparison.Ordinal))
        {
            FuzzTarget target = Find(args[0]["libfuzzer:".Length..]);

            bool ready = false;
            SharpFuzz.Fuzzer.LibFuzzer.Run(d =>
            {
                if (!ready)
                {
                    Utils.DiscardErrorLog = true;
                    target.Prepare?.Invoke();
                    ready = true;
                }
                Execute(target, d);
            });

            HardExit(0);
            return 0;
        }

        switch (args[0])
        {
            case "run":
            {
                FuzzTarget target = Find(args.Length > 1 ? args[1] : "struct");
                int seconds = args.Length > 2 ? int.Parse(args[2]) : 30;
                int seed = args.Length > 3 ? int.Parse(args[3]) : Environment.TickCount;
                return SelfDrive.Run(target, seconds, seed);
            }

            case "seed":
            {
                FuzzTarget target = Find(args.Length > 1 ? args[1] : "struct");
                string dir = args.Length > 2 ? args[2] : $"corpus-{target.Name}";
                int written = Corpus.Write(target, dir);
                Console.WriteLine($"wrote {written} seeds to {dir}");
                return 0;
            }

            case "dict":
            {
                FuzzTarget target = Find(args.Length > 1 ? args[1] : "struct");
                string path = args.Length > 2 ? args[2] : $"{target.Name}.dict";
                File.WriteAllText(path, target.Dictionary());
                Console.WriteLine($"wrote dictionary to {path}");
                return 0;
            }

            case "replay":
            {
                FuzzTarget target = Find(args.Length > 1 ? args[1] : "struct");
                string path = args[2];
                string[] files = Directory.Exists(path)
                    ? Directory.GetFiles(path).Order().ToArray()
                    : new[] { path };
                return Replay(target, files.Select(f => (f, SelfDrive.ReadInput(f))));
            }

            case "regress":
            {
                FuzzTarget target = Find(args.Length > 1 ? args[1] : "struct");
                return Replay(target, target.Regressions());
            }

            case "audit":
                Audit.Report();
                return 0;

            default:
                Console.Error.WriteLine($"unknown command '{args[0]}'");
                return 2;
        }
    }

    private static int Replay(FuzzTarget target, IEnumerable<(string Name, byte[] Data)> inputs)
    {
        VulkanBootstrap.EchoValidation = true;
        target.Prepare?.Invoke();

        // Unbuffered, so the name of the input that faults survives a native crash.
        using Stream err = Console.OpenStandardError();
        int count = 0;
        foreach ((string name, byte[] data) in inputs)
        {
            err.Write(System.Text.Encoding.UTF8.GetBytes($"{name} ({data.Length} bytes)\n"));
            err.Flush();
            Execute(target, data);
            count++;
        }
        Console.WriteLine($"{count} input(s) returned without crashing");
        return 0;
    }
}

/// <summary>Inputs that once reached a bug, built here so the repository holds no input files.</summary>
internal static class Regressions
{
    private const uint Declared = 1u << 20;

    public static IEnumerable<(string, byte[])> None() => Array.Empty<(string, byte[])>();

    public static IEnumerable<(string, byte[])> Ioctl()
    {
        IoctlTarget.Init();
        uint device = IoctlTarget.HandleOf("VkDevice");
        uint physicalDevice = IoctlTarget.HandleOf("VkPhysicalDevice");

        WireWriter posted = new WireWriter().U32(4);
        uint update = (uint)Grammar.CommandId("vkUpdateDescriptorSets");
        uint pipelines = (uint)Grammar.CommandId("vkCreateGraphicsPipelines");
        for (int k = 0; k < 2; k++)
            posted.U32(update).U32(12).U32(device).U32(Declared).U32(Declared);
        for (int k = 0; k < 2; k++)
            posted.U32(pipelines).U32(16).U32(device).U32(0).U32(Declared).U32(Declared);
        yield return ("posted arrays without elements", Corpus.Frame(BrovVulkGenDispatch.PostedBatchId, 0, posted.Done()));

        WireWriter counts = new WireWriter().U32(2);
        foreach (string name in new[] { "vkGetPhysicalDeviceQueueFamilyProperties", "vkGetPhysicalDeviceQueueFamilyProperties2" })
            counts.U32((uint)Grammar.CommandId(name)).U32(physicalDevice).U32(Declared).U32(1);
        yield return ("output counts past the driver count", Corpus.Frame(BrovVulkDevice.BatchId, 0, counts.Done()));

        byte[] createPool = new WireWriter()
            .U32((uint)Grammar.CommandId("vkCreateDescriptorPool")).U32(device).U32(1)
            .U32((uint)BrovVulkConstants.VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO).U32(0)
            .U32((uint)BrovVulkConstants.VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT).U32(64).U32(0).U32(0).Done();

        WireWriter zero = new WireWriter().U32(2).Raw(createPool)
            .U32((uint)Grammar.CommandId("vkGetPhysicalDeviceQueueFamilyProperties")).U32(physicalDevice).U32(0).U32(1);
        yield return ("zero count with an array after other work", Corpus.Frame(BrovVulkDevice.BatchId, 0, zero.Done()));

        uint pool = IoctlTarget.NextId;
        uint set = BrovVulkGenDispatch.GuestIdBase;
        WireWriter freed = new WireWriter().U32(3).Raw(createPool)
            .U32((uint)Grammar.CommandId("vkAllocateDescriptorSets")).U32(device).U32(1)
            .U32((uint)BrovVulkConstants.VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO).U32(0).U32(pool).U32(1).U32(1)
            .U32(IoctlTarget.HandleOf("VkDescriptorSetLayout")).U32(1).U32(set)
            .U32((uint)Grammar.CommandId("vkFreeDescriptorSets")).U32(device).U32(pool).U32(64).U32(64);
        for (int k = 0; k < 64; k++)
            freed.U32(set);
        yield return ("one descriptor set freed many times", Corpus.Frame(BrovVulkDevice.BatchId, 0, freed.Done()));
    }

    public static IEnumerable<(string, byte[])> Spirv()
    {
        byte[] module = SpirvSeeds.DeepOutputChain(87000);
        byte[] input = new byte[2 + module.Length];
        input[1] = 0x01;
        module.CopyTo(input, 2);
        yield return ("deep output struct chain", input);

        byte[] wide = SpirvSeeds.WideAddressedStruct(16, 8);
        byte[] bounded = new byte[2 + wide.Length];
        bounded[0] = 0x02;
        bounded[1] = 0x80;
        wide.CopyTo(bounded, 2);
        yield return ("wide struct loaded through an address", bounded);
    }
}

internal static class Corpus
{
    public static int Write(FuzzTarget target, string dir)
    {
        Directory.CreateDirectory(dir);
        int n = 0;
        foreach (byte[] bytes in target.Seeds())
        {
            string name = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()[..16];
            File.WriteAllBytes(Path.Combine(dir, name), bytes);
            n++;
        }
        return n;
    }

    public static IEnumerable<byte[]> Struct()
    {
        for (int sid = 0; sid < Grammar.StructCount; sid++)
        {
            foreach ((uint len, int chain) in new[] { (0u, 0), (1u, 0), (1u, 1) })
            {
                byte[] payload;
                try { payload = Grammar.Struct(sid, len, chain); }
                catch { continue; }
                byte[] input = new byte[2 + payload.Length];
                input[0] = (byte)sid;
                input[1] = (byte)(sid >> 8);
                payload.CopyTo(input, 2);
                yield return input;
            }
        }
    }

    public static IEnumerable<byte[]> Spirv()
    {
        foreach (byte mode in new byte[] { 0x00, 0x1C, 0x01, 0x02, 0x03, 0x83 })
            foreach (byte[] module in SpirvSeeds.All())
            {
                byte[] input = new byte[2 + module.Length];
                input[1] = mode;
                module.CopyTo(input, 2);
                yield return input;
            }

        Random rng = new(2);
        foreach (byte source in new byte[] { 1, 3 })
            foreach (byte mode in new byte[] { 0x00, 0x01, 0x05, 0x0D, 0x11, 0x02, 0x03 })
            {
                byte[] input = new byte[2 + 64 + rng.Next(192)];
                rng.NextBytes(input);
                input[0] = source;
                input[1] = mode;
                yield return input;
            }
    }

    public static IEnumerable<byte[]> Ioctl()
    {
        // Seed handle IDs must match replay.
        IoctlTarget.Init();
        for (int id = 0; id < Grammar.CommandCount; id++)
        {
            if (BrovVulkWireShapes.Shapes[id] == null)
            {
                foreach ((string type, uint standIns) in FirstHandles)
                    yield return Frame((uint)id, standIns, new WireWriter().U32(IoctlTarget.HandleOf(type)).U32(0).U32(0).Done());
                continue;
            }

            yield return Frame((uint)id, 0, Grammar.Command(id, IoctlTarget.HandleOf));
            if (Grammar.ShapeOf(id).Any(t => t[0] == 'p'))
                yield return Frame((uint)id, 0, Grammar.Command(id, IoctlTarget.HandleOf, pairs: true));
        }

        for (int maker = 0; maker < Grammar.CommandCount; maker++)
        {
            string? made = Grammar.Creates(maker);
            if (made == null || Grammar.ShapeOf(maker).Any(t => t.StartsWith("o:", StringComparison.Ordinal)))
                continue;
            string madeToken = "h:" + made;
            byte[] makerPayload = Grammar.Command(maker, IoctlTarget.HandleOf);
            uint Handle(string type) => type == made ? IoctlTarget.NextId : IoctlTarget.HandleOf(type);
            for (int user = 0; user < Grammar.CommandCount; user++)
            {
                if (user == maker || !Grammar.ShapeOf(user).Contains(madeToken))
                    continue;
                yield return Frame(BrovVulkDevice.BatchId, 0, new WireWriter().U32(2)
                    .U32((uint)maker).Raw(makerPayload)
                    .U32((uint)user).Raw(Grammar.Command(user, Handle)).Done());
            }
        }

        yield return Frame(BrovVulkDevice.BatchId, 0, new WireWriter().U32(2).U32(0).U32(3).U32(1).U32(3).Done());

        foreach (uint posted in BrovVulkGenDispatch.MayPost)
        {
            byte[] payload = Grammar.Command((int)posted, IoctlTarget.HandleOf);
            yield return Frame(BrovVulkGenDispatch.PostedBatchId, 0,
                new WireWriter().U32(1).U32(posted).U32((uint)payload.Length).Raw(payload).Done());
        }

        Random rng = new(1);
        for (int k = 0; k < 64; k++)
        {
            byte[] program = new byte[64 + rng.Next(448)];
            rng.NextBytes(program);
            program[0] = 1;
            yield return program;
        }
    }

    private static readonly (string Type, uint StandIns)[] FirstHandles =
    {
        ("VkInstance", 0), ("VkPhysicalDevice", 0), ("VkDevice", 0), ("VkDevice", 0xFFFFFFFF), ("VkQueue", 0),
    };

    /// <summary>[0][knobs][standIns][id][payloadLen][payload]</summary>
    internal static byte[] Frame(uint id, uint standIns, byte[] payload)
    {
        WireWriter w = new WireWriter();
        w.Raw(stackalloc byte[] { 0, 0 });
        w.U32(standIns).U32(id).U32((uint)payload.Length).Raw(payload);
        return w.Done();
    }
}

internal static class SpirvSeeds
{
    private const uint Version10 = 0x10000;
    private const uint IdBound = 64;

    private static uint Head(uint len, int op) => (len << 16) | (uint)op;

    public static IEnumerable<byte[]> All()
    {
        yield return Words(Spirv.Magic, Version10, 0, IdBound, 0,
            Head(2, Spirv.OpCapability), Spirv.CapabilityShader,
            Head(2, Spirv.OpCapability), Spirv.CapabilityClipDistance,
            Head(4, Spirv.OpEntryPoint), Spirv.ModelVertex, 10, 0,
            Head(4, Spirv.OpDecorate), 40, Spirv.DecorationBuiltIn, Spirv.BuiltInClipDistance,
            Head(4, Spirv.OpDecorate), 41, Spirv.DecorationLocation, 7,
            Head(3, Spirv.OpTypeFloat), 50, 32,
            Head(4, Spirv.OpConstant), 50, 51, 4,
            Head(4, Spirv.OpTypeArray), 52, 50, 51,
            Head(4, Spirv.OpTypePointer), 53, Spirv.StorageOutput, 52,
            Head(4, Spirv.OpVariable), 53, 40, Spirv.StorageOutput,
            Head(5, Spirv.OpFunction), 50, 10, 0, 60);

        // Reaches SpirvClipDiscard's prologue scan.
        yield return Words(Spirv.Magic, Version10, 0, IdBound, 0,
            Head(4, Spirv.OpEntryPoint), Spirv.ModelFragment, 10, 0,
            Head(5, Spirv.OpFunction), 20, 10, 0, 21,
            Head(2, Spirv.OpLabel), 30,
            Head(4, Spirv.OpVariable), 53, 41, Spirv.StorageInput,
            Head(1, Spirv.OpReturn));

        // Reaches BuildType.
        yield return Words(Spirv.Magic, Version10, 0, IdBound, 0,
            Head(2, Spirv.OpCapability), Spirv.CapabilityShader,
            Head(4, Spirv.OpEntryPoint), Spirv.ModelVertex, 10, 0,
            Head(5, Spirv.OpMemberDecorate), 60, 0, Spirv.DecorationBuiltIn, Spirv.BuiltInPosition,
            Head(3, Spirv.OpTypeFloat), 50, 32,
            Head(4, Spirv.OpTypeVector), 61, 50, 4,
            Head(4, Spirv.OpTypeStruct), 60, 61, 61,
            Head(4, Spirv.OpTypePointer), 62, Spirv.StorageOutput, 60,
            Head(4, Spirv.OpVariable), 62, 40, Spirv.StorageOutput,
            Head(5, Spirv.OpFunction), 50, 10, 0, 60);

        // Header only.
        yield return Words(Spirv.Magic, Version10, 0, IdBound, 0);
    }

    // A vertex shader whose output is a struct nested depth times around a float.
    public static byte[] DeepOutputChain(int depth)
    {
        const uint Void = 1, Fn = 2, Float = 3, Main = 4, Label = 5, Out = 6, Ptr = 7, First = 8;
        uint last = First + (uint)depth - 1;
        List<uint> w = new(16 + 3 * depth)
        {
            Spirv.Magic, Version10, 0, last + 1, 0,
            Head(2, Spirv.OpCapability), Spirv.CapabilityShader,
            Head(3, Spirv.OpMemoryModel), 0, 1,
            Head(6, Spirv.OpEntryPoint), Spirv.ModelVertex, Main, 0x6E69616D, 0, Out,
            Head(4, Spirv.OpDecorate), Out, Spirv.DecorationLocation, 0,
            Head(2, Spirv.OpTypeVoid), Void,
            Head(3, Spirv.OpTypeFunction), Fn, Void,
            Head(3, Spirv.OpTypeFloat), Float, 32,
            Head(3, Spirv.OpTypeStruct), First, Float,
        };
        for (uint id = First + 1; id <= last; id++)
            w.AddRange(new uint[] { Head(3, Spirv.OpTypeStruct), id, id - 1 });
        w.AddRange(new uint[]
        {
            Head(4, Spirv.OpTypePointer), Ptr, Spirv.StorageOutput, last,
            Head(4, Spirv.OpVariable), Ptr, Out, Spirv.StorageOutput,
            Head(5, Spirv.OpFunction), Void, Main, 0, Fn,
            Head(2, Spirv.OpLabel), Label,
            Head(1, Spirv.OpReturn),
            Head(1, Spirv.OpFunctionEnd),
        });
        return Words(w.ToArray());
    }

    // A vertex shader that loads, through a buffer address, a struct whose every member is the level below.
    public static byte[] WideAddressedStruct(int levels, int width)
    {
        const uint Version15 = 0x10500, Glsl450 = 1, Aligned = 2;
        const uint Void = 1, Fn = 2, U32 = 3, U64 = 4, Main = 5, Label = 6, Address = 7, Pointer = 8, Loaded = 9, Value = 10, First = 11;
        uint top = First + (uint)levels - 1;
        List<uint> w = new()
        {
            Spirv.Magic, Version15, 0, top + 1, 0,
            Head(2, Spirv.OpCapability), Spirv.CapabilityShader,
            Head(2, Spirv.OpCapability), Spirv.CapabilityInt64,
            Head(2, Spirv.OpCapability), Spirv.CapabilityPhysicalStorageBufferAddresses,
            Head(3, Spirv.OpMemoryModel), Spirv.AddressingPhysicalStorageBuffer64, Glsl450,
            Head(5, Spirv.OpEntryPoint), Spirv.ModelVertex, Main, 0x6E69616D, 0,
        };
        for (uint id = First; id <= top; id++)
        {
            for (uint k = 0; k < (uint)width; k++)
                w.AddRange(new uint[] { Head(5, Spirv.OpMemberDecorate), id, k, Spirv.DecorationOffset, 0 });
        }
        w.AddRange(new uint[]
        {
            Head(2, Spirv.OpTypeVoid), Void,
            Head(3, Spirv.OpTypeFunction), Fn, Void,
            Head(4, Spirv.OpTypeInt), U32, 32, 0,
            Head(4, Spirv.OpTypeInt), U64, 64, 0,
        });
        for (uint id = First; id <= top; id++)
        {
            w.Add(Head(2 + (uint)width, Spirv.OpTypeStruct));
            w.Add(id);
            for (int k = 0; k < width; k++)
                w.Add(id == First ? U32 : id - 1);
        }
        w.AddRange(new uint[]
        {
            Head(4, Spirv.OpTypePointer), Pointer, Spirv.StoragePhysicalStorageBuffer, top,
            Head(5, Spirv.OpConstant), U64, Address, 0x1000, 0,
            Head(5, Spirv.OpFunction), Void, Main, 0, Fn,
            Head(2, Spirv.OpLabel), Label,
            Head(4, Spirv.OpConvertUToPtr), Pointer, Loaded, Address,
            Head(6, Spirv.OpLoad), top, Value, Loaded, Aligned, 16,
            Head(1, Spirv.OpReturn),
            Head(1, Spirv.OpFunctionEnd),
        });
        return Words(w.ToArray());
    }

    private static byte[] Words(params uint[] w)
    {
        byte[] b = new byte[w.Length * 4];
        Buffer.BlockCopy(w, 0, b, 0, b.Length);
        return b;
    }
}

/// <summary>Mutational driver with no coverage feedback.</summary>
internal static class SelfDrive
{
    // Stands in for libFuzzer's -timeout, which run mode has no access to.
    private const int HangSeconds = 20;
    private const int Sigabrt = 6;

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int sig);

    private const int MaxInput = 1 << 16;

    private static long _execStart;

    public static int Run(FuzzTarget fuzzTarget, int seconds, int seed)
    {
        Utils.DiscardErrorLog = true;
        fuzzTarget.Prepare?.Invoke();
        string target = fuzzTarget.Name;

        string dir = Path.Combine(Path.GetTempPath(), $"brovfuzz-{target}-{seed}");
        Corpus.Write(fuzzTarget, dir);
        List<byte[]> corpus = Directory.GetFiles(dir).Select(File.ReadAllBytes).ToList();
        if (corpus.Count == 0)
            corpus.Add(new byte[16]);

        Random rng = new(seed);
        DateTime deadline = DateTime.UtcNow.AddSeconds(seconds);
        long execs = 0;
        byte[] scratch = new byte[MaxInput];

        // Native crashes bypass managed cleanup. Keep the active input in a shared mapping.
        string inFlightPath = Path.GetFullPath($"{InFlightPrefix}{target}-{Environment.ProcessId}.bin");
        using MemoryMappedFile map = MemoryMappedFile.CreateFromFile(inFlightPath, FileMode.Create, null, 4 + MaxInput);
        using MemoryMappedViewAccessor inFlight = map.CreateViewAccessor();

        Console.WriteLine($"[{target}] seed={seed} corpus={corpus.Count} for {seconds}s, an input that kills the process stays in {inFlightPath}");
        string hangPath = StartWatchdog(target, inFlight);

        while ((execs & 0xFF) != 0 || DateTime.UtcNow < deadline)
        {
            byte[] basis = corpus[rng.Next(corpus.Count)];
            int len = Math.Min(basis.Length, scratch.Length);
            basis.AsSpan(0, len).CopyTo(scratch);
            len = Mutate(scratch, len, rng);

            inFlight.WriteArray(4, scratch, 0, len);
            inFlight.Write(0, len);
            Volatile.Write(ref _execStart, Environment.TickCount64);
            try
            {
                Program.Execute(fuzzTarget, scratch.AsSpan(0, len));
            }
            catch (Exception e)
            {
                string crash = $"crash-{target}-{Convert.ToHexString(SHA256.HashData(scratch.AsSpan(0, len)))[..16]}";
                File.WriteAllBytes(crash, scratch.AsSpan(0, len).ToArray());
                Console.Error.WriteLine($"\n[{target}] UNEXPECTED {e.GetType().Name}: {e.Message}");
                Console.Error.WriteLine($"[{target}] input saved to {crash}");
                Console.Error.WriteLine(e.StackTrace);
                return 1;
            }

            Volatile.Write(ref _execStart, 0);

            if (++execs % 200000 == 0)
                Console.WriteLine($"[{target}] {execs:N0} execs");
        }

        Console.WriteLine($"[{target}] done, {execs:N0} execs, no crash");
        File.Delete(hangPath);
        File.Delete(inFlightPath);
        return 0;
    }

    public const string InFlightPrefix = "inflight-";

    public static byte[] ReadInput(string path)
    {
        byte[] data = File.ReadAllBytes(path);
        if (!Path.GetFileName(path).StartsWith(InFlightPrefix, StringComparison.Ordinal) || data.Length < 4)
            return data;
        int len = Math.Clamp(BitConverter.ToInt32(data, 0), 0, data.Length - 4);
        return data.AsSpan(4, len).ToArray();
    }

    // Preallocate because a loop without safepoints can block GC and the watchdog.
    private static string StartWatchdog(string target, MemoryMappedViewAccessor inFlight)
    {
        string path = Path.GetFullPath($"hang-{target}-{Environment.ProcessId}.bin");
        FileStream file = new(path, FileMode.Create, FileAccess.Write, FileShare.Read, 1);
        Stream err = Console.OpenStandardError();
        byte[] notice = Encoding.UTF8.GetBytes(
            $"\n[{target}] HANG: one input ran for over {HangSeconds}s, saved to {path}\n");
        int self = Environment.ProcessId;
        kill(self, 0);
        byte[] input = new byte[MaxInput];

        Thread t = new(() =>
        {
            while (true)
            {
                Thread.Sleep(1000);
                long started = Volatile.Read(ref _execStart);
                if (started == 0 || Environment.TickCount64 - started < HangSeconds * 1000L)
                    continue;

                int len = Math.Clamp(inFlight.ReadInt32(0), 0, MaxInput);
                inFlight.ReadArray(4, input, 0, len);
                file.Write(input, 0, len);
                file.Flush();
                err.Write(notice, 0, notice.Length);
                err.Flush();
                kill(self, Sigabrt);
            }
        })
        { IsBackground = true, Name = "watchdog" };
        t.Start();
        return path;
    }

    private static int Mutate(byte[] buf, int len, Random rng)
    {
        int rounds = 1 + rng.Next(6);
        for (int i = 0; i < rounds && len > 0; i++)
        {
            switch (rng.Next(6))
            {
                case 0: buf[rng.Next(len)] = (byte)rng.Next(256); break;
                case 1: buf[rng.Next(len)] ^= (byte)(1 << rng.Next(8)); break;
                case 2:
                {
                    // Counts and lengths are what the format gates on.
                    int at = rng.Next(Math.Max(1, len - 4));
                    uint v = rng.Next(2) == 0 ? Choices.BoundaryU32[rng.Next(Choices.BoundaryU32.Length)] : (uint)rng.Next();
                    if (at + 4 <= len) BitConverter.TryWriteBytes(buf.AsSpan(at, 4), v);
                    break;
                }
                case 3: if (len > 8) len -= rng.Next(1, Math.Min(8, len)); break;
                case 4:
                    if (len + 4 < buf.Length) { buf.AsSpan(len, 4).Clear(); len += 4; }
                    break;
                default:
                {
                    int a = rng.Next(len), b = rng.Next(len);
                    (buf[a], buf[b]) = (buf[b], buf[a]);
                    break;
                }
            }
        }
        return len;
    }
}

// An allocation over the floor that is also out of proportion to the input behind it is a finding.
internal static class AllocationGuard
{
    private const long FloorBytes = 16L << 20;
    private const long BytesPerInputByte = 4096;

    public static void Check(long allocated, int inputBytes, uint command)
    {
        if (allocated > FloorBytes && allocated > inputBytes * BytesPerInputByte)
            Oracle.Fail($"command {command} allocated {allocated} bytes for a {inputBytes} byte input");
    }
}

// libfuzzer-dotnet runs the target in a child of the driver, so -rss_limit_mb and -malloc_limit_mb
// watch the driver and never see this process.
internal static class MemoryGuard
{
    private const long LimitBytes = 1536L << 20;
    private const int Every = 4096;

    private static int _calls;

    public static void Check()
    {
        if ((++_calls & (Every - 1)) != 0)
            return;

        long resident = Environment.WorkingSet;
        if (resident <= LimitBytes)
            return;

        Oracle.Fail($"resident set {resident >> 20} MB is over the {LimitBytes >> 20} MB cap");
    }

    private const ulong DataLimitBytes = 2048UL << 20;
    private const int RlimitData = 2;

    private struct RLimit
    {
        public ulong Current;
        public ulong Maximum;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getrlimit(int resource, out RLimit limit);

    [DllImport("libc", SetLastError = true)]
    private static extern int setrlimit(int resource, ref RLimit limit);

    public static void LimitData()
    {
        if (getrlimit(RlimitData, out RLimit limit) != 0 || limit.Current <= DataLimitBytes)
            return;
        limit.Current = Math.Min(DataLimitBytes, limit.Maximum);
        setrlimit(RlimitData, ref limit);
    }
}

internal static class Audit
{
    public static void Report()
    {
        Console.WriteLine($"structs: {Grammar.StructCount}   commands: {Grammar.CommandCount}");
        Console.WriteLine();
        Console.WriteLine("Optional arrays - RebuildAt permits a non-zero count with a NULL pointer here.");
        Console.WriteLine("Any consumer that loops to the count without a null check crashes on these:");
        Console.WriteLine();

        int total = 0;
        for (int sid = 0; sid < Grammar.StructCount; sid++)
        {
            foreach (BvkM m in BrovVulkStructMeta.Members[sid])
            {
                bool isArray = m.Kind is BvkMK.StructArray or BvkMK.HandleArray or BvkMK.ScalarArray
                                      or BvkMK.StringArray or BvkMK.BlobPtr;
                if (isArray && m.Optional && m.LenOffset >= 0)
                {
                    Console.WriteLine($"  sid {sid,4}  offset {m.Offset,4}  {m.Kind,-12} count at +{m.LenOffset}");
                    total++;
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{total} optional array members across {Grammar.StructCount} structs.");
    }
}
