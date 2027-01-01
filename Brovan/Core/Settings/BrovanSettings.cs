using Brovan.Core.Emulation;

namespace Brovan.Core.Settings
{
    public enum SettingCategory
    {
        Backend,
        Network,
        Graphics,
        Input,
        Platform,
        Diagnostics,
    }

    public enum SettingScope
    {
        Program,
        Global,
    }

    public enum SettingApplies
    {
        Boot,
        Live,
    }

    [Flags]
    public enum SettingPlatforms
    {
        Windows = 1,
        Linux = 2,
        Android = 4,
        Desktop = Windows | Linux,
        All = Windows | Linux | Android,
    }

    public enum UpscaleFilter
    {
        Auto,
        Edge,
        Bilinear,
        Fsr,
    }

    public enum Direct3DRuntime
    {
        Auto,
        Dxvk,
        Windows,
    }

    public enum Direct3D12Use
    {
        Auto,
        On,
        Off,
    }

    [AttributeUsage(AttributeTargets.Property)]
    public sealed class SettingAttribute : Attribute
    {
        public SettingAttribute(string Key, SettingCategory Category)
        {
            this.Key = Key;
            this.Category = Category;
        }

        public string Key { get; }

        public SettingCategory Category { get; }

        public SettingScope Scope { get; set; } = SettingScope.Program;

        public SettingApplies Applies { get; set; } = SettingApplies.Boot;

        public SettingPlatforms Platforms { get; set; } = SettingPlatforms.All;

        public string Help { get; set; } = string.Empty;

        // Long command line alias, with the leading dashes.
        public string Cli { get; set; } = string.Empty;

        public string CliShort { get; set; } = string.Empty;

        // Alias that sets a boolean to the opposite of Cli.
        public string CliNegated { get; set; } = string.Empty;

        // Key that takes the value when a boolean alias is written with one, as in --jit-cache=DIR.
        public string CliValueSets { get; set; } = string.Empty;

        public bool Repeatable { get; set; }

        public double Min { get; set; } = double.NaN;

        public double Max { get; set; } = double.NaN;
    }

    public sealed class SettingDescriptor
    {
        public string Key = string.Empty;
        public string Cli = string.Empty;
        public string CliShort = string.Empty;
        public string CliNegated = string.Empty;
        public string CliValueSets = string.Empty;
        public string Help = string.Empty;
        public string DefaultText = string.Empty;
        public string DefaultJson = "null";
        public string[] AllowedValues = Array.Empty<string>();
        public string Type = "string";
        public SettingCategory Category;
        public SettingScope Scope;
        public SettingApplies Applies;
        public SettingPlatforms Platforms;
        public bool IsBoolean;
        public bool Repeatable;
        public double Min = double.NaN;
        public double Max = double.NaN;
    }

    // The parser, the help, the file reader and the launcher schema are generated from these properties.
    public sealed partial class BrovanSettings
    {
        [Setting("backend.kind", SettingCategory.Backend, Cli = "--backend",
            Help = "Hypervisor runs programs at near native speed. Unicorn works in software on any computer. FEX translates x86 code on an Arm host.")]
        public EmulationBackendKind Backend { get; set; } = EmulationBackendKind.Unicorn;

        [Setting("backend.contain", SettingCategory.Backend, CliNegated = "--no-contain",
            Help = "Keep a FEX program inside its own memory. Off is faster, and the program can then reach all of Brovan's memory.")]
        public bool Contain { get; set; } = true;

        [Setting("backend.x87", SettingCategory.Backend, Cli = "--x87",
            Help = "How FEX computes x87 floating point. Reduced uses 64-bit doubles, which is much faster but loses the 80-bit exponent range and the low bits of 64-bit integer loads, so a few programs give wrong results. Full keeps the 80-bit format. Automatic is reduced for Windows programs and full for Linux programs.")]
        public X87Precision X87 { get; set; }

        [Setting("backend.smp", SettingCategory.Backend, CliNegated = "--no-smp",
            Help = "Run several guest threads at the same time.")]
        public bool Smp { get; set; } = true;

        [Setting("backend.guest-kernel", SettingCategory.Backend, CliNegated = "--no-guest-kernel",
            Help = "Handle some system calls inside the virtual machine instead of the host, which is faster.")]
        public bool GuestKernel { get; set; } = true;

        [Setting("backend.cores", SettingCategory.Backend, Cli = "--cores", Min = 0, Max = 4096,
            Help = "How many guest threads run at once. Automatic uses all but one of this computer's processors, or one with Unicorn on a host or for a guest that is not x86, and one with FEX.")]
        public int Cores { get; set; }

        [Setting("backend.hooks", SettingCategory.Backend, CliNegated = "--no-hooks",
            Help = "Per-instruction hooks for tracing and debugging. Programs run faster with them off.")]
        public bool Hooks { get; set; } = true;

        [Setting("backend.quick", SettingCategory.Backend, Cli = "--quick", CliShort = "-q",
            Help = "Quick mode, which uses less memory on large binaries. Always on for this build.")]
        public bool Quick { get; set; } = true;

        [Setting("jit.cache", SettingCategory.Backend, Cli = "--jit-cache", CliNegated = "--no-jit-cache",
            CliValueSets = "jit.cache-dir",
            Help = "Keep the code Unicorn translates on disk, so later launches start faster.")]
        public bool JitCache { get; set; } = true;

        [Setting("jit.cache-dir", SettingCategory.Backend, Scope = SettingScope.Global,
            Help = "Where translated code is saved. By default, next to Brovan.")]
        public string JitCacheDirectory { get; set; } = string.Empty;

        [Setting("jit.stats", SettingCategory.Diagnostics, Cli = "--jit-cache-stats",
            Help = "Add a summary of the translated code to the output when the program exits.")]
        public bool JitCacheStats { get; set; }

        [Setting("graphics.relax-vulkan", SettingCategory.Graphics,
            Help = "Report core Vulkan features the GPU lacks as supported. Some games start only with this, but may draw wrongly.")]
        public bool RelaxVulkan { get; set; }

        [Setting("graphics.pipeline-cache", SettingCategory.Graphics, Cli = "--pipeline-cache", CliNegated = "--no-pipeline-cache",
            Help = "Keep the GPU pipelines a program compiles on disk, so its later launches do not compile them again.")]
        public bool PipelineCache { get; set; } = true;

        [Setting("graphics.background-compile", SettingCategory.Graphics, Cli = "--background-compile", CliNegated = "--no-background-compile",
            Help = "Compile new GPU pipelines in the background instead of making the program wait. What they draw appears a few frames later.")]
        public bool BackgroundCompile { get; set; } = true;

        [Setting("graphics.d3d", SettingCategory.Graphics,
            Help = "Where Direct3D 8 to 11 comes from when DXVK is installed. Auto picks per program: Windows for programs that use Direct2D or DirectComposition, DXVK otherwise. Windows draws Direct3D in software.")]
        public Direct3DRuntime Direct3D { get; set; }

        [Setting("graphics.d3d12", SettingCategory.Graphics,
            Help = "Whether the program gets Direct3D 12 when VKD3D is installed. Auto turns it on for a program that asked for it twice and ended without showing anything.")]
        public Direct3D12Use Direct3D12 { get; set; }

        [Setting("graphics.render-scale", SettingCategory.Graphics, Cli = "--render-scale", Min = 0.25, Max = 1.0,
            Platforms = SettingPlatforms.Android,
            Help = "Fraction of the window the guest renders at. Below 1 every render target the program sizes from the surface gets smaller and the display scales the result back up.")]
        public float RenderScale { get; set; } = 1f;

        [Setting("graphics.upscaler", SettingCategory.Graphics, Cli = "--upscaler", Platforms = SettingPlatforms.Android,
            Help = "Vulkan filter below native resolution. Auto leaves the scaling to the display. FSR 1 enlarges and sharpens from 50% scale up, with bilinear below 50%.")]
        public UpscaleFilter Upscaler { get; set; }

        [Setting("graphics.show-fps", SettingCategory.Graphics, Cli = "--show-fps",
            Platforms = SettingPlatforms.Desktop,
            Help = "Show the frame rate, the frame time and a graph of recent frames in the top left corner of a game's window.")]
        public bool ShowFps { get; set; }

        [Setting("platform.low-memory", SettingCategory.Platform, Cli = "--low-memory",
            Help = "Use less memory at some cost in speed. Higher levels save more.")]
        public MemoryProfile LowMemory { get; set; }

        [Setting("platform.frame-hint", SettingCategory.Platform,
            Platforms = SettingPlatforms.Android,
            Help = "Tell Android how much work each frame of a game takes, so that it runs the processor as fast as the game needs. Off leaves the speed to Android alone.")]
        public bool FrameHint { get; set; } = true;

        [Setting("net.mode", SettingCategory.Network, Cli = "--net",
            Help = "What the program can reach over the network.")]
        public NetworkAccessMode NetworkMode { get; set; } = NetworkAccessMode.Loopback;

        [Setting("net.allow", SettingCategory.Network, Cli = "--net-allow", Repeatable = true,
            Help = "Extra addresses the program may reach.")]
        public string[] NetworkAllow { get; set; } = Array.Empty<string>();

        [Setting("log.silent", SettingCategory.Diagnostics, Cli = "--silent", CliShort = "-s",
            Help = "Hide Brovan's own messages in the output. Turn this off when reporting a problem.")]
        public bool Silent { get; set; }
    }
}
