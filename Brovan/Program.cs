using static Brovan.Core.Helpers.Utils;
using System.Runtime.InteropServices;
using System.Text;
using System.Net;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using Brovan.Core.Settings;
using Brovan.Core;
using Brovan.Stores;
using static Brovan.GeneralHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan
{
    internal class Program
    {
        /// <summary>
        /// Determines whether to be a registry dump worker or not.
        /// </summary>
        /// <param name="args">args to resolve.</param>
        /// <returns>returns true if we are supposed to dump the registry. otherwise false.</returns>
        private static bool IsRegistryDumpWorker(string[] args)
        {
            if (!IsWindows)
                return false;

            foreach (string arg in args)
            {
                if (arg == "--dump-reg")
                    return true;
            }
            return false;
        }

        private static string GetRegistryDumpDirFromArgs(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--regdir" && i + 1 < args.Length)
                    return args[i + 1];
            }
            return "Reg";
        }

        public static bool DumpRegAsAdmin(string RegDir)
        {
            if (IsAdmin())
            {
                bool Ok = DumpReg(RegDir);
                if (Ok)
                    PrintHighlight("[*] Dumped registry hives successfully.");
                else
                    PrintHighlight("[-] Registry dump failed.");

                VerifyRegDump(RegDir, false);
                return Ok;
            }

            PrintHighlight("[*] Registry dump requires administrator privileges. Requesting UAC elevation...");

            string Args = $"--dump-reg --regdir \"{RegDir}\"";

            bool Started = RunAdminWait(Args, out int ExitCode);
            if (!Started)
            {
                PrintHighlight("[-] Elevation denied or failed.");
                return false;
            }

            if (ExitCode != 0)
                PrintHighlight($"[-] Elevated registry dump process returned ExitCode: {ExitCode}");
            else
                PrintHighlight("[*] Elevated registry dump process completed.");

            return VerifyRegDump(RegDir, false);
        }

        static void ShowHelp()
        {
            Console.WriteLine("Brovan - User-mode binary emulator");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  Brovan [options] <path-to-binary> [program arguments...]");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  -q, --quick       Run in quick mode (recommended for large binaries and smaller memory usage, always on for this build)");
            Console.WriteLine("  -h, --help        Show this help");
            Console.WriteLine("  --list-installed <base>         Print the Windows guest's installed-program catalog as JSON.");
            Console.WriteLine("  --installed-fingerprint <base>  Print the catalog fingerprint as JSON.");
            Console.WriteLine("  --direct3d-state  Print what Direct3D 12 programs get on this computer's graphics card as JSON.");
            Console.WriteLine("  --stores          Serve the launcher's Steam and Epic requests, one JSON object per line.");
            Console.WriteLine("  -s, --silent      Run the emulator in silent mode, which only shows std output coming from the emulated program.");
            Console.WriteLine("  -c, --command     Execute commands directly, seperated by ';'.");
            Console.WriteLine("  --net=<mode>      Set host networking policy: none, loopback (default), full");
            Console.WriteLine("  --net-allow=<ip>  Allow a specific IPv4 or IPv6 address in addition to the selected policy.");
            Console.WriteLine("  --no-hooks        Run the emulator with no hooks. useful when you want maximum performance and want to see some program output.");
            Console.WriteLine("  --backend=<name>  Choose the emulation backend: unicorn (default), kvm (Linux), whp (Windows Hypervisor Platform), or fex (aarch64 Linux and Android).");
            Console.WriteLine("  --no-contain      Let a FEX program reach memory outside its own. Faster, and the program can then read and write all of Brovan's memory.");
            Console.WriteLine("  --x87=<mode>      x87 floating point on FEX: automatic (default, reduced for Windows programs), reduced or full.");
            Console.WriteLine("  --cores=<n>       Guest threads run at once. Defaults to the host's logical processors minus one, except Unicorn on a non-x86 host or with a non-x86 guest, and FEX, which run one unless it is given.");
            Console.WriteLine("  --no-smp          Run guest threads one at a time, through the cooperative scheduler.");
            Console.WriteLine("  --no-guest-kernel Send every system call to the host, even those a hypervisor backend can serve inside the guest.");
            Console.WriteLine("  --cwd <dir>       Directory the emulated program starts in. Defaults to the directory of the binary.");
            Console.WriteLine("  --program-root <dir>");
            Console.WriteLine("                    Folder that holds all files of the program, when the binary is in a subfolder. On Linux");
            Console.WriteLine("                    the program sees only the directory of the binary without it.");
            Console.WriteLine("  --jit-cache[=<dir>]");
            Console.WriteLine("                    Directory for the persisted Unicorn JIT code cache, which lets a");
            Console.WriteLine("                    program skip re-translating itself on every launch. Defaults to");
            Console.WriteLine("                    .jitcache next to Brovan, and is enabled by default.");
            Console.WriteLine("  --no-jit-cache    Do not reuse or write a persisted JIT code cache.");
            Console.WriteLine("  --no-pipeline-cache");
            Console.WriteLine("                    Do not reuse or write the GPU pipelines a program compiled in earlier launches.");
            Console.WriteLine("  --no-background-compile");
            Console.WriteLine("                    Make the program wait for each new GPU pipeline instead of drawing it later.");
            Console.WriteLine("  --jit-cache-stats Print code cache statistics when the emulated program exits.");
            Console.WriteLine("  --low-memory=<level>");
            Console.WriteLine("                    How hard to save memory: off (default), minimal, medium, high, aggressive.");
            Console.WriteLine("                    Each step shrinks the code cache, the pools and the retained buffers, and");
            Console.WriteLine("                    tells the program the machine has less memory. Costs throughput.");
            Console.WriteLine("  --render-scale <f>");
            Console.WriteLine("                    Fraction of the window the program renders at, from 0.25 to 1. Below 1 its");
            Console.WriteLine("                    render targets get smaller and the display scales the result back up. Android only.");
            Console.WriteLine("  --upscaler <name> auto, edge, bilinear or fsr (AMD FSR 1). Used below native render scale.");
            Console.WriteLine("                    FSR uses bilinear below 0.5. Auto leaves the scaling to the display. Android only.");
            Console.WriteLine("  --show-fps        Show the frame rate, the frame time and a graph of recent frames in the top left");
            Console.WriteLine("                    corner of the window the program presents to.");
            Console.WriteLine("  --set graphics.d3d=<auto|dxvk|windows>");
            Console.WriteLine("                    Where Direct3D 8 to 11 comes from when DXVK is installed. Auto picks per program:");
            Console.WriteLine("                    Windows for programs that use Direct2D or DirectComposition, DXVK otherwise.");
            Console.WriteLine("  --set graphics.d3d12=<auto|on|off>");
            Console.WriteLine("                    Whether the program gets Direct3D 12 when VKD3D is installed. Auto turns it on");
            Console.WriteLine("                    for a program that asked for it twice and ended without showing anything.");
            Console.WriteLine("  --install-windows Extract the system libraries, registry hives and the other C:\\Windows files");
            Console.WriteLine("                    Brovan needs from the Windows installation media given by --windows-iso, then");
            Console.WriteLine("                    the Visual C++ runtimes, then exit.");
            Console.WriteLine("  --install-runtimes");
            Console.WriteLine("                    Download only the Visual C++ runtimes into WindowsLibs, then exit. Useful when");
            Console.WriteLine("                    the Windows system files are already in place.");
            Console.WriteLine("  --install-dxvk[=<tag>]");
            Console.WriteLine("                    Download a DXVK release from GitHub into the emulated System32 and SysWOW64,");
            Console.WriteLine("                    then exit. Direct3D 8 to 11 programs are translated to Vulkan through it.");
            Console.WriteLine("                    Defaults to the newest release; pass a release tag such as v2.7.1 to pin one.");
            Console.WriteLine("  --install-graphics=<dxvk|vkd3d>[@<tag>]");
            Console.WriteLine("                    The same for DXVK or for VKD3D, which translates Direct3D 12 and needs DXVK.");
            Console.WriteLine("  --windows-iso <p> Use a local ISO/WIM/ESD or a direct URL instead of asking Microsoft for a link.");
            Console.WriteLine("  --windows-image <n>");
            Console.WriteLine("                    Edition index inside the installation image. Defaults to 1.");
            Console.WriteLine("  --guest-cmdline <s>");
            Console.WriteLine("                    Command line for the emulated program, excluding argv[0], used instead of");
            Console.WriteLine("                    trailing arguments. Both options also accept \"base64:<value>\" so that");
            Console.WriteLine("                    quotes and spaces survive intact.");
            Console.WriteLine();
            Console.WriteLine("Notes:");
            Console.WriteLine("  All Brovan flags must be passed before the program path.");
            Console.WriteLine("  Everything after the program path is passed to the emulated program as-is as arguments.");
            Console.WriteLine();
            Console.WriteLine("Examples:");
            Console.WriteLine("  Brovan sample.exe");
            Console.WriteLine("  Brovan --quick sample.exe");
            Console.WriteLine("  Brovan --quick -c \"debug;start\" sample.exe");
            Console.WriteLine("  Brovan sample.exe --help");
        }

        private static string BuildRawProgramArguments(string[] ProgramArguments)
        {
            if (ProgramArguments.Length == 0)
                return null;

            StringBuilder Builder = new StringBuilder();
            for (int i = 0; i < ProgramArguments.Length; i++)
            {
                if (i != 0)
                    Builder.Append(' ');

                Builder.Append(GeneralHelper.QuoteCommandLineArg(ProgramArguments[i]));
            }

            return Builder.ToString();
        }

        private const string Base64ArgumentPrefix = "base64:";

        private static string DecodeArgumentValue(string Value)
        {
            if (string.IsNullOrEmpty(Value) || !Value.StartsWith(Base64ArgumentPrefix, StringComparison.Ordinal))
                return Value;

            try
            {
                return Encoding.UTF8.GetString(Convert.FromBase64String(Value.Substring(Base64ArgumentPrefix.Length)));
            }
            catch (FormatException)
            {
                PrintHighlight("[-] Invalid base64 argument value.", true);
                return null;
            }
        }

        internal static string[] SplitCommandLine(string CommandLine)
        {
            List<string> Arguments = new List<string>();
            if (string.IsNullOrWhiteSpace(CommandLine))
                return Arguments.ToArray();

            StringBuilder Current = new StringBuilder();
            bool Quoted = false;
            bool HasArgument = false;
            int Backslashes = 0;

            void Flush(bool BeforeQuote, out bool EscapedQuote)
            {
                EscapedQuote = false;
                if (BeforeQuote)
                {
                    Current.Append('\\', Backslashes / 2);
                    EscapedQuote = (Backslashes % 2) != 0;
                }
                else
                {
                    Current.Append('\\', Backslashes);
                }

                Backslashes = 0;
            }

            foreach (char Character in CommandLine)
            {
                if (Character == '\\')
                {
                    Backslashes++;
                    HasArgument = true;
                    continue;
                }

                if (Character == '"')
                {
                    Flush(true, out bool EscapedQuote);
                    if (EscapedQuote)
                        Current.Append('"');
                    else
                        Quoted = !Quoted;

                    HasArgument = true;
                    continue;
                }

                Flush(false, out _);

                if (!Quoted && (Character == ' ' || Character == '\t'))
                {
                    if (HasArgument)
                    {
                        Arguments.Add(Current.ToString());
                        Current.Clear();
                        HasArgument = false;
                    }

                    continue;
                }

                Current.Append(Character);
                HasArgument = true;
            }

            Flush(false, out _);
            if (HasArgument)
                Arguments.Add(Current.ToString());

            return Arguments.ToArray();
        }

        private static bool TryInstallWindowsSystemFiles(string[] args)
        {
            bool Requested = false;
            bool RuntimesOnly = false;
            RuntimeSet GraphicsSet = null;
            string GraphicsVersion = null;
            WindowsSetupOptions Options = new WindowsSetupOptions();

            for (int i = 0; i < args.Length; i++)
            {
                string Arg = args[i];

                if (Arg == "--install-windows")
                    Requested = true;
                else if (Arg == "--install-runtimes")
                    RuntimesOnly = true;
                else if (Arg == "--install-dxvk")
                    GraphicsSet = RuntimeSet.Dxvk;
                else if (Arg.StartsWith("--install-dxvk=", StringComparison.Ordinal))
                    (GraphicsSet, GraphicsVersion) = (RuntimeSet.Dxvk, Arg.Substring("--install-dxvk=".Length));
                else if (Arg.StartsWith("--install-graphics=", StringComparison.Ordinal))
                {
                    string[] Named = Arg.Substring("--install-graphics=".Length).Split('@', 2);
                    GraphicsSet = RuntimeSet.Named(Named[0]);
                    GraphicsVersion = Named.Length > 1 ? Named[1] : null;
                    if (GraphicsSet == null)
                    {
                        Console.Error.WriteLine($"[-] There is no graphics runtime named {Named[0]}. Use dxvk or vkd3d.");
                        Environment.Exit(1);
                    }
                }
                else if (Arg == "--windows-iso" && i + 1 < args.Length)
                    Options.Media = args[++i];
                else if (Arg.StartsWith("--windows-iso=", StringComparison.Ordinal))
                    Options.Media = Arg.Substring("--windows-iso=".Length);
                else if (Arg == "--windows-image" && i + 1 < args.Length)
                    int.TryParse(args[++i], out Options.ImageIndex);
                else if (Arg.StartsWith("--windows-image=", StringComparison.Ordinal))
                    int.TryParse(Arg.Substring("--windows-image=".Length), out Options.ImageIndex);
            }

            if (!Requested && !RuntimesOnly && GraphicsSet == null)
                return false;

            DiagnosticLog.BeginTool("install");

            bool Installed = true;

            if (Requested)
                Installed = WindowsSetup.Install(AppContext.BaseDirectory, Options, Message => PrintHighlight(Message));
            else if (RuntimesOnly)
                Installed = WindowsSetup.InstallRuntimes(AppContext.BaseDirectory, Message => PrintHighlight(Message));

            if (GraphicsSet != null && Installed)
                Installed = RuntimeSetImporter.Import(AppContext.BaseDirectory, GraphicsSet, GraphicsVersion, Message => PrintHighlight(Message));

            Environment.Exit(Installed ? 0 : 1);
            return true;
        }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            if (args.Length == 0)
            {
                ShowHelp();
                return;
            }

            // A schema query must not create the config file or print anything before the JSON.
            if (Array.IndexOf(args, "--settings-schema") >= 0)
            {
                Console.Out.Write(SettingsStore.SchemaJson());
                return;
            }

            if (args[0] == "--version")
            {
                Console.Out.WriteLine(DiagnosticLog.BuildDisplay);
                return;
            }

            if (args[0] == "--stores")
            {
                DiagnosticLog.BeginTool(args[0]);
                StoreServer.RunOnConsole();
                return;
            }

            if (args[0] == "--direct3d-state")
            {
                DiagnosticLog.BeginTool(args[0]);
                NativeLibraryResolver.Register();
                Console.Out.Write(Direct3D12Support.StateJson());
                return;
            }

            if (args[0] is "--list-runs" or "--export-report")
            {
                DiagnosticLog.BeginTool(args[0]);
                if (args[0] == "--list-runs")
                {
                    Console.Out.Write(DiagnosticLog.ListRunsJson(AppContext.BaseDirectory, args.Length > 1 ? args[1] : null));
                    return;
                }

                if (args.Length < 3 || args.Length > 4)
                {
                    Console.Error.WriteLine("Usage: Brovan --export-report <session> <zip> [device facts file]");
                    Environment.ExitCode = 2;
                    return;
                }

                string Facts = args.Length == 4 && File.Exists(args[3]) ? File.ReadAllText(args[3]) : null;
                if (!DiagnosticLog.TryExportReport(AppContext.BaseDirectory, args[1], args[2], Facts, out string Problem))
                {
                    Console.Error.WriteLine(Problem);
                    Environment.ExitCode = 1;
                }

                return;
            }

            if (args[0] is "--list-installed" or "--installed-fingerprint")
            {
                DiagnosticLog.BeginTool(args[0]);
                if (args.Length != 2 || string.IsNullOrWhiteSpace(args[1]))
                {
                    Console.Error.WriteLine($"Usage: Brovan {args[0]} <base>");
                    Environment.ExitCode = 2;
                    return;
                }

                try
                {
                    Console.Out.Write(args[0] == "--list-installed" ? InstalledPrograms.CatalogJson(args[1])
                        : InstalledPrograms.FingerprintJson(args[1]));
                }
                catch (Exception Error) when (InstalledProgramsFingerprint.IsFileError(Error))
                {
                    Console.Error.WriteLine(Error.Message);
                    Environment.ExitCode = 1;
                }
                finally
                {
                    FlushLog();
                }
                return;
            }

            List<string> RemainingArgs = new List<string>();
            List<string> SettingProblems = new List<string>();
            SettingsLayer CommandLineSettings = SettingsCommandLine.Parse(args, RemainingArgs, SettingProblems);
            SettingsStore.EnsureConfigFile(SettingsStore.ConfigPath());
            BrovanSettings Settings = SettingsStore.Resolve(new[]
            {
                SettingsStore.LoadFile(SettingsStore.ConfigPath()),
                SettingsStore.LoadEnvironment(),
                CommandLineSettings,
            }, SettingProblems);

            SilentMode = Settings.Silent;

            if (SettingProblems.Count != 0)
            {
                foreach (string Problem in SettingProblems)
                    PrintFatal($"[-] {Problem}");

                return;
            }

            if (TryInstallWindowsSystemFiles(args))
                return;

            if (Settings.Backend == EmulationBackendKind.Whp && !IsWindows)
            {
                PrintFatal("[-] backend.kind: whp runs only on Windows");
                return;
            }

            if (Settings.Backend == EmulationBackendKind.Kvm && !IsLinux)
            {
                PrintFatal("[-] backend.kind: kvm runs only on Linux");
                return;
            }

            if (Settings.Backend == EmulationBackendKind.Fex && !Fex.HostRunsFex)
            {
                PrintFatal("[-] backend.kind: fex runs only on an aarch64 Linux or Android host");
                return;
            }

            AppDomain.CurrentDomain.UnhandledException += (sender, e) =>
            {
                DiagnosticLog.HostException((Exception)e.ExceptionObject);
            };

            // Add a handler specifically for linux since .NET doesn't seem to show any stack traces on linux
            if (IsLinux)
            {
                LinuxNativeCrashHandler.Install((sig, fault, rip, modulepath, modulebase, symbolname, symboladdr, siCode, trapNo, err) =>
                {
                    LogError($"[Native Unhandled Linux Exception]: Signal={(sig == 11 ? LinuxSignal.SIGSEGV : LinuxSignal.None)}({sig}), Reason={(sig == 11 ? LinuxNativeCrashHandler.GetSegvReason(siCode) : "N/A")}, Access={(sig == 11 ? LinuxNativeCrashHandler.GetPageFaultAccess(trapNo, err) : "N/A")}, Fault=0x{fault:X}, RIP=0x{rip:X}, Module={(modulepath != IntPtr.Zero ? Marshal.PtrToStringUTF8(modulepath) : "unknown")}, Base=0x{modulebase:X}, ModuleOff=0x{(modulebase != 0 && rip >= modulebase ? rip - modulebase : 0):X}, Symbol={(symbolname != IntPtr.Zero ? Marshal.PtrToStringUTF8(symbolname) : "unknown")}, SymbolOff=0x{(symboladdr != 0 && rip >= symboladdr ? rip - symboladdr : 0):X}");
                    DiagnosticLog.Ended(RunEndKind.HostException, (uint)sig, $"Brovan crashed with signal {sig} in {(modulepath != IntPtr.Zero ? Path.GetFileName(Marshal.PtrToStringUTF8(modulepath)) : "an unknown module")}.");
                    PrintHighlight("[-] Unhandled Native Exception has occured. More information can be found in the logs file.", true);
                }, LinuxSignal.FatalException);
            }

            PrepareConsole();

            if (IsRegistryDumpWorker(args))
            {
                DiagnosticLog.BeginTool("registry-dump");
                string RegDir = GetRegistryDumpDirFromArgs(args);
                bool Ok = DumpReg(RegDir);
                Environment.Exit(Ok ? 0 : 1);
                return;
            }

            string Command = null;
            string FilePath = null;
            string WorkingDirectory = null;
            string ProgramRoot = null;
            string GuestCommandLine = null;
            List<string> ProgramArgumentsList = new List<string>();

            for (int i = 0; i < RemainingArgs.Count; i++)
            {
                string Arg = RemainingArgs[i];

                if (FilePath != null)
                {
                    ProgramArgumentsList.Add(Arg);
                    continue;
                }

                switch (Arg)
                {
                    case "help":
                    case "-h":
                    case "-help":
                    case "--help":
                        ShowHelp();
                        return;
                    case "-c":
                    case "--command":
                        if (i + 1 >= RemainingArgs.Count)
                            continue;

                        Command = RemainingArgs[i + 1];
                        i++;
                        continue;
                    case "--cwd":
                        if (i + 1 >= RemainingArgs.Count)
                            continue;

                        WorkingDirectory = DecodeArgumentValue(RemainingArgs[i + 1]);
                        i++;
                        continue;
                    case "--program-root":
                        if (i + 1 >= RemainingArgs.Count)
                            continue;

                        ProgramRoot = DecodeArgumentValue(RemainingArgs[i + 1]);
                        i++;
                        continue;
                    case "--guest-cmdline":
                        if (i + 1 >= RemainingArgs.Count)
                            continue;

                        GuestCommandLine = DecodeArgumentValue(RemainingArgs[i + 1]);
                        i++;
                        continue;
                }

                if (Arg.StartsWith("-", StringComparison.Ordinal))
                    continue;

                FilePath = Arg;
            }

            if (string.IsNullOrWhiteSpace(FilePath))
            {
                ShowHelp();
                return;
            }

            DiagnosticLog.BeginRun();

            if (!File.Exists(FilePath))
            {
                PrintFatal($"[-] File with the path \"{FilePath}\" does not exist.");
                return;
            }

            if (!SettingsStore.TryBuildNetworkPolicy(Settings, out NetworkAccessPolicy NetworkPolicy))
            {
                PrintFatal("[-] Invalid network allow address. expected an IPv4 or IPv6 address.");
                return;
            }

            SettingsStore.ApplyGlobals(Settings);

            BinaryFormat TargetFormat = BinaryFile.GetBinaryFormat(FilePath);
            if (TargetFormat != BinaryFormat.ELF && !TryPrepareWindowsFiles())
                return;

            if (ProgramRoot != null && !GeneralHelper.IO.MountWindowsProgramRoot(FilePath, ProgramRoot, WindowsGuestIdentity.ProfilePath)
                && GeneralHelper.IO.ToGuestWindowsPath(FilePath) == null)
                Utils.LogError("[-] The folder of the program could not be mounted whole.");

            string[] ProgramArguments = ProgramArgumentsList.ToArray();
            string RawProgramArguments = GuestCommandLine ?? BuildRawProgramArguments(ProgramArguments);
            if (GuestCommandLine != null)
                ProgramArguments = SplitCommandLine(GuestCommandLine);

            if (TargetFormat == BinaryFormat.Unknown && !TryOpenDocument(ref FilePath, ref RawProgramArguments, ref ProgramArguments))
                return;

            NativeLibraryResolver.Register();
            EmulationMenu.EmulationMenu.RunEmulator(FilePath, Settings, Command, RawProgramArguments, ProgramArguments, NetworkPolicy, WorkingDirectory);
        }

        // A file with no image format runs the command its type opens with in the guest, as a double click does. A file type
        // with no such command keeps the raw blob path.
        private static bool TryOpenDocument(ref string FilePath, ref string RawProgramArguments, ref string[] ProgramArguments)
        {
            string HostDocument = Path.GetFullPath(FilePath);
            string GuestDocument = GeneralHelper.IO.MountWindowsProgramDirectory(HostDocument, WindowsGuestIdentity.ProfilePath);
            ShellOpenResult Result = ShellOpenCommand.Resolve(AppContext.BaseDirectory, HostDocument, GuestDocument, RawProgramArguments,
                out string ImageHostPath, out string CommandTail, out string Failure);
            if (Result == ShellOpenResult.NotAssociated)
                return true;

            if (Result == ShellOpenResult.Failed)
            {
                PrintFatal("[-] " + Failure);
                return false;
            }

            FilePath = ImageHostPath;
            RawProgramArguments = CommandTail;
            ProgramArguments = SplitCommandLine(CommandTail);
            return true;
        }

        private static bool TryPrepareWindowsFiles()
        {
            if (!IsWindows && !Directory.Exists(WindowsLibsPath))
            {
                PrintFatal($"[-] Couldn't find the windows libs directory inside. expected path: {WindowsLibsPath}");
                PrintHighlight("[*] Run Brovan with --install-windows --windows-iso <path> to extract them from Windows installation media.", ColorPrefixOnly: true, IgnoreSilent: true);
                return false;
            }

            if (!IsWindows && WindowsImageImporter.IsImportUnfinished(AppContext.BaseDirectory))
            {
                PrintFatal("[-] A Windows import has not finished, so some system files are missing. Wait for it, or run Brovan with --install-windows again.");
                return false;
            }

            // Prefer the map from the imported apisetschema.dll over anything else
            bool ApiSetMapReady = false;
            if (!File.Exists(BinaryEmulator.ApiSetMapPath) || File.GetLastWriteTimeUtc(Path.Combine(WindowsLibsPath, "apisetschema.dll")) > File.GetLastWriteTimeUtc(BinaryEmulator.ApiSetMapPath))
            {
                try
                {
                    ApiSetMapReady = WindowsImageImporter.TryWriteApiSetMap(AppContext.BaseDirectory, Message => PrintHighlight(Message, true));
                }
                catch (Exception Error)
                {
                    PrintHighlight($"[-] Could not read the API set map from apisetschema.dll: \"{Error.Message}\".", true);
                }
            }

            if (!ApiSetMapReady && !File.Exists(BinaryEmulator.ApiSetMapPath))
            {
                if (IsWindows)
                {
                    try
                    {
                        if (DumpApiSetMap())
                        {
                            PrintHighlight("[*] Dumped ApiSetMap of the host to the emulator's directory to be used.");
                        }
                    }
                    catch (Exception ex)
                    {
                        PrintHighlight($"[-] Failed to dump ApiSetMap: \"{ex.Message}\". Brovan will attempt to generate one.");
                        if (!TryGenerateApiSetMap())
                            return false;
                    }
                }
                else
                {
                    PrintHighlight("[!] Cannot dump ApiSetMap because you are not running on Windows. The emulator will try to make a custom one.", true);
                    if (!TryGenerateApiSetMap())
                        return false;
                }
            }

            string RegPath = Path.Combine(AppContext.BaseDirectory, "WinReg");
            if (WindowsImageImporter.IsRegistrySwapInterrupted(AppContext.BaseDirectory))
            {
                PrintFatal("[-] A Windows import stopped while it replaced the registry. Run Brovan with --install-windows again to finish it.");
                return false;
            }

            if (!Directory.Exists(RegPath))
            {
                if (IsWindows)
                {
                    DumpRegAsAdmin("WinReg");
                }
                else
                {
                    PrintFatal("[-] Cannot dump Registry because you are not running on Windows. Dump one from a Windows machine into a 'WinReg' directory next to the emulator, or run Brovan with --install-windows --windows-iso <path>.");
                    return false;
                }
            }
            else if (!VerifyRegDump(RegPath, true))
            {
                if (IsWindows)
                {
                    DumpRegAsAdmin("WinReg");
                }
                else
                {
                    PrintHighlight("[-] Some registry hives are missing. dump them from a windows machine.");
                }
            }

            return true;
        }

        private static bool TryGenerateApiSetMap()
        {
            try
            {
                File.WriteAllBytes(BinaryEmulator.ApiSetMapPath, CrossGenerator.GenerateMap());
                PrintHighlight("[+] Custom ApiSetMap was generated.", true);
                return true;
            }
            catch (Exception Error)
            {
                PrintFatal($"[-] Failed to generate and write the map: {Error.Message}");
                return false;
            }
        }
    }
}