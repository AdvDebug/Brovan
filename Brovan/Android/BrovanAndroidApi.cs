using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using Brovan.Core.Settings;
using Brovan.Stores;

namespace Brovan.Android
{
    internal static unsafe class BrovanAndroidApi
    {
        public const int StatusOk = 0;
        public const int StatusNotInitialized = -1;
        public const int StatusAlreadyRunning = -2;
        public const int StatusInvalidArgument = -3;
        public const int StatusMissingWindowsLibs = -4;
        public const int StatusMissingRegistry = -5;
        public const int StatusApiSetMapFailed = -6;
        public const int StatusBinaryNotFound = -7;
        public const int StatusFailed = -8;

        private static int _initialized;
        private static int _running;
        private static IntPtr _exitSink;
        private static IntPtr _installProgressSink;
        private static IntPtr _spawnSink;

        [UnmanagedCallersOnly(EntryPoint = "brovan_init")]
        public static int Init(byte* baseDirectory)
        {
            if (Interlocked.Exchange(ref _initialized, 1) != 0)
                return StatusOk;

            try
            {
                string directory = Marshal.PtrToStringUTF8((IntPtr)baseDirectory);
                if (string.IsNullOrWhiteSpace(directory))
                    return StatusInvalidArgument;

                Directory.CreateDirectory(directory);

                // getFilesDir() returns /data/user/0/<pkg>, but /data/user/0 symlinks to /data/data.
                // The IO sandbox resolves the symlink, causing paths under WindowsLibs and VirtualFS
                // to fall outside the allowed root, so the guest fails to load DLLs.
                directory = Canonicalize(directory);

                if (!directory.EndsWith(Path.DirectorySeparatorChar))
                    directory += Path.DirectorySeparatorChar;

                // Every path in the emulator is derived from AppContext.BaseDirectory, and several of those
                // are static field initializers, so this has to land before anything else is touched.
                AppContext.SetData("APP_CONTEXT_BASE_DIRECTORY", directory);

                UseWritableTempDirectory(directory);
                ApplyEnvironmentFile(directory);

                AndroidHost.MarkActive();

                AndroidLog.RedirectStandardStreams();
                Console.SetOut(new AndroidLogWriter(AndroidNative.LogInfo));
                Console.SetError(new AndroidLogWriter(AndroidNative.LogError));

                AppDomain.CurrentDomain.UnhandledException += (sender, e) =>
                {
                    Exception exception = (Exception)e.ExceptionObject;
                    Utils.LogError($"[Global Unhandled Exception]: {exception.Message}\nStack Trace:\n\n{exception.StackTrace}");
                    AndroidLog.Write(AndroidNative.LogError, $"[Global Unhandled Exception]: {exception.Message}");
                };

                NativeLibraryResolver.Register();
                return StatusOk;
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_init] {exception}");
                Volatile.Write(ref _initialized, 0);
                return StatusFailed;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_log_sink")]
        public static void SetLogSink(IntPtr sink) => AndroidLog.SetSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_exit_sink")]
        public static void SetExitSink(IntPtr sink) => Volatile.Write(ref _exitSink, sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_install_progress_sink")]
        public static void SetInstallProgressSink(IntPtr sink) => Volatile.Write(ref _installProgressSink, sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_text_sink")]
        public static void SetTextSink(IntPtr sink) => AndroidText.SetSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_spawn_sink")]
        public static void SetSpawnSink(IntPtr sink)
        {
            Volatile.Write(ref _spawnSink, sink);
            GuestProcessLauncher.HostLauncher = sink == IntPtr.Zero ? null : Spawn;
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_join_session")]
        public static void JoinSession(byte* sessionId, uint spawnToken, int depth)
        {
            Guard(() =>
            {
                string session = Marshal.PtrToStringUTF8((IntPtr)sessionId);
                if (string.IsNullOrWhiteSpace(session))
                    return;

                Environment.SetEnvironmentVariable(SessionIdentity.Variable, session);
                Environment.SetEnvironmentVariable("BROVAN_GUEST_SPAWN_DEPTH", depth.ToString());
                GuestSession.SpawnToken = spawnToken;
            }, nameof(JoinSession));
        }

        private static bool Spawn(string image, string arguments, string workingDirectory, string sessionId, uint spawnToken, int depth)
        {
            IntPtr sink = Volatile.Read(ref _spawnSink);
            if (sink == IntPtr.Zero)
                return false;

            IntPtr imageUtf8 = IntPtr.Zero;
            IntPtr argumentsUtf8 = IntPtr.Zero;
            IntPtr directoryUtf8 = IntPtr.Zero;
            IntPtr sessionUtf8 = IntPtr.Zero;

            try
            {
                imageUtf8 = Marshal.StringToCoTaskMemUTF8(image ?? string.Empty);
                argumentsUtf8 = Marshal.StringToCoTaskMemUTF8(arguments ?? string.Empty);
                directoryUtf8 = Marshal.StringToCoTaskMemUTF8(workingDirectory ?? string.Empty);
                sessionUtf8 = Marshal.StringToCoTaskMemUTF8(sessionId ?? string.Empty);

                return ((delegate* unmanaged<byte*, byte*, byte*, byte*, uint, int, int>)sink)(
                    (byte*)imageUtf8, (byte*)argumentsUtf8, (byte*)directoryUtf8, (byte*)sessionUtf8, spawnToken, depth) != 0;
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_spawn] {exception}");
                return false;
            }
            finally
            {
                Marshal.FreeCoTaskMem(imageUtf8);
                Marshal.FreeCoTaskMem(argumentsUtf8);
                Marshal.FreeCoTaskMem(directoryUtf8);
                Marshal.FreeCoTaskMem(sessionUtf8);
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_surface")]
        public static void SetSurface(IntPtr nativeWindow, int width, int height, int densityDpi)
        {
            Guard(() =>
            {
                bool dpiChanged = AndroidHost.SetSurface(nativeWindow, width, height, densityDpi);
                HostDisplayMetrics.Invalidate();

                if (dpiChanged)
                    HostEventQueue.MarkDpiChanged(HostDisplayMetrics.SystemDpi);

                if (nativeWindow != IntPtr.Zero)
                    AndroidInput.Resize(AndroidHost.Width, AndroidHost.Height);
            }, nameof(SetSurface));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_top_levels_enabled")]
        public static int TopLevelsEnabled() => GuiThreadManager.ServesTopLevels(AndroidHost.LayersAvailable) ? 1 : 0;

        [UnmanagedCallersOnly(EntryPoint = "brovan_keep_window_sizes")]
        public static void KeepWindowSizes() => AndroidHost.KeepsWindowSizes = true;

        [UnmanagedCallersOnly(EntryPoint = "brovan_clear_surface")]
        public static void ClearSurface()
        {
            Guard(() => AndroidHost.SetSurface(IntPtr.Zero, 0, 0, 0), nameof(ClearSurface));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_start")]
        public static int Start(byte* binaryPath, byte* guestCommandLine, byte* workingDirectory, byte* commands, byte* settingsJson,
            byte* programRoot, byte* programGuestPath)
        {
            if (Volatile.Read(ref _initialized) == 0)
                return StatusNotInitialized;

            if (Interlocked.Exchange(ref _running, 1) != 0)
                return StatusAlreadyRunning;

            try
            {
                DiagnosticLog.BeginRun();
                string path = Marshal.PtrToStringUTF8((IntPtr)binaryPath);
                int validation = ValidateEnvironment(path);
                if (validation != StatusOk)
                {
                    DiagnosticLog.Ended(RunEndKind.Fatal, unchecked((uint)validation), StartFailureText(validation));
                    Volatile.Write(ref _running, 0);
                    return validation;
                }

                string rawArguments = Marshal.PtrToStringUTF8((IntPtr)guestCommandLine);
                string directory = Marshal.PtrToStringUTF8((IntPtr)workingDirectory);
                string command = Marshal.PtrToStringUTF8((IntPtr)commands);
                string[] arguments = string.IsNullOrEmpty(rawArguments)
                    ? Array.Empty<string>()
                    : Program.SplitCommandLine(rawArguments);

                List<string> problems = new List<string>();
                BrovanSettings settings = SettingsStore.Resolve(new[]
                {
                    SettingsStore.LoadJson(SpanFromUtf8(settingsJson)),
                }, problems);

                foreach (string problem in problems)
                {
                    AndroidLog.Write(AndroidNative.LogError, $"[brovan_start] {problem}");
                    Utils.LogError("[brovan_start] " + problem);
                }

                if (!SettingsStore.TryBuildNetworkPolicy(settings, out NetworkAccessPolicy policy))
                {
                    const string Problem = "net.allow holds an address that is not an IPv4 or IPv6 address";
                    AndroidLog.Write(AndroidNative.LogError, "[brovan_start] " + Problem);
                    DiagnosticLog.Ended(RunEndKind.Fatal, unchecked((uint)StatusFailed), Problem);
                    Volatile.Write(ref _running, 0);
                    return StatusFailed;
                }

                SettingsStore.ApplyGlobals(settings);

                string root = programRoot == null ? null : Marshal.PtrToStringUTF8((IntPtr)programRoot);
                string guestPath = programGuestPath == null ? null : Marshal.PtrToStringUTF8((IntPtr)programGuestPath);
                if (!string.IsNullOrEmpty(root) && !string.IsNullOrEmpty(guestPath))
                {
                    if (!Directory.Exists(root) || !GeneralHelper.IO.SetWindowsMountMapping(guestPath, root, new[] { StoreInstaller.StateDirectory }))
                    {
                        AndroidLog.Write(AndroidNative.LogError, "[brovan_start] The game folder could not be mounted.");
                        DiagnosticLog.Ended(RunEndKind.Fatal, unchecked((uint)StatusFailed), StartFailureText(StatusFailed));
                        Volatile.Write(ref _running, 0);
                        return StatusFailed;
                    }
                }
                else if (!string.IsNullOrEmpty(root)
                    && !GeneralHelper.IO.MountWindowsProgramRoot(path, root, WindowsGuestIdentity.ProfilePath))
                {
                    AndroidLog.Write(AndroidNative.LogError, "[brovan_start] The program folder could not be mounted whole.");
                    root = null;
                }

                Thread guestThread = new Thread(() =>
                {
                    AndroidHost.PinToPerformanceCores();
                    RunGuest(path, rawArguments, arguments, directory, command, settings, policy, root);
                })
                {
                    IsBackground = false,
                    Name = "BrovanGuestMain",
                };

                guestThread.Start();
                return StatusOk;
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_start] {exception}");
                DiagnosticLog.HostException(exception);
                Volatile.Write(ref _running, 0);
                return StatusFailed;
            }
        }

        private static string StartFailureText(int status) => status switch
        {
            StatusMissingWindowsLibs => "Windows system files are missing. Import Windows in the setup.",
            StatusMissingRegistry => "The Windows registry files are missing. Import Windows again.",
            StatusApiSetMapFailed => "The API set map could not be built from the Windows files.",
            StatusBinaryNotFound => "The program file is gone.",
            StatusInvalidArgument => "No program file was given.",
            StatusAlreadyRunning => "Another program is already running.",
            StatusNotInitialized => "Brovan could not set up its files.",
            StatusFailed => "The program could not be started. Its log has the reason.",
            _ => "The program could not be started (" + status + ").",
        };

        [UnmanagedCallersOnly(EntryPoint = "brovan_start_failure_text")]
        public static int StartFailure(int status, byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            return WriteUtf8Records(StartFailureText(status), buffer, capacity);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_build")]
        public static int BuildText(byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            return WriteUtf8Records(DiagnosticLog.BuildDisplay, buffer, capacity);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_is_running")]
        public static int IsRunning() => Volatile.Read(ref _running);

        [UnmanagedCallersOnly(EntryPoint = "brovan_frame_read")]
        public static int FrameRead(float* summary, uint* gaps, int capacity)
        {
            if (summary == null || gaps == null || capacity < 0)
                return StatusInvalidArgument;

            BinaryEmulator emulator = Variables.Emulator;
            if (emulator == null)
            {
                summary[0] = 0;
                summary[1] = 0;
                summary[2] = uint.MaxValue;
                return 0;
            }

            int written = emulator.Frames.Snapshot(new Span<uint>(gaps, capacity), out FrameSummary frames);
            summary[0] = frames.FramesPerSecond;
            summary[1] = frames.FrameTimeMs;
            summary[2] = frames.SlowGapUs;
            return written;
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_send_command")]
        public static void SendCommand(byte* command)
        {
            Guard(() =>
            {
                Utils.FlushLog();
                CommandReader.Instance.Post(Marshal.PtrToStringUTF8((IntPtr)command));
            }, nameof(SendCommand));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_debug_pause")]
        public static void DebugPause() => Guard(Helpers.RequestDebuggerPause, nameof(DebugPause));

        [UnmanagedCallersOnly(EntryPoint = "brovan_debug_query")]
        public static int DebugQuery(byte* request, byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            try
            {
                string text = AndroidDebugQuery.Run(Marshal.PtrToStringUTF8((IntPtr)request));
                return WriteUtf8Records(text, buffer, capacity);
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_debug_query] {exception}");
                return StatusFailed;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_request_close")]
        public static void RequestClose() => Guard(HostEventQueue.RequestClose, nameof(RequestClose));

        [UnmanagedCallersOnly(EntryPoint = "brovan_stop")]
        public static void Stop() => Guard(() => Variables.Emulator?.RequestTermination(), nameof(Stop));

        [UnmanagedCallersOnly(EntryPoint = "brovan_request_repaint")]
        public static void RequestRepaint() => Guard(HostEventQueue.MarkRepaint, nameof(RequestRepaint));

        [UnmanagedCallersOnly(EntryPoint = "brovan_inject_pointer")]
        public static void InjectPointer(int action, int button, int x, int y, int buttons)
        {
            Guard(() => AndroidInput.Pointer((PointerAction)action, (PointerButton)button, x, y, (uint)buttons), nameof(InjectPointer));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_inject_mouse_travel")]
        public static void InjectMouseTravel(int deltaX, int deltaY)
        {
            Guard(() => AndroidInput.MouseTravel(deltaX, deltaY), nameof(InjectMouseTravel));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_inject_scroll")]
        public static void InjectScroll(int delta, int x, int y, int buttons)
        {
            Guard(() => AndroidInput.Scroll(delta, x, y, (uint)buttons), nameof(InjectScroll));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_inject_key")]
        public static void InjectKey(int down, int virtualKey, int scanCode)
        {
            Guard(() => AndroidInput.Key(down != 0, (uint)virtualKey, (uint)scanCode), nameof(InjectKey));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_inject_focus")]
        public static void InjectFocus(int focused)
        {
            Guard(() => AndroidInput.Focus(focused != 0), nameof(InjectFocus));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_gamepad_connect")]
        public static void GamepadConnect(int id) => Guard(() => AndroidGamepads.Connect(id), nameof(GamepadConnect));

        [UnmanagedCallersOnly(EntryPoint = "brovan_gamepad_disconnect")]
        public static void GamepadDisconnect(int id) => Guard(() => AndroidGamepads.Disconnect(id), nameof(GamepadDisconnect));

        [UnmanagedCallersOnly(EntryPoint = "brovan_gamepad_state")]
        public static void GamepadPublish(int id, int buttons, int leftTrigger, int rightTrigger, int leftX, int leftY, int rightX, int rightY)
        {
            GamepadState State = new GamepadState((ushort)buttons, ClampByte(leftTrigger), ClampByte(rightTrigger),
                ClampAxis(leftX), ClampAxis(leftY), ClampAxis(rightX), ClampAxis(rightY));
            try
            {
                AndroidGamepads.Publish(id, State);
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_{nameof(GamepadPublish)}] {exception}");
            }
        }

        private static byte ClampByte(int value) => (byte)Math.Clamp(value, byte.MinValue, byte.MaxValue);

        private static short ClampAxis(int value) => (short)Math.Clamp(value, short.MinValue, short.MaxValue);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_cursor_sink")]
        public static void SetCursorSink(IntPtr sink) => AndroidHost.SetCursorSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_rumble_sink")]
        public static void SetRumbleSink(IntPtr sink) => AndroidGamepads.SetRumbleSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_player_sink")]
        public static void SetPlayerSink(IntPtr sink) => AndroidHost.SetPlayerSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_message_sink")]
        public static void SetMessageSink(IntPtr sink) => AndroidHost.SetMessageSink(sink);

        [UnmanagedCallersOnly(EntryPoint = "brovan_set_layer_sinks")]
        public static void SetLayerSinks(IntPtr create, IntPtr apply, IntPtr release) => AndroidHost.SetLayerSinks(create, apply, release);

        [UnmanagedCallersOnly(EntryPoint = "brovan_terminal_key")]
        public static void TerminalKey(int down, int virtualKey, int character, int controlKeyState)
        {
            if ((uint)virtualKey > byte.MaxValue || (uint)character > char.MaxValue)
                return;

            Guard(() => AndroidTerminal.Shared.Key(down != 0, (ushort)virtualKey, (char)character, (uint)controlKeyState), nameof(TerminalKey));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_terminal_resize")]
        public static void TerminalResize(int columns, int rows)
        {
            Guard(() => AndroidTerminal.Shared.Resize(columns, rows), nameof(TerminalResize));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_terminal_snapshot")]
        public static int TerminalSnapshot(int* buffer, int capacity, int scrollBack)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            try
            {
                return AndroidTerminal.Shared.Snapshot(new Span<int>(buffer, capacity), scrollBack);
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_terminal_snapshot] {exception}");
                return StatusFailed;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_list_windows")]
        public static int ListWindows(byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            try
            {
                List<GuestWindowInfo> windows = AndroidGuestWindows.Enumerate();
                StringBuilder text = new StringBuilder();

                foreach (GuestWindowInfo window in windows)
                {
                    text.Append(window.Hwnd).Append('|')
                        .Append(window.Width).Append('|')
                        .Append(window.Height).Append('|')
                        .Append(window.Visible ? 1 : 0).Append('|')
                        .Append(window.Title.Replace('|', ' ').Replace('\n', ' '))
                        .Append('\n');
                }

                return WriteUtf8(text.ToString(), buffer, capacity);
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_list_windows] {exception}");
                return StatusFailed;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_select_window")]
        public static void SelectWindow(ulong hwnd)
        {
            Guard(() =>
            {
                if (AndroidHost.TopLevelMode)
                {
                    HostEventQueue.Enqueue(Win32kHelper.WM_SETFOCUS, 0, 0, hwnd);
                    return;
                }

                AndroidGuestWindows.Select(hwnd);
                AndroidWinManager.Current?.InvalidateSurface();
                HostEventQueue.MarkRepaint();
            }, nameof(SelectWindow));
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_get_window_title")]
        public static int GetWindowTitle(byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            return WriteUtf8(AndroidHost.WindowTitle, buffer, capacity);
        }

        private static int ValidateEnvironment(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return StatusInvalidArgument;

            if (!File.Exists(path))
                return StatusBinaryNotFound;

            if (Core.BinaryFile.GetBinaryFormat(path) == BinaryHelpers.BinaryFormat.ELF)
                return StatusOk;

            if (!Directory.Exists(GeneralHelper.WindowsLibsPath) || WindowsImageImporter.IsImportUnfinished(AppContext.BaseDirectory))
                return StatusMissingWindowsLibs;

            if (!Directory.Exists(Path.Combine(AppContext.BaseDirectory, WindowsImageImporter.RegistryDirectory)))
            {
                if (WindowsImageImporter.IsRegistrySwapInterrupted(AppContext.BaseDirectory))
                    Utils.LogError("[-] A Windows import stopped while it replaced the registry. Import Windows again to finish it.");

                return StatusMissingRegistry;
            }

            if (!File.Exists(BinaryEmulator.ApiSetMapPath) && !TryGenerateApiSetMap())
                return StatusApiSetMapFailed;

            return StatusOk;
        }

        private static ReadOnlySpan<byte> SpanFromUtf8(byte* Text)
        {
            if (Text == null)
                return ReadOnlySpan<byte>.Empty;

            int Length = 0;
            while (Text[Length] != 0)
                Length++;

            return new ReadOnlySpan<byte>(Text, Length);
        }

        private static void RunGuest(string path, string rawArguments, string[] arguments, string workingDirectory, string command,
            BrovanSettings settings, NetworkAccessPolicy policy, string root)
        {
            int reason = 0;
            try
            {
                // The verbose path runs the command chain, then falls into a Console.ReadLine loop, so handing it
                // nothing leaves the guest loaded at the debugger prompt. An app process has no stdin, so an unparked
                // reader would spin returning null forever.
                if (!settings.Silent)
                    Console.SetIn(CommandReader.Instance);

                if (!string.IsNullOrEmpty(root) && GeneralHelper.IO.ToGuestWindowsPath(root) is string guestRoot)
                    StoreInstaller.PurgeShadows(root, relative =>
                        GeneralHelper.IO.ResolveOverlayHostPath(guestRoot + "\\" + relative.Replace('/', '\\')));
                EmulationMenu.EmulationMenu.RunEmulator(path, settings, command, rawArguments, arguments, policy, workingDirectory);
            }
            catch (Exception exception)
            {
                reason = 1;
                AndroidLog.Write(AndroidNative.LogError, $"[brovan] Guest terminated with an exception: {exception}");
                DiagnosticLog.HostException(exception);
            }
            finally
            {
                Utils.FlushLog();
                Volatile.Write(ref _running, 0);
                NotifyExit(reason != 0 || !DiagnosticLog.EndedCleanly ? 1 : 0);
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_session_id")]
        public static int SessionId(byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            string session = SessionIdentity.Current ?? string.Empty;
            return WriteUtf8Records(session, buffer, capacity);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_list_runs")]
        public static nint ListRuns(byte* baseDirectory)
        {
            if (baseDirectory == null)
                return 0;

            try
            {
                return Marshal.StringToCoTaskMemUni(DiagnosticLog.ListRunsJson(Canonicalize(Marshal.PtrToStringUTF8((IntPtr)baseDirectory))));
            }
            catch (Exception Error)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan list runs] {Error.Message}");
                return 0;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_store_call")]
        public static nint StoreCall(byte* request)
        {
            if (request == null)
                return 0;

            try
            {
                return Marshal.StringToCoTaskMemUni(StoreCommands.Execute(Marshal.PtrToStringUTF8((IntPtr)request)));
            }
            catch (Exception Error)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan store call] {Error.GetType().Name}");
                return 0;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_export_report")]
        public static int ExportReport(byte* baseDirectory, byte* session, byte* zipPath, byte* deviceFacts)
        {
            if (baseDirectory == null || session == null || zipPath == null)
                return StatusInvalidArgument;

            try
            {
                if (DiagnosticLog.TryExportReport(Canonicalize(Marshal.PtrToStringUTF8((IntPtr)baseDirectory)), Marshal.PtrToStringUTF8((IntPtr)session), Marshal.PtrToStringUTF8((IntPtr)zipPath),
                        deviceFacts == null ? null : Marshal.PtrToStringUTF8((IntPtr)deviceFacts), out string problem))
                    return StatusOk;

                AndroidLog.Write(AndroidNative.LogError, $"[brovan export report] {problem}");
                return StatusFailed;
            }
            catch (Exception Error)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan export report] {Error.Message}");
                return StatusFailed;
            }
        }

        private static void NotifyExit(int reason)
        {
            IntPtr sink = Volatile.Read(ref _exitSink);
            if (sink == IntPtr.Zero)
                return;

            ((delegate* unmanaged<int, void>)sink)(reason);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_list_installed")]
        public static nint ListInstalled(char* Directory, int Length) => ReadInstalled(Directory, Length, true);

        [UnmanagedCallersOnly(EntryPoint = "brovan_installed_fingerprint")]
        public static nint InstalledFingerprint(char* Directory, int Length) => ReadInstalled(Directory, Length, false);

        [UnmanagedCallersOnly(EntryPoint = "brovan_free_installed_json")]
        public static void FreeInstalledJson(nint Json) => Marshal.FreeCoTaskMem(Json);

        private static nint ReadInstalled(char* Directory, int Length, bool Catalog)
        {
            if (Directory == null || Length <= 0 || Length > 4096)
                return 0;

            try
            {
                string BaseDirectory = Canonicalize(new string(Directory, 0, Length));
                string Json = Catalog ? InstalledPrograms.CatalogJson(BaseDirectory, Message => AndroidLog.Write(AndroidNative.LogError, Message))
                    : InstalledPrograms.FingerprintJson(BaseDirectory);
                return Marshal.StringToCoTaskMemUni(Json);
            }
            catch (Exception Error)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan installed programs] {Error.Message}");
                return 0;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_install_windows")]
        public static int InstallWindows(int mediaDescriptor, int acceptLicense, int imageIndex)
        {
            DiagnosticLog.BeginTool("install");
            if (Volatile.Read(ref _initialized) == 0)
                return StatusNotInitialized;

            if (Volatile.Read(ref _running) != 0)
                return StatusAlreadyRunning;

            if (acceptLicense == 0)
                return StatusInvalidArgument;

            WindowsSetupOptions options = new WindowsSetupOptions
            {
                MediaDescriptor = mediaDescriptor,
                ImageIndex = imageIndex < 1 ? 1 : imageIndex,
            };

            bool installed = WindowsSetup.Install(AppContext.BaseDirectory, options,
                ReportInstall, ReportInstallProgress);

            return InstallStatus(installed);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_install_runtimes")]
        public static int InstallRuntimes(int acceptLicense)
        {
            DiagnosticLog.BeginTool("install");
            if (Volatile.Read(ref _initialized) == 0)
                return StatusNotInitialized;

            if (Volatile.Read(ref _running) != 0)
                return StatusAlreadyRunning;

            if (acceptLicense == 0)
                return StatusInvalidArgument;

            bool installed = WindowsSetup.InstallRuntimes(AppContext.BaseDirectory,
                ReportInstall, ReportInstallProgress);

            return InstallStatus(installed);
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_install_dxvk")]
        public static int InstallDxvk(byte* version)
        {
            DiagnosticLog.BeginTool("install");
            if (Volatile.Read(ref _initialized) == 0)
                return StatusNotInitialized;

            if (Volatile.Read(ref _running) != 0)
                return StatusAlreadyRunning;

            bool installed = RuntimeSetImporter.Import(AppContext.BaseDirectory, RuntimeSet.Dxvk,
                version == null ? null : Marshal.PtrToStringUTF8((IntPtr)version),
                message => AndroidLog.Write(AndroidNative.LogInfo, message), ReportInstallProgress);

            return installed ? StatusOk : StatusFailed;
        }

        private static string _installProblem = string.Empty;

        private static void ReportInstall(string Message)
        {
            const string Failed = "[-] ";
            AndroidLog.Write(AndroidNative.LogInfo, Message);
            if (Message.StartsWith(Failed, StringComparison.Ordinal))
                _installProblem = Message.Substring(Failed.Length);
        }

        private static int InstallStatus(bool Installed)
        {
            if (Installed)
                _installProblem = string.Empty;

            return Installed ? StatusOk : StatusFailed;
        }

        [UnmanagedCallersOnly(EntryPoint = "brovan_install_failure_text")]
        public static int InstallFailure(byte* buffer, int capacity)
        {
            if (buffer == null || capacity <= 0)
                return StatusInvalidArgument;

            return WriteUtf8(Interlocked.Exchange(ref _installProblem, string.Empty), buffer, capacity);
        }

        private static void ReportInstallProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal)
        {
            IntPtr sink = Volatile.Read(ref _installProgressSink);
            if (sink == IntPtr.Zero)
                return;

            ((delegate* unmanaged<long, long, long, long, void>)sink)(filesDone, filesTotal, bytesDone, bytesTotal);
        }

        private static bool TryGenerateApiSetMap()
        {
            try
            {
                File.WriteAllBytes(BinaryEmulator.ApiSetMapPath, CrossGenerator.GenerateMap());
                return true;
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_start] ApiSetMap generation failed: {exception.Message}");
                return false;
            }
        }

        // An Android app has no shell to export a variable in. Native code reads getenv and managed code does
        // not, so both forms are set.
        private static void ApplyEnvironmentFile(string baseDirectory)
        {
            try
            {
                string path = Path.Combine(baseDirectory, "brovan.env");
                if (!File.Exists(path))
                    return;

                foreach (string line in File.ReadAllLines(path))
                {
                    string text = line.Trim();
                    int split = text.IndexOf('=');
                    if (text.Length == 0 || text[0] == '#' || split <= 0)
                        continue;

                    string name = text.Substring(0, split).Trim();
                    string value = text.Substring(split + 1).Trim();
                    AndroidNative.SetEnvironment(name, value, 1);
                    Environment.SetEnvironmentVariable(name, value);
                    AndroidLog.Write(AndroidNative.LogInfo, $"[brovan_init] env {name}={value}");
                }
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_init] environment file: {exception.Message}");
            }
        }

        // Android has no /tmp, where the runtime backs a named mutex. setenv because the runtime reads it
        // with getenv, which Environment.SetEnvironmentVariable does not reach.
        private static void UseWritableTempDirectory(string baseDirectory)
        {
            try
            {
                string temporary = Path.Combine(baseDirectory, "tmp");
                Directory.CreateDirectory(temporary);
                AndroidNative.SetEnvironment("TMPDIR", temporary, 1);
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_init] temporary directory: {exception.Message}");
            }
        }

        private static string Canonicalize(string directory)
        {
            IntPtr resolved = AndroidNative.RealPath(directory, IntPtr.Zero);
            if (resolved == IntPtr.Zero)
                return directory;

            try
            {
                return Marshal.PtrToStringUTF8(resolved) ?? directory;
            }
            finally
            {
                AndroidNative.Free(resolved);
            }
        }

        private static int WriteUtf8(string value, byte* buffer, int capacity)
        {
            Span<byte> destination = new Span<byte>(buffer, capacity);
            destination[0] = 0;

            value ??= string.Empty;
            if (Encoding.UTF8.GetByteCount(value) + 1 > capacity)
                return StatusInvalidArgument;

            int written = Encoding.UTF8.GetBytes(value.AsSpan(), destination);
            destination[written] = 0;
            return written;
        }

        private static int WriteUtf8Records(string value, byte* buffer, int capacity)
        {
            Span<byte> destination = new Span<byte>(buffer, capacity);
            destination[0] = 0;

            if (string.IsNullOrEmpty(value))
                return 0;

            // Debugger output is unbounded, so what does not fit is dropped at a record boundary rather
            // than failing the whole query.
            int length = value.Length;
            while (length > 0 && Encoding.UTF8.GetByteCount(value.AsSpan(0, length)) + 1 > capacity)
            {
                int newline = value.LastIndexOf('\n', Math.Max(length - 2, 0));
                length = newline < 0 ? 0 : newline + 1;
            }

            if (length <= 0)
                return 0;

            int written = Encoding.UTF8.GetBytes(value.AsSpan(0, length), destination);
            destination[written] = 0;
            return written;
        }

        private static void Guard(Action action, string name)
        {
            try
            {
                action();
            }
            catch (Exception exception)
            {
                AndroidLog.Write(AndroidNative.LogError, $"[brovan_{name}] {exception}");
            }
        }

        private sealed class CommandReader : TextReader
        {
            public static readonly CommandReader Instance = new CommandReader();

            private readonly BlockingCollection<string> _pending = new BlockingCollection<string>();

            public void Post(string command)
            {
                if (!string.IsNullOrEmpty(command))
                    _pending.Add(command);
            }

            public override string ReadLine() => _pending.Take();

            public override int Read() => -1;
        }
    }
}
