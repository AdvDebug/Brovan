using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    public static class BackendFactory
    {
        // A backend without residency makes its processors here, one per scheduler worker. Zero processors is the
        // automatic count for the backend. FEX forces noHooks because its hooks run between runs.
        public static IEmulationBackend Create(ref EmulationBackendKind kind, Arch arch, Mode mode, ref bool noHooks, string guestImagePath = null,
            string hostImagePath = null, int processors = 1, bool contain = true)
        {
            if (kind == EmulationBackendKind.Fex)
            {
                try
                {
                    FexBackend fex = new FexBackend(arch, mode, processors > 0 ? processors : Fex.AutomaticProcessors, contain);
                    noHooks = true;
                    return fex;
                }
                catch (FexException Ex)
                {
                    Utils.LogError($"[FEX] {Ex.Message}, so the program runs on Unicorn.");
                    Android.AndroidHost.NotifyPlayer(arch == Arch.X86 && mode == Mode.MODE_32
                        ? Android.AndroidHost.PlayerEngine32Bit : Android.AndroidHost.PlayerEngineFallback);
                    kind = EmulationBackendKind.Unicorn;
                }
            }

            IEmulationBackend backend = kind switch
            {
                EmulationBackendKind.Unicorn => new UnicornBackend(arch, mode, guestImagePath, hostImagePath,
                    processors > 0 ? processors : Unicorn.AutomaticProcessors(arch)),
                EmulationBackendKind.Kvm => new KvmBackend(arch, mode),
                EmulationBackendKind.Whp => new WhpBackend(arch, mode),
                _ => throw new System.ArgumentOutOfRangeException(nameof(kind), kind, "Unknown emulation backend."),
            };

            backend.NoHooks = noHooks;
            return backend;
        }

        public static int AllButOneProcessor() => System.Math.Max(1, System.Environment.ProcessorCount - 1);
    }
}
