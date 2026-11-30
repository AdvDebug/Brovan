namespace Brovan.Core.Emulation
{
    public static class BackendFactory
    {
        // A backend without residency makes its processors here, one per scheduler worker. Zero processors is the
        // automatic count for the backend.
        public static IEmulationBackend Create(EmulationBackendKind kind, Arch arch, Mode mode, bool noHooks, string guestImagePath = null, string hostImagePath = null, int processors = 1)
        {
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
