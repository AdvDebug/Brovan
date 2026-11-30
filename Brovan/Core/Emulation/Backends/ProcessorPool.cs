using System;
using System.Collections.Generic;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal sealed class ProcessorPool
    {
        private readonly IGuestEntryBackend _backend;
        private readonly List<GuestProcessor> _processors = new();
        private GuestProcessor[] _snapshot = Array.Empty<GuestProcessor>();

        [ThreadStatic]
        private static GuestProcessor? t_current;
        [ThreadStatic]
        private static long t_binding;

        public ProcessorPool(IGuestEntryBackend backend) => _backend = backend;

        // The caller holds the backend mapping lock.
        public void Add(GuestProcessor processor)
        {
            processor.Pool = this;
            _processors.Add(processor);
            Volatile.Write(ref _snapshot, _processors.ToArray());
        }

        public GuestProcessor[] Snapshot => Volatile.Read(ref _snapshot);

        public int Count => _processors.Count;

        public GuestProcessor this[int index] => _processors[index];

        public GuestProcessor Current
        {
            get
            {
                GuestProcessor? processor = t_current;
                return processor != null && ReferenceEquals(processor.Pool, this) && processor.Binding == t_binding
                    ? processor
                    : Volatile.Read(ref _snapshot)[0];
            }
        }

        public static void Select(GuestProcessor processor)
        {
            t_current = processor;
            t_binding = processor.Binding;
        }

        public void Stop(GuestProcessor processor)
        {
            processor.StopRequested = true;
            _backend.Kick(processor);
        }

        public void StopAll()
        {
            GuestProcessor[] processors = Snapshot;
            for (int i = 0; i < processors.Length; i++)
                Stop(processors[i]);
        }
    }
}
