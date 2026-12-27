using System;
using System.Collections.Generic;

namespace Brovan.Core.Emulation
{
    // A thread keeps its processor between its slices, so a switch moves no registers. The caller holds the backend
    // mapping lock.
    internal sealed class ProcessorResidency
    {
        private readonly ProcessorPool _pool;
        private readonly Func<int, GuestProcessor?> _tryCreate;
        private readonly Stack<GuestProcessor> _idle = new();
        private readonly Dictionary<uint, GuestProcessor> _owners = new();

        // tryCreate answers null when the host gives no more processors, and that count is the limit from then on.
        public ProcessorResidency(ProcessorPool pool, Func<int, GuestProcessor?> tryCreate)
        {
            _pool = pool;
            _tryCreate = tryCreate;
        }

        public int Limit { get; set; }

        public bool TryGet(uint threadId, out GuestProcessor? processor) => _owners.TryGetValue(threadId, out processor);

        public GuestProcessor? TryBind(uint threadId)
        {
            if (!_idle.TryPop(out GuestProcessor? processor))
            {
                if (_pool.Count >= Limit)
                    return null;

                processor = _tryCreate(_pool.Count);
                if (processor == null)
                {
                    Limit = _pool.Count;
                    return null;
                }
            }

            processor.ThreadId = threadId;
            _owners[threadId] = processor;
            return processor;
        }

        public GuestProcessor? Unbind(uint threadId)
        {
            if (!_owners.Remove(threadId, out GuestProcessor? processor))
                return null;

            processor.ThreadId = 0;
            processor.Binding++;
            _idle.Push(processor);
            return processor;
        }

        public void Clear()
        {
            _idle.Clear();
            _owners.Clear();
        }
    }
}
