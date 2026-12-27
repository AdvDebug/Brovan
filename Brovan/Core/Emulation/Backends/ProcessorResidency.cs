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

        // A thread that ring 0 parked leaves its processor, which goes on with another thread.
        public void Leave(uint threadId) => _owners.Remove(threadId);

        public void Move(GuestProcessor processor, uint left, uint entered)
        {
            // The host can have given the thread another processor since it left this one.
            if (left != 0 && _owners.TryGetValue(left, out GuestProcessor? owned) && ReferenceEquals(owned, processor))
                _owners.Remove(left);
            processor.ThreadId = entered;
            if (entered != 0)
                _owners[entered] = processor;
        }

        // At the end of a run that left the processor without a thread, and by the worker that made the run.
        public void AddIdle(GuestProcessor processor)
        {
            processor.Binding++;
            _idle.Push(processor);
        }

        public void Clear()
        {
            _idle.Clear();
            _owners.Clear();
        }
    }
}
