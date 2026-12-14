using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class KeptBackendTests
    {
        private const int WaitMilliseconds = 10000;

        public class BackendProbe : DispatchProxy
        {
            internal int Disposals;

            protected override object Invoke(MethodInfo TargetMethod, object[] Args)
            {
                if (TargetMethod.Name == nameof(IDisposable.Dispose))
                    Interlocked.Increment(ref Disposals);
                return null;
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static WeakReference KeepProbe(Task Readers)
        {
            IEmulationBackend Backend = DispatchProxy.Create<IEmulationBackend, BackendProbe>();
            BinaryEmulator.KeepBackendUntil(Backend, Readers);
            return new WeakReference(Backend);
        }

        private static void Collect()
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
        }

        [Fact]
        public void AKeptBackendOutlivesACollectionAndIsDisposedWhenItsReadersEnd()
        {
            TaskCompletionSource Readers = new(TaskCreationOptions.RunContinuationsAsynchronously);
            WeakReference Kept = KeepProbe(Readers.Task);

            Collect();
            BackendProbe Probe = Assert.IsAssignableFrom<BackendProbe>(Kept.Target);
            Assert.Equal(0, Volatile.Read(ref Probe.Disposals));

            Readers.SetResult();
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref Probe.Disposals) == 1, WaitMilliseconds));
        }
    }
}
