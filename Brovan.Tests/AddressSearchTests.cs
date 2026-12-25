using System.Reflection;
using System.Runtime.CompilerServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class AddressSearchTests
    {
        private const ulong Lowest = 0x10000000;
        private const ulong Size = 0x3000;

        public class RefusingBackend : DispatchProxy
        {
            internal BackendError Refusal;
            internal int Refusals;
            internal readonly List<ulong> Asked = new List<ulong>();

            protected override object Invoke(MethodInfo TargetMethod, object[] Args)
            {
                switch (TargetMethod.Name)
                {
                    case "get_" + nameof(IEmulationBackend.MaxMappableAddress):
                        return ulong.MaxValue;
                    case nameof(IEmulationBackend.GetLastError):
                        return Refusal;
                    case nameof(IEmulationBackend.MapMemory):
                        Asked.Add((ulong)Args[0]);
                        return Asked.Count > Refusals;
                    default:
                        return null;
                }
            }
        }

        // A guest that never started, with what the search reads.
        private static BinaryEmulator CreateGuest(BackendError Refusal, int Refusals, out RefusingBackend Backend)
        {
            BinaryEmulator Guest = (BinaryEmulator)RuntimeHelpers.GetUninitializedObject(typeof(BinaryEmulator));
            IEmulationBackend Proxy = DispatchProxy.Create<IEmulationBackend, RefusingBackend>();
            Backend = (RefusingBackend)(object)Proxy;
            Backend.Refusal = Refusal;
            Backend.Refusals = Refusals;
            Set(nameof(BinaryEmulator.AddressSpace), new AddressSpace());
            Set(nameof(BinaryEmulator.BaseAddress), Lowest);
            Set(nameof(BinaryEmulator._emulator), Proxy);
            return Guest;

            void Set(string Field, object Value) =>
                typeof(BinaryEmulator).GetField(Field, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.SetValue(Guest, Value);
        }

        [Fact]
        public void TheSearchEndsWhenTheHostHasNoMemory()
        {
            BinaryEmulator Guest = CreateGuest(BackendError.OutOfMemory, int.MaxValue, out RefusingBackend Backend);
            using (Guest.AddressSpace.Hold())
                Assert.False(Guest.TryMapAnywhere(Size, MemoryProtection.ReadWrite, out ulong Address));

            Assert.Equal(new[] { Lowest }, Backend.Asked);
        }

        [Fact]
        public void TheSearchPassesAnAddressTheBackendRefuses()
        {
            BinaryEmulator Guest = CreateGuest(BackendError.InvalidArgument, 2, out RefusingBackend Backend);
            using (Guest.AddressSpace.Hold())
            {
                Assert.True(Guest.TryMapAnywhere(Size, MemoryProtection.ReadWrite, out ulong Address));
                Assert.Equal(Lowest + 2 * Size, Address);
            }

            Assert.Equal(new[] { Lowest, Lowest + Size, Lowest + 2 * Size }, Backend.Asked);
        }
    }
}
