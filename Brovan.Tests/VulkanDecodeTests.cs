using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class VulkanDecodeTests
    {
        private const string NotAllocated = "BrovVulk generic: a command buffer this layer did not allocate.";
        private const string NotRecording = "BrovVulk generic: a command for a command buffer that is not recording.";

        private static void AddId(GenState St, uint Id, IntPtr Ptr, string Type, uint Parent) =>
            St.AddGuestIds((IntPtr)(&Id), (IntPtr)(&Ptr), 1, Type, Parent);

        [Fact]
        public void CpuPipelineMetadataDoesNotDisableParking()
        {
            using GenState st = new();
            st.BeginPipelines(1);
            st.PipelineUse(0, (IntPtr)1, GenState.PipelineGraphics);
            Assert.False(st.NeedsShaderData);
            st.ShaderUse(0, (IntPtr)1, new VertexAttributeDivisor.Inputs(), 0, false);
            Assert.True(st.NeedsShaderData);
            st.DropPendingPipelines();
            Assert.False(st.NeedsShaderData);
        }

        [Theory]
        [InlineData("VkPhysicalDeviceDescriptorIndexingProperties", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES)]
        [InlineData("VkPhysicalDeviceVulkan12Properties", BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES)]
        public void PrivateStorageReservationIsConsistent(string type, int kind)
        {
            int size = BrovVulkLayout.StructSize[type];
            byte* properties = stackalloc byte[size];
            new Span<byte>(properties, size).Clear();
            string[] fields = ["maxPerStageDescriptorUpdateAfterBindStorageBuffers", "maxDescriptorSetUpdateAfterBindStorageBuffers",
                "maxPerStageUpdateAfterBindResources"];
            foreach (string field in fields)
                *(uint*)(properties + BrovVulkLayout.MemberOffset[type + "." + field]) = 500007;
            if (kind == BrovVulkConstants.VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES)
            {
                Assert.True(ShaderData.HasCapacity((IntPtr)properties, 7, true));
                Assert.False(ShaderData.HasCapacity((IntPtr)properties, 8, true));
            }
            ShaderData.Reserve((IntPtr)properties, 7, kind);
            foreach (string field in fields)
                Assert.Equal(500000u, *(uint*)(properties + BrovVulkLayout.MemberOffset[type + "." + field]));
        }

        private static void Allocate(GenState St, IntPtr Buffer)
        {
            byte* PrimaryWithoutPool = stackalloc byte[64];
            new Span<byte>(PrimaryWithoutPool, 64).Clear();
            St.AddRecordings((IntPtr)0x10, (IntPtr)PrimaryWithoutPool, (IntPtr)(&Buffer), 1);
        }

        private static string Command(GenState St, IntPtr Buffer)
        {
            try
            {
                St.BeginCommand(Buffer);
                return null;
            }
            catch (InvalidOperationException Ex)
            {
                return Ex.Message;
            }
            finally
            {
                St.FreeCallAllocs();
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void DescriptorWritesValidateTheWholeBatchBeforeApplyingLimits(bool dynamicFirst)
        {
            using GenState state = new GenState();
            IntPtr command = (IntPtr)0x500, pipeline = (IntPtr)0x600;
            IntPtr* layouts = stackalloc IntPtr[] { (IntPtr)0x100, (IntPtr)0x200 };
            IntPtr* sets = stackalloc IntPtr[] { (IntPtr)0x300, (IntPtr)0x400 };
            var offsets = BrovVulkLayout.MemberOffset;
            int stride = BrovVulkLayout.StructSize["VkWriteDescriptorSet"];
            byte* writes = stackalloc byte[2 * stride];
            new Span<byte>(writes, 2 * stride).Clear();
            byte* buffer = stackalloc byte[BrovVulkLayout.StructSize["VkDescriptorBufferInfo"]];
            new Span<byte>(buffer, BrovVulkLayout.StructSize["VkDescriptorBufferInfo"]).Clear();
            for (int i = 0; i < 2; i++)
            {
                bool tracked = i == 0 && dynamicFirst;
                uint type = (uint)(tracked ? BrovVulkConstants.VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC : BrovVulkConstants.VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER);
                state.SetSetLayout(layouts[i], new GenState.SetLayoutShape
                {
                    Bindings = [new(0, 1, type, tracked ? 0u : uint.MaxValue)],
                    First = [0],
                    Dynamic = tracked ? 1u : 0u,
                });
                byte* write = writes + i * stride;
                *(IntPtr*)(write + offsets["VkWriteDescriptorSet.dstSet"]) = sets[i];
                *(uint*)(write + offsets["VkWriteDescriptorSet.descriptorCount"]) = 1;
                *(uint*)(write + offsets["VkWriteDescriptorSet.descriptorType"]) = type;
                *(byte**)(write + offsets["VkWriteDescriptorSet.pBufferInfo"]) = buffer;
            }

            byte* info = stackalloc byte[128];
            new Span<byte>(info, 128).Clear();
            *(IntPtr**)(info + offsets["VkDescriptorSetAllocateInfo.pSetLayouts"]) = layouts;
            state.AddSets((IntPtr)0x10, (IntPtr)info, (IntPtr)sets, 2);
            *(uint*)(info + offsets["VkPipelineLayoutCreateInfo.setLayoutCount"]) = 2;
            *(IntPtr**)(info + offsets["VkPipelineLayoutCreateInfo.pSetLayouts"]) = layouts;
            state.SetPipelineLayoutSets(pipeline, (IntPtr)info);
            Allocate(state, command);
            state.BeginRecording(command, IntPtr.Zero, true);

            uint offset = 1;
            IntPtr given = (IntPtr)(&offset);
            IntPtr handles = (IntPtr)sets;
            IntPtr batch = (IntPtr)writes;
            void Bind() => state.CheckBindDescriptorSets(command, 1, pipeline, 0, 2, handles, dynamicFirst ? 1u : 0u, given);
            uint* last = (uint*)(writes + stride + offsets["VkWriteDescriptorSet.dstBinding"]);
            *last = 7;
            Assert.Throws<InvalidOperationException>(() => state.CheckDescriptorUpdates(2, batch, 0, IntPtr.Zero));
            if (dynamicFirst)
                Assert.Throws<InvalidOperationException>(Bind);
            *last = 0;
            Assert.True(state.CheckDescriptorUpdates(2, batch, 0, IntPtr.Zero));
            Bind();
        }

        [Fact]
        public void CommandFollowsItsOwnRecording()
        {
            using GenState St = new GenState();
            IntPtr A = (IntPtr)0x1000, B = (IntPtr)0x2000;
            Assert.Equal(NotAllocated, Command(St, A));
            Allocate(St, A);
            Allocate(St, B);
            Assert.Equal(NotRecording, Command(St, A));
            St.BeginRecording(A, IntPtr.Zero, true);
            Assert.Null(Command(St, A));
            Assert.Null(Command(St, A));
            Assert.Equal(NotRecording, Command(St, B));
            St.BeginRecording(B, IntPtr.Zero, true);
            Assert.Null(Command(St, B));
            Assert.Null(Command(St, A));
            St.EndRecording(A);
            Assert.Equal(NotRecording, Command(St, A));
            Assert.Null(Command(St, B));
        }

        [Fact]
        public void ReallocatedBufferStartsOver()
        {
            using GenState St = new GenState();
            IntPtr A = (IntPtr)0x1000;
            Allocate(St, A);
            St.BeginRecording(A, IntPtr.Zero, true);
            Assert.Null(Command(St, A));
            Allocate(St, A);
            Assert.Equal(NotRecording, Command(St, A));
        }

        [Fact]
        public void ForgottenBufferHasNoRecording()
        {
            using GenState St = new GenState();
            IntPtr A = (IntPtr)0x1000;
            uint Id = BrovVulkGenDispatch.GuestIdBase + 1;
            AddId(St, Id, A, "VkCommandBuffer", 0);
            Allocate(St, A);
            St.BeginRecording(A, IntPtr.Zero, true);
            Assert.Null(Command(St, A));
            St.Forget(Id);
            Assert.Equal(NotAllocated, Command(St, A));
        }

        [Fact]
        public void RandomRecordingsMatchAModel()
        {
            using GenState St = new GenState();
            Random Rng = new Random(20240);
            const int Buffers = 6;
            const int Absent = 0, Initial = 1, Recording = 2, Executable = 3;
            int[] Model = new int[Buffers];
            for (int Step = 0; Step < 40000; Step++)
            {
                int k = Rng.Next(Buffers);
                IntPtr Buffer = (IntPtr)(0x1000 * (k + 1));
                uint Id = BrovVulkGenDispatch.GuestIdBase + 1 + (uint)k;
                switch (Rng.Next(12))
                {
                    case 0:
                        if (Model[k] == Absent)
                            AddId(St, Id, Buffer, "VkCommandBuffer", 0);
                        Allocate(St, Buffer);
                        Model[k] = Initial;
                        break;
                    case 1:
                        if (Model[k] != Absent)
                        {
                            St.Forget(Id);
                            Model[k] = Absent;
                        }
                        break;
                    case 2:
                        if (Model[k] != Absent)
                        {
                            St.BeginRecording(Buffer, IntPtr.Zero, true);
                            Model[k] = Recording;
                        }
                        break;
                    case 3:
                        if (Model[k] == Recording)
                        {
                            St.EndRecording(Buffer);
                            Model[k] = Executable;
                        }
                        break;
                    case 4:
                        St.ResetRecording(Buffer);
                        if (Model[k] != Absent)
                            Model[k] = Initial;
                        break;
                    default:
                        string Expected = Model[k] == Absent ? NotAllocated : Model[k] == Recording ? null : NotRecording;
                        Assert.Equal(Expected, Command(St, Buffer));
                        break;
                }
            }
        }

        private static void SeedGaps(IntPtr Physical, uint PushConstantBytes)
        {
            const System.Reflection.BindingFlags PrivateStatic = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
            object Table = typeof(VulkanStandIns).GetField("GapsByDevice", PrivateStatic).GetValue(null);
            Dictionary<IntPtr, VulkanStandIns.DeviceGaps> Gaps = (Dictionary<IntPtr, VulkanStandIns.DeviceGaps>)Table;
            lock (typeof(VulkanStandIns).GetField("Lock", PrivateStatic).GetValue(null))
                Gaps[Physical] = new VulkanStandIns.DeviceGaps
                {
                    MaxPushConstantsSize = PushConstantBytes,
                    MemoryTypeFlags = new uint[] { BrovVulkConstants.VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, 0 }
                };
        }

        [Theory]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_TRANSFER_SRC_BIT, true)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, true)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | BrovVulkConstants.VK_BUFFER_USAGE_INDEX_BUFFER_BIT, true)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT, true)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_TRANSFER_SRC_BIT | BrovVulkConstants.VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, false)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_TRANSFER_DST_BIT, false)]
        [InlineData(BrovVulkConstants.VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT, false)]
        [InlineData(0, false)]
        public void UploadNeedsAKnownReadOnlyBinding(int usage, bool eligible)
        {
            using GenState state = new GenState();
            IntPtr device = (IntPtr)0x5200, buffer = (IntPtr)0x5300, memory = (IntPtr)0x5400;
            IntPtr physical = (IntPtr)0x7E570C00;
            SeedGaps(physical, 128);
            state.SetDevicePhysical(device, physical);
            uint id = state.Register(memory, "VkDeviceMemory", 0);
            state.SetMemory(device, id, 4096, 0, true);
            state.AddMapping(id, IntPtr.Zero, 0x10000, 0, 4096, false, false, 1);
            Assert.True(state.TryGetMapping(id, out GenState.MapEntry mapping));
            Assert.False(mapping.UploadOnly);

            byte* info = stackalloc byte[BrovVulkLayout.StructSize["VkBufferCreateInfo"]];
            new Span<byte>(info, BrovVulkLayout.StructSize["VkBufferCreateInfo"]).Clear();
            *(int*)(info + BrovVulkLayout.MemberOffset["VkBufferCreateInfo.usage"]) = usage;
            state.SetBuffer(device, buffer, (IntPtr)info);
            state.HoldMemory(device, buffer, "VkBuffer", memory);
            Assert.Equal(eligible, mapping.UploadOnly);
            state.RemoveMapping(id);
            state.AllowDeviceWrites(null, id);
            state.HoldMemory(device, buffer, "VkBuffer", memory);
            Assert.False(mapping.UploadOnly);
        }

        [Fact]
        public void UntrackedBindingsExcludeCurrentAndFutureAllocations()
        {
            using GenState state = new GenState();
            IntPtr device = (IntPtr)0x5500, buffer = (IntPtr)0x5600, memory = (IntPtr)0x5700;
            IntPtr physical = (IntPtr)0x7E570D00;
            SeedGaps(physical, 128);
            state.SetDevicePhysical(device, physical);
            int size = BrovVulkLayout.StructSize["VkBufferCreateInfo"];
            byte* info = stackalloc byte[size];
            new Span<byte>(info, size).Clear();
            *(int*)(info + BrovVulkLayout.MemberOffset["VkBufferCreateInfo.usage"]) = BrovVulkConstants.VK_BUFFER_USAGE_VERTEX_BUFFER_BIT;
            state.SetBuffer(device, buffer, (IntPtr)info);

            for (int pass = 0; pass < 4; pass++)
            {
                uint id = state.Register(memory, "VkDeviceMemory", 0);
                state.SetMemory(device, id, 4096, pass == 0 ? 1u : 0u, pass != 1);
                state.HoldMemory(device, buffer, "VkBuffer", memory);
                state.AddMapping(id, IntPtr.Zero, 0x10000, 0, 4096, false, false, 1);
                Assert.True(state.TryGetMapping(id, out GenState.MapEntry mapping));
                Assert.Equal(pass == 2, mapping.UploadOnly);
                state.RemoveMapping(id);
                if (pass == 2)
                    state.UntrackedMemoryBind(null);
                Assert.False(mapping.UploadOnly);
                state.Forget(id);
            }
        }

        private static bool PushConstantsFit(GenState St, uint HandleId, uint Offset, uint Size)
        {
            try
            {
                St.Lookup(HandleId, "VkPipelineLayout");
                St.CheckPushConstants(Offset, Size);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            finally
            {
                St.FreeCallAllocs();
            }
        }

        [Fact]
        public void LimitsFollowTheDeviceOfTheCall()
        {
            IntPtr PhysicalA = (IntPtr)0x7E570A00, PhysicalB = (IntPtr)0x7E570B00;
            SeedGaps(PhysicalA, 128);
            SeedGaps(PhysicalB, 64);

            using GenState St = new GenState();
            uint Base = BrovVulkGenDispatch.GuestIdBase;
            uint Device1 = Base + 1, Layout1 = Base + 2, Device2 = Base + 3, Layout2 = Base + 4;
            IntPtr DevicePtr1 = (IntPtr)0x5000, DevicePtr2 = (IntPtr)0x6000;
            AddId(St, Device1, DevicePtr1, "VkDevice", 0);
            AddId(St, Layout1, (IntPtr)0x5100, "VkPipelineLayout", Device1);
            AddId(St, Device2, DevicePtr2, "VkDevice", 0);
            AddId(St, Layout2, (IntPtr)0x6100, "VkPipelineLayout", Device2);

            Assert.False(PushConstantsFit(St, Layout1, 0, 1));
            Assert.True(PushConstantsFit(St, Layout1, 0, 0));

            St.SetDevicePhysical(DevicePtr1, PhysicalA);
            St.SetDevicePhysical(DevicePtr2, PhysicalB);
            for (int Round = 0; Round < 3; Round++)
            {
                Assert.True(PushConstantsFit(St, Layout1, 0, 128));
                Assert.True(PushConstantsFit(St, Layout1, 64, 64));
                Assert.False(PushConstantsFit(St, Layout1, 1, 128));
                Assert.False(PushConstantsFit(St, Layout1, 129, 0));
                Assert.True(PushConstantsFit(St, Layout2, 0, 64));
                Assert.False(PushConstantsFit(St, Layout2, 0, 65));
            }

            St.SetDevicePhysical(DevicePtr1, PhysicalB);
            Assert.False(PushConstantsFit(St, Layout1, 0, 128));
            Assert.True(PushConstantsFit(St, Layout1, 0, 64));

            St.Forget(Device1);
            AddId(St, Device1, DevicePtr1, "VkDevice", 0);
            AddId(St, Layout1, (IntPtr)0x5100, "VkPipelineLayout", Device1);
            Assert.False(PushConstantsFit(St, Layout1, 0, 1));
            Assert.True(PushConstantsFit(St, Layout2, 0, 64));
            St.SetDevicePhysical(DevicePtr1, PhysicalA);
            Assert.True(PushConstantsFit(St, Layout1, 0, 128));
        }

        private static bool IsPlain(int Sid, int Depth = 0)
        {
            // A sampler's border color is rewritten after the decode.
            if (Depth > 8 || BrovVulkStructMeta.STypes[Sid] == (uint)BrovVulkConstants.VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO)
                return false;
            foreach (BvkM Member in BrovVulkStructMeta.Members[Sid])
            {
                switch (Member.Kind)
                {
                    case BvkMK.Scalar:
                    case BvkMK.PNext:
                    case BvkMK.Ignore:
                        break;
                    case BvkMK.StructValue:
                        if (!IsPlain(Member.Sub, Depth + 1))
                            return false;
                        break;
                    default:
                        return false;
                }
            }
            return true;
        }

        private static void BuildWire(int Sid, Random Rng, List<byte> Wire)
        {
            foreach (BvkM Member in BrovVulkStructMeta.Members[Sid])
            {
                if (Member.Kind == BvkMK.Scalar)
                {
                    for (int k = 0; k < Member.Size; k++)
                        Wire.Add((byte)Rng.Next(256));
                }
                else if (Member.Kind == BvkMK.PNext)
                {
                    Wire.AddRange(new byte[4]);
                }
                else if (Member.Kind == BvkMK.StructValue)
                {
                    BuildWire(Member.Sub, Rng, Wire);
                }
            }
        }

        private static bool Expect(int Sid, byte[] Wire, int Length, ref int Pos, Span<byte> Image)
        {
            foreach (BvkM Member in BrovVulkStructMeta.Members[Sid])
            {
                if (Member.Kind == BvkMK.Scalar)
                {
                    if (Member.Size > Length - Pos)
                        return false;
                    Wire.AsSpan(Pos, Member.Size).CopyTo(Image.Slice(Member.Offset));
                    Pos += Member.Size;
                }
                else if (Member.Kind == BvkMK.PNext)
                {
                    if (4 > Length - Pos)
                        return false;
                    Pos += 4;
                    Image.Slice(Member.Offset, 8).Clear();
                }
                else if (Member.Kind == BvkMK.StructValue)
                {
                    if (!Expect(Member.Sub, Wire, Length, ref Pos, Image.Slice(Member.Offset)))
                        return false;
                }
            }
            return true;
        }

        [Fact]
        public void ForgettingAHandleForgetsWhatWasMadeFromIt()
        {
            using GenState St = new GenState();
            uint Device = St.Register((IntPtr)0x1000, "VkBuffer", 0);
            uint First = BrovVulkGenDispatch.GuestIdBase, Far = BrovVulkGenDispatch.GuestIdBase + (1u << 20);
            List<uint> Pools = new List<uint>();
            for (int k = 0; k < 600; k++)
                Pools.Add(St.Register((IntPtr)(0x2000 + k * 16), "VkDescriptorPool", Device));
            for (uint k = 0; k < 600; k++)
            {
                AddId(St, First + k, (IntPtr)(0x100000 + k * 16), "VkDescriptorSet", Pools[(int)k % 3]);
                AddId(St, Far + k * 4096, (IntPtr)(0x200000 + k * 16), "VkDescriptorSet", Pools[(int)k % 3]);
            }

            St.Forget(First + 3);
            St.Forget(Far + 597 * 4096);
            St.ForgetChildren(Pools[0]);
            Assert.Equal("VkDescriptorPool", St.TypeOf(Pools[0]));
            for (uint k = 0; k < 600; k++)
            {
                string? Wanted = k % 3 == 0 ? null : "VkDescriptorSet";
                Assert.Equal(Wanted, St.TypeOf(First + k));
                Assert.Equal(Wanted, St.TypeOf(Far + k * 4096));
                Assert.Equal(k % 3 == 0 ? 0 : First + k, St.IdOf((IntPtr)(0x100000 + k * 16), "VkDescriptorSet"));
            }

            AddId(St, First + 3, (IntPtr)0x300000, "VkDescriptorSet", Pools[0]);
            Assert.Equal((IntPtr)0x300000, St.Lookup(First + 3, "VkDescriptorSet"));
            St.Forget(Pools[1]);
            Assert.Null(St.TypeOf(First + 1));
            Assert.Equal("VkDescriptorSet", St.TypeOf(First + 2));
            St.Forget(Device);
            Assert.All(Pools, Id => Assert.Null(St.TypeOf(Id)));
            Assert.Null(St.TypeOf(First + 2));
            Assert.Null(St.TypeOf(Far + 2 * 4096));
        }

        [Fact]
        public unsafe void AFailedQueuedBatchRefusesTheRecordingFromBefore()
        {
            BrovVulkDevice Device = new BrovVulkDevice();
            GenState St = Device.GenState;
            NoGuest Guest = new NoGuest();
            IntPtr Buffer = (IntPtr)0x5000;
            IntPtr* Buffers = stackalloc IntPtr[1] { Buffer };
            byte* Info = stackalloc byte[64];
            new Span<byte>(Info, 64).Clear();
            St.AddRecordings((IntPtr)0x1000, (IntPtr)Info, (IntPtr)Buffers, 1);
            uint Id = St.Register(Buffer, "VkCommandBuffer", 0);
            St.BeginRecording(Buffer, IntPtr.Zero, true);
            St.EndRecording(Buffer);
            St.CollectSubmitted(Buffer, new List<IntPtr>());

            // A draw outside a recording fails.
            uint[] Words = new uint[1024];
            Words[0] = BrovVulkDevice.BatchId;
            Words[1] = (uint)(Words.Length - 2) * 4;
            Words[2] = 1;
            Words[3] = (uint)Array.IndexOf(BrovVulkApi.CommandNames, "vkCmdDraw");
            Words[4] = Id;
            DeviceData Data = new DeviceData { InputBuffer = MemoryMarshal.AsBytes(Words.AsSpan()).ToArray(), InputLength = (uint)Words.Length * 4 };
            if (!Device.TryReplayLater(ref Data, Guest))
                return;

            Assert.Equal(new byte[4], Data.OutputBuffer);
            DeviceData Next = new DeviceData { InputBuffer = new byte[] { 0xF0, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0 }, InputLength = 8 };
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Device.HandleIoctl(0x80002004, ref Next, Guest));
            Assert.Throws<InvalidOperationException>(() => St.CollectSubmitted(Buffer, new List<IntPtr>()));

            St.BeginRecording(Buffer, IntPtr.Zero, true);
            St.EndRecording(Buffer);
            St.CollectSubmitted(Buffer, new List<IntPtr>());
            Assert.True(Device.ReleaseHostMemory());
        }

        private sealed class NoGuest : IGuestMemory
        {
            public bool IsRegionMapped(ulong Address, ulong Size) => false;
            public bool ReadMemory(ulong Address, Span<byte> Destination) => false;
            public bool WriteMemory(ulong Address, ReadOnlySpan<byte> Source) => false;
            public IntPtr GetHostPointer(ulong Address, ulong Size) => IntPtr.Zero;
            public bool RebackRegionWithHostMemory(ulong BaseAddress, ulong Size, IntPtr HostPointer) => false;
            public bool RestoreRegionBacking(ulong BaseAddress, ulong Size) => false;
            public LogFlags GuestLogFlags => 0;
            public void TriggerEventMessage(string Message, LogFlags Flags) { }
            public FrameStats Frames => null!;
            public IntPtr EnsureHostWindowHandle(ulong GuestHwnd, out object Hold) { Hold = null!; return IntPtr.Zero; }
            public void BeginHostPresentation(object Hold) { }
            public void ReleaseHostWindowHold(object Hold) { }
            public DpiAwareness GetHostWindowAwareness(object Hold) => default;
            public IntPtr HostXcbConnection() => IntPtr.Zero;
            public bool TryShareGpuObject(GpuShareKind Kind, SafeHandle Host, object Source, bool NtSharing, out uint GlobalHandle, out object Hold) { GlobalHandle = 0; Hold = null!; return false; }
            public ulong OpenGpuShareHandle(object Hold, uint Access) => 0;
            public object? ReferenceGpuShare(GpuShareKind Kind, ulong GuestValue, bool NtHandle, out SafeHandle? Host, out object? Source, out uint GlobalHandle) { Host = null; Source = null; GlobalHandle = 0; return null; }
            public void ReleaseGpuShare(object Hold) { }
        }

        [Fact]
        public void QueuedBatchesKeepTheirOrderAndBudget()
        {
            object Device = new object();
            List<int> Ran = new List<int>();
            BrovVulkReplay Replay = null!;
            void RunNext()
            {
                lock (Device)
                {
                    if (Replay.TryTake(true, out BrovVulkReplay.Batch Next))
                        Ran.Add(Next.PayloadLength);
                }
            }

            Replay = new BrovVulkReplay(RunNext);
            if (!Replay.TryAdd(new BrovVulkReplay.Batch(0, new byte[8], 0, null!), true))
                return;
            for (int k = 1; k < 1000; k++)
            {
                Assert.True(Replay.TryAdd(new BrovVulkReplay.Batch(0, new byte[8], k, null!), true));
                if (k % 100 == 0)
                {
                    lock (Device)
                    {
                        while (Replay.TryTake(false, out BrovVulkReplay.Batch Next))
                            Ran.Add(Next.PayloadLength);
                        Assert.Equal(Enumerable.Range(0, k + 1), Ran);
                    }
                }
            }

            lock (Device)
            {
                byte[] Large = new byte[1 << 20];
                int Added = 0;
                while (Replay.TryAdd(new BrovVulkReplay.Batch(0, Large, -1, null!), true))
                    Added++;
                Assert.InRange(Added, 1, Brovan.Core.Settings.MemoryBudget.VulkanReplayBytes >> 20);
                Replay.Stop();
                Assert.False(Replay.TryTake(false, out _));
                Assert.False(Replay.TryAdd(new BrovVulkReplay.Batch(0, Large, 0, null!), true));
                Assert.DoesNotContain(-1, Ran);
            }
        }

        [Fact]
        public void PlainStructsDecodeByteForByte()
        {
            using GenState St = new GenState();
            GenReader Reader = new GenReader();
            Random Rng = new Random(4242);
            int Compared = 0, Cut = 0, Structs = 0;
            List<byte> Bytes = new List<byte>();
            for (int Sid = 0; Sid < BrovVulkStructMeta.Members.Length; Sid++)
            {
                if (!IsPlain(Sid))
                    continue;
                Structs++;
                int Size = BrovVulkStructMeta.Sizes[Sid];
                byte[] Actual = new byte[Size + 16], Wanted = new byte[Size + 16];
                for (int Round = 0; Round < 12; Round++)
                {
                    Bytes.Clear();
                    BuildWire(Sid, Rng, Bytes);
                    int Lead = Rng.Next(4);
                    byte[] Wire = new byte[Lead + Bytes.Count];
                    Bytes.CopyTo(Wire, Lead);
                    int Length = Round < 6 ? Bytes.Count : Rng.Next(Bytes.Count + 1);
                    Actual.AsSpan().Fill(0xCC);
                    Wanted.AsSpan().Fill(0xCC);
                    int Pos = 0;
                    bool Whole = Expect(Sid, Bytes.ToArray(), Length, ref Pos, Wanted.AsSpan(8));
                    Reader.Reset(Wire, Lead, Length);
                    bool Overran = false;
                    try
                    {
                        fixed (byte* Into = Actual)
                            BrovVulkGenStruct.RebuildAt(Sid, Reader, St, (IntPtr)(Into + 8));
                    }
                    catch (IndexOutOfRangeException)
                    {
                        Overran = true;
                    }
                    catch (InvalidOperationException)
                    {
                        // A struct's own value checks refused the random values.
                        continue;
                    }
                    finally
                    {
                        St.FreeCallAllocs();
                    }

                    Assert.Equal(!Whole, Overran);
                    Assert.True(Wanted.AsSpan().SequenceEqual(Actual), $"struct {Sid} with {Length} of {Bytes.Count} wire bytes, first difference at {Wanted.AsSpan().CommonPrefixLength(Actual) - 8}");
                    if (Whole)
                    {
                        Assert.Equal(Length - Pos, Reader.Remaining);
                        Compared++;
                    }
                    else
                    {
                        Cut++;
                    }
                }
            }

            Assert.True(Structs > 100, $"only {Structs} plain structs");
            Assert.True(Compared > Structs * 5, $"only {Compared} whole decodes of {Structs} structs");
            Assert.True(Cut > Structs, $"only {Cut} cut decodes of {Structs} structs");
        }
    }
}
