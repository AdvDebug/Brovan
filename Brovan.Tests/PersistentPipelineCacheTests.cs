using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class PersistentPipelineCacheTests
    {
        private static readonly byte[] Uuid = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        private static readonly PersistentPipelineCache.DriverIdentity Driver = new PersistentPipelineCache.DriverIdentity(0x13B5, 0xA8620010, 0xD803000, Uuid);
        private const long Cap = 1 << 20;

        private static byte[] DriverData(uint vendor = 0x13B5, uint device = 0xA8620010, byte[]? uuid = null, int body = 100)
        {
            byte[] data = new byte[PersistentPipelineCache.DriverHeaderBytes + body];
            BinaryPrimitives.WriteUInt32LittleEndian(data, (uint)PersistentPipelineCache.DriverHeaderBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8), vendor);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12), device);
            (uuid ?? Uuid).CopyTo(data, 16);
            for (int i = PersistentPipelineCache.DriverHeaderBytes; i < data.Length; i++)
                data[i] = (byte)(i * 7);
            return data;
        }

        private static byte[] File(byte[] payload, uint driverVersion = 0xD803000)
        {
            byte[] file = new byte[PersistentPipelineCache.HeaderBytes + payload.Length];
            payload.CopyTo(file, PersistentPipelineCache.HeaderBytes);
            PersistentPipelineCache.WriteHeader(file, payload, driverVersion);
            return file;
        }

        [Fact]
        public void AcceptsAFileWrittenForThisDriver()
        {
            Assert.Equal(PersistentPipelineCache.Reject.None, PersistentPipelineCache.Check(File(DriverData()), Driver, Cap));
        }

        [Fact]
        public void RefusesATruncatedFile()
        {
            byte[] file = File(DriverData());
            Assert.Equal(PersistentPipelineCache.Reject.Length, PersistentPipelineCache.Check(file.AsSpan(0, file.Length - 1), Driver, Cap));
            Assert.Equal(PersistentPipelineCache.Reject.Short, PersistentPipelineCache.Check(file.AsSpan(0, 40), Driver, Cap));
        }

        [Fact]
        public void RefusesChangedBytes()
        {
            byte[] file = File(DriverData());
            file[^1] ^= 0x40;
            Assert.Equal(PersistentPipelineCache.Reject.Hash, PersistentPipelineCache.Check(file, Driver, Cap));
        }

        [Fact]
        public void RefusesAnotherFormat()
        {
            byte[] file = File(DriverData());
            file[0] ^= 1;
            Assert.Equal(PersistentPipelineCache.Reject.Magic, PersistentPipelineCache.Check(file, Driver, Cap));
            file = File(DriverData());
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(4), PersistentPipelineCache.FormatVersion + 1);
            Assert.Equal(PersistentPipelineCache.Reject.Version, PersistentPipelineCache.Check(file, Driver, Cap));
        }

        [Fact]
        public void RefusesAnotherDriverVersion()
        {
            Assert.Equal(PersistentPipelineCache.Reject.DriverVersion, PersistentPipelineCache.Check(File(DriverData(), 0xD803001), Driver, Cap));
        }

        [Fact]
        public void RefusesDataOfAnotherDevice()
        {
            byte[] otherUuid = (byte[])Uuid.Clone();
            otherUuid[15] = 99;
            Assert.Equal(PersistentPipelineCache.Reject.DriverHeader, PersistentPipelineCache.Check(File(DriverData(vendor: 0x10DE)), Driver, Cap));
            Assert.Equal(PersistentPipelineCache.Reject.DriverHeader, PersistentPipelineCache.Check(File(DriverData(device: 1)), Driver, Cap));
            Assert.Equal(PersistentPipelineCache.Reject.DriverHeader, PersistentPipelineCache.Check(File(DriverData(uuid: otherUuid)), Driver, Cap));
        }

        [Fact]
        public void RefusesAFileOverTheCap()
        {
            Assert.Equal(PersistentPipelineCache.Reject.OverCap, PersistentPipelineCache.Check(File(DriverData(body: 200)), Driver, 100));
        }

        [Fact]
        public void KeyFollowsProgramAndDevice()
        {
            ulong key = PersistentPipelineCache.FileKey(42, Driver);
            Assert.Equal(key, PersistentPipelineCache.FileKey(42, Driver));
            Assert.NotEqual(key, PersistentPipelineCache.FileKey(43, Driver));
            byte[] otherUuid = (byte[])Uuid.Clone();
            otherUuid[0] = 0;
            Assert.NotEqual(key, PersistentPipelineCache.FileKey(42, new PersistentPipelineCache.DriverIdentity(0x13B5, 0xA8620010, 0xD803000, otherUuid)));
            Assert.Equal(key, PersistentPipelineCache.FileKey(42, new PersistentPipelineCache.DriverIdentity(0x13B5, 0xA8620010, 0xD803001, Uuid)));
        }
    }
}
