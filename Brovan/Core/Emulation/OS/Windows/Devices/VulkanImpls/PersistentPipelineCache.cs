using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// Driver pipeline data that BrovVulk keeps per program and GPU between runs, so a pipeline compiled in an earlier
    /// run is a cache hit in the next one.
    /// </summary>
    internal static unsafe class PersistentPipelineCache
    {
        internal readonly struct DriverIdentity
        {
            internal readonly uint VendorId;
            internal readonly uint DeviceId;
            internal readonly uint DriverVersion;
            internal readonly byte[] CacheUuid;

            internal DriverIdentity(uint vendorId, uint deviceId, uint driverVersion, byte[] cacheUuid)
            {
                VendorId = vendorId;
                DeviceId = deviceId;
                DriverVersion = driverVersion;
                CacheUuid = cacheUuid;
            }
        }

        internal enum Reject : byte { None, Short, Magic, Version, Length, OverCap, Hash, DriverVersion, DriverHeader }

        internal const uint Magic = 0x43505642;
        internal const uint FormatVersion = 1;
        internal const int HeaderBytes = 32;
        internal const int DriverHeaderBytes = 32;
        private const long QuietMilliseconds = 5000;
        private const long LongestDelayMilliseconds = 60000;
        private const int DisposeWaitMilliseconds = 2000;
        private const long JobBytes = 4096;
        private static readonly TimeSpan TrimGrace = TimeSpan.FromSeconds(60);
        private static readonly string DirectoryPath = Path.Combine(AppContext.BaseDirectory, ".pipelinecache");

        private static readonly object DirectoryGate = new object();
        private static bool? DirectoryUsable;
        private static readonly Dictionary<string, CacheFile> Files = new Dictionary<string, CacheFile>(StringComparer.Ordinal);
        private static int TemporarySerial;

        /// <summary>What one process needs to keep caches: its host jobs and the program it runs.</summary>
        internal sealed class CacheProgram
        {
            internal readonly HostJobs Jobs;
            internal readonly ulong Key;

            internal CacheProgram(HostJobs jobs, ulong key)
            {
                Jobs = jobs;
                Key = key;
            }
        }

        // One per file path in the process, alive while a device or a job uses it. One write at a time.
        internal sealed class CacheFile
        {
            internal readonly string Path;
            internal int Users;
            internal bool Writing;

            internal CacheFile(string path) => Path = path;
        }

        // The counters and Loaded are under the entry's own lock. Cache changes only under the device lock.
        internal sealed class DeviceCache
        {
            internal readonly IntPtr Device;
            internal readonly IntPtr Instance;
            internal IntPtr Cache;
            internal IntPtr Loaded;
            internal readonly uint DriverVersion;
            internal readonly CacheFile File;
            internal int Unsaved;
            internal long LastNote;
            internal long FirstUnsaved;
            internal bool Busy;
            internal bool Released;
            internal bool Disabled;
            internal ulong SavedBytes;

            internal DeviceCache(IntPtr device, IntPtr instance, IntPtr cache, uint driverVersion, CacheFile file)
            {
                Device = device;
                Instance = instance;
                Cache = cache;
                DriverVersion = driverVersion;
                File = file;
            }

            internal List<(IntPtr, string)> CachePins => new List<(IntPtr, string)> { (Cache, "VkPipelineCache") };

            internal List<(IntPtr, string)> OwnerPins
            {
                get
                {
                    List<(IntPtr, string)> pins = new List<(IntPtr, string)> { (Device, "VkDevice") };
                    if (Instance != IntPtr.Zero)
                        pins.Add((Instance, "VkInstance"));
                    return pins;
                }
            }
        }

        internal static CacheProgram? ProgramOf(BinaryEmulator emulator)
        {
            if (!emulator.Settings.PipelineCache || emulator.WinHelper?.HostJobs is not HostJobs jobs)
                return null;

            // The image file names the program; the guest path depends on how a launcher mapped the folder.
            string? hostPath = emulator._binary?.Location;
            ulong key = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixPath(ref key, string.IsNullOrEmpty(hostPath) ? emulator.GuestImagePath ?? string.Empty : hostPath);
            return new CacheProgram(jobs, key);
        }

        internal static ulong FileKey(ulong programKey, in DriverIdentity driver)
        {
            ulong key = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixNumber(ref key, FormatVersion);
            BinaryHelpers.FnvMixNumber(ref key, programKey);
            BinaryHelpers.FnvMixNumber(ref key, driver.VendorId);
            BinaryHelpers.FnvMixNumber(ref key, driver.DeviceId);
            BinaryHelpers.FnvMixBytes(ref key, driver.CacheUuid);
            return key;
        }

        internal static void WriteHeader(Span<byte> header, ReadOnlySpan<byte> payload, uint driverVersion)
        {
            ulong hash = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixBytes(ref hash, payload);
            header.Slice(0, HeaderBytes).Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(header, Magic);
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(4), FormatVersion);
            BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(8), (ulong)payload.Length);
            BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(16), hash);
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(24), driverVersion);
        }

        // The driver trusts initial data, so only a whole file written by this format for this driver passes.
        internal static Reject Check(ReadOnlySpan<byte> file, in DriverIdentity driver, long cap)
        {
            if (file.Length < HeaderBytes + DriverHeaderBytes)
                return Reject.Short;
            if (BinaryPrimitives.ReadUInt32LittleEndian(file) != Magic)
                return Reject.Magic;
            if (BinaryPrimitives.ReadUInt32LittleEndian(file.Slice(4)) != FormatVersion)
                return Reject.Version;

            ulong length = BinaryPrimitives.ReadUInt64LittleEndian(file.Slice(8));
            if (length != (ulong)(file.Length - HeaderBytes))
                return Reject.Length;
            if (length > (ulong)cap)
                return Reject.OverCap;

            ReadOnlySpan<byte> payload = file.Slice(HeaderBytes);
            ulong hash = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixBytes(ref hash, payload);
            if (hash != BinaryPrimitives.ReadUInt64LittleEndian(file.Slice(16)))
                return Reject.Hash;
            if (BinaryPrimitives.ReadUInt32LittleEndian(file.Slice(24)) != driver.DriverVersion)
                return Reject.DriverVersion;

            uint headerSize = BinaryPrimitives.ReadUInt32LittleEndian(payload);
            if (headerSize < DriverHeaderBytes || headerSize > length
                || BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(4)) != (uint)BrovVulkConstants.VK_PIPELINE_CACHE_HEADER_VERSION_ONE
                || BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(8)) != driver.VendorId
                || BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(12)) != driver.DeviceId
                || driver.CacheUuid == null || !payload.Slice(16, VulkanStandIns.UuidSize).SequenceEqual(driver.CacheUuid))
                return Reject.DriverHeader;

            return Reject.None;
        }

        // Under the BrovVulk device lock, after the device exists.
        internal static void CreateForDevice(GenState st, IntPtr physicalDevice, IntPtr device)
        {
            if (st.PipelineCacheProgram is not CacheProgram program)
                return;

            DriverIdentity driver = VulkanStandIns.Gaps(physicalDevice).Driver;
            if (driver.CacheUuid == null)
            {
                Stats.Count(ref Stats.Unavailable);
                return;
            }

            int size = BrovVulkLayout.StructSize["VkPipelineCacheCreateInfo"];
            byte* info = stackalloc byte[size];
            new Span<byte>(info, size).Clear();
            *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
            IntPtr cache = IntPtr.Zero;
            if (BrovVulkApi.vkCreatePipelineCache(device, (IntPtr)info, IntPtr.Zero, (IntPtr)(&cache)) < 0 || cache == IntPtr.Zero)
            {
                Stats.Count(ref Stats.Unavailable);
                return;
            }

            CacheFile file = Use(Path.Combine(DirectoryPath, FileKey(program.Key, driver).ToString("x16") + ".bpc"));
            DeviceCache entry = new DeviceCache(device, st.InstanceOfDevice(device), cache, driver.DriverVersion, file);
            st.KeepPipelineCache(entry);

            // The load job reads only the file and its own new cache, so it pins only the owners.
            List<(IntPtr, string)> cachePins = new List<(IntPtr, string)>(), ownerPins = entry.OwnerPins;
            entry.Busy = true;
            st.Parks.PinHandles(ownerPins);
            Use(file);
            if (!program.Jobs.TryStart(new LoadJob(st.Parks, entry, driver, cachePins, ownerPins), JobBytes))
            {
                Unpin(st.Parks, cachePins, ownerPins);
                Release(file);
                lock (entry)
                    entry.Busy = false;
                Stats.Count(ref Stats.JobsRefused);
            }
        }

        // Under the device lock, so no in-place create uses the live cache. Vulkan wants the merge destination externally
        // synchronized, and the loaded cache has no other user yet.
        private static void Adopt(GenState st, DeviceCache entry)
        {
            IntPtr loaded;
            lock (entry)
            {
                if (entry.Busy || entry.Loaded == IntPtr.Zero)
                    return;
                // A call in flight still compiles into the live cache, and after a swap its pipelines would be missed.
                if (st.Parks.IsPinned(entry.Cache, "VkPipelineCache"))
                    return;
                loaded = entry.Loaded;
                entry.Loaded = IntPtr.Zero;
            }

            IntPtr live = entry.Cache;
            if (BrovVulkApi.vkMergePipelineCaches(entry.Device, loaded, 1, (IntPtr)(&live)) < 0)
            {
                BrovVulkApi.vkDestroyPipelineCache(entry.Device, loaded, IntPtr.Zero);
                return;
            }

            entry.Cache = loaded;
            Destroy(st, entry.Device, live);
        }

        // Under the device lock, where pipelines are registered.
        internal static void NotePipelines(DeviceCache entry, int count)
        {
            long now = Environment.TickCount64;
            lock (entry)
            {
                if (entry.Unsaved == 0)
                    entry.FirstUnsaved = now;
                entry.Unsaved += count;
                entry.LastNote = now;
            }
        }

        // At the BrovVulk ioctl entry, under the device lock: saves land between compile bursts.
        internal static void Poll(GenState st)
        {
            if (st.PipelineCacheProgram is not CacheProgram program)
                return;

            long now = Environment.TickCount64;
            foreach (DeviceCache entry in st.PipelineCaches)
            {
                if (Volatile.Read(ref entry.Loaded) != IntPtr.Zero)
                    Adopt(st, entry);
                if (Volatile.Read(ref entry.Unsaved) == 0)
                    continue;

                lock (entry)
                {
                    if (entry.Busy || entry.Disabled || entry.Unsaved == 0 || entry.Loaded != IntPtr.Zero
                        || (now - entry.LastNote < QuietMilliseconds && now - entry.FirstUnsaved < LongestDelayMilliseconds))
                        continue;
                }

                StartSave(st, program, entry);
            }
        }

        // Under the device lock, before the host destroys the device. Nothing waits here.
        internal static void ReleaseDevice(GenState st, IntPtr device)
        {
            if (!st.TryTakePipelineCache(device, out DeviceCache? entry))
                return;

            Adopt(st, entry);
            bool busy, unsaved;
            lock (entry)
            {
                entry.Released = true;
                busy = entry.Busy;
                // A save before the loaded cache is adopted would write fewer pipelines than the file holds.
                unsaved = entry.Unsaved != 0 && !entry.Disabled && entry.Loaded == IntPtr.Zero;
            }
            DropLoaded(entry);

            // A running save sees Released and saves again before it ends. A running load drops what it made.
            if (busy || !unsaved || (st.PipelineCacheProgram is CacheProgram program && StartSave(st, program, entry)))
            {
                Destroy(st, entry.Device, entry.Cache);
                Release(entry.File);
                return;
            }

            st.Parks.PinHandles(entry.OwnerPins);
            st.Parks.PinHandles(entry.CachePins);
            st.KeepRetiringPipelineCache(entry);
        }

        // At guest end, off KernelLock, when no parked call is active.
        internal static void Dispose(GenState st)
        {
            long deadline = Environment.TickCount64 + DisposeWaitMilliseconds;
            foreach (DeviceCache entry in st.PipelineCaches)
            {
                SaveAtEnd(st, entry, deadline);
                DropLoaded(entry);
                Destroy(st, entry.Device, entry.Cache);
                Release(entry.File);
            }

            foreach (DeviceCache entry in st.RetiringPipelineCaches)
            {
                SaveAtEnd(st, entry, deadline);
                DropLoaded(entry);
                Destroy(st, entry.Device, entry.Cache);
                Unpin(st.Parks, entry.CachePins, entry.OwnerPins);
                Release(entry.File);
            }
            Stats.Report();
        }

        // A load that ends after this sees Released and destroys its cache itself.
        private static void DropLoaded(DeviceCache entry)
        {
            IntPtr loaded;
            lock (entry)
            {
                entry.Released = true;
                loaded = entry.Loaded;
                entry.Loaded = IntPtr.Zero;
            }
            if (loaded != IntPtr.Zero)
                BrovVulkApi.vkDestroyPipelineCache(entry.Device, loaded, IntPtr.Zero);
        }

        private static void SaveAtEnd(GenState st, DeviceCache entry, long deadline)
        {
            lock (entry)
            {
                long left;
                while (entry.Busy && (left = deadline - Environment.TickCount64) > 0)
                    Monitor.Wait(entry, (int)left);
                if (entry.Busy)
                {
                    Stats.Count(ref Stats.SkippedAtEnd);
                    return;
                }
            }

            Adopt(st, entry);
            lock (entry)
            {
                if (entry.Unsaved == 0 || entry.Disabled || entry.Loaded != IntPtr.Zero)
                    return;
                entry.Unsaved = 0;
            }

            if (EnsureDirectory())
                Save(entry);
        }

        private static bool StartSave(GenState st, CacheProgram program, DeviceCache entry)
        {
            lock (entry)
            {
                if (entry.Busy)
                    return true;
                entry.Busy = true;
            }

            List<(IntPtr, string)> cachePins = entry.CachePins, ownerPins = entry.OwnerPins;
            st.Parks.PinHandles(ownerPins);
            st.Parks.PinHandles(cachePins);
            Use(entry.File);
            if (program.Jobs.TryStart(new SaveJob(st.Parks, entry, cachePins, ownerPins), JobBytes))
                return true;

            Unpin(st.Parks, cachePins, ownerPins);
            Release(entry.File);
            lock (entry)
            {
                entry.Busy = false;
                entry.LastNote = Environment.TickCount64;
                Monitor.PulseAll(entry);
            }
            Stats.Count(ref Stats.JobsRefused);
            return false;
        }

        // The cache goes first, so a device destroy that races the job is either deferred behind the owner pins or
        // comes after the cache is gone.
        private static void Unpin(BrovVulkParks parks, List<(IntPtr, string)> cachePins, List<(IntPtr, string)> ownerPins)
        {
            parks.UnpinHandles(cachePins);
            parks.UnpinHandles(ownerPins);
        }

        private static void Destroy(GenState st, IntPtr device, IntPtr cache)
        {
            if (!st.Parks.TryDeferDestroy(BrovVulkGenDispatch.DestroyCommands.vkDestroyPipelineCache, "VkPipelineCache", device, cache))
                BrovVulkApi.vkDestroyPipelineCache(device, cache, IntPtr.Zero);
        }

        private static CacheFile Use(string path)
        {
            lock (Files)
            {
                if (!Files.TryGetValue(path, out CacheFile? file))
                    Files.Add(path, file = new CacheFile(path));
                file.Users++;
                return file;
            }
        }

        private static void Use(CacheFile file)
        {
            lock (Files)
                file.Users++;
        }

        private static void Release(CacheFile file)
        {
            lock (Files)
            {
                if (--file.Users == 0)
                    Files.Remove(file.Path);
            }
        }

        // Off KernelLock. A directory the guest can write holds no cache.
        private static bool EnsureDirectory()
        {
            lock (DirectoryGate)
            {
                if (DirectoryUsable is bool known)
                    return known;
                DirectoryUsable = false;
                try
                {
                    Directory.CreateDirectory(DirectoryPath);
                    if (GeneralHelper.IO.IsGuestWritable(DirectoryPath))
                    {
                        Stats.Count(ref Stats.Unavailable);
                        return false;
                    }
                    SweepTemporaries();
                    DirectoryUsable = true;
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                    Utils.LogError("[BrovVulk] the pipeline cache directory is not usable: " + error.Message);
                }
                return DirectoryUsable.Value;
            }
        }

        private static void SweepTemporaries()
        {
            DateTime cutoff = DateTime.UtcNow - TrimGrace;
            foreach (FileInfo temporary in new DirectoryInfo(DirectoryPath).GetFiles("*.tmp"))
            {
                try
                {
                    if (temporary.LastWriteTimeUtc < cutoff)
                        temporary.Delete();
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                }
            }
        }

        // Off KernelLock. Returns a new cache with the file's pipelines, or zero.
        private static IntPtr Load(DeviceCache entry, in DriverIdentity driver)
        {
            string path = entry.File.Path;
            long cap = MemoryBudget.PipelineCacheFileBytes;
            byte* data = null;
            try
            {
                long length;
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                {
                    length = stream.Length;
                    // A file written under a larger budget stays for runs that have one.
                    if (length - HeaderBytes > cap)
                    {
                        Stats.Rejected(Reject.OverCap);
                        return IntPtr.Zero;
                    }
                    if (length < HeaderBytes + DriverHeaderBytes)
                    {
                        Rejected(path, Reject.Short);
                        return IntPtr.Zero;
                    }

                    data = (byte*)NativeMemory.Alloc((nuint)length);
                    stream.ReadExactly(new Span<byte>(data, (int)length));
                }

                Reject why = Check(new ReadOnlySpan<byte>(data, (int)length), driver, cap);
                if (why != Reject.None)
                {
                    Rejected(path, why);
                    return IntPtr.Zero;
                }

                int size = BrovVulkLayout.StructSize["VkPipelineCacheCreateInfo"];
                byte* info = stackalloc byte[size];
                new Span<byte>(info, size).Clear();
                *(int*)info = BrovVulkConstants.VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
                *(nuint*)(info + BrovVulkLayout.MemberOffset["VkPipelineCacheCreateInfo.initialDataSize"]) = (nuint)(length - HeaderBytes);
                *(IntPtr*)(info + BrovVulkLayout.MemberOffset["VkPipelineCacheCreateInfo.pInitialData"]) = (IntPtr)(data + HeaderBytes);
                IntPtr loaded = IntPtr.Zero;
                if (BrovVulkApi.vkCreatePipelineCache(entry.Device, (IntPtr)info, IntPtr.Zero, (IntPtr)(&loaded)) < 0 || loaded == IntPtr.Zero)
                {
                    Rejected(path, Reject.DriverHeader);
                    return IntPtr.Zero;
                }

                lock (entry)
                    entry.SavedBytes = (ulong)(length - HeaderBytes);
                Stats.Count(ref Stats.Loads);
                Stats.Count(ref Stats.LoadedBytes, length - HeaderBytes);
                Stats.Report();
                return loaded;
            }
            catch (FileNotFoundException)
            {
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                Utils.LogError("[BrovVulk] the pipeline cache was not read: " + error.Message);
            }
            finally
            {
                if (data != null)
                    NativeMemory.Free(data);
            }
            return IntPtr.Zero;
        }

        private static void Rejected(string path, Reject why)
        {
            Stats.Rejected(why);
            try
            {
                File.Delete(path);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
            }
        }

        // Off KernelLock. False leaves the pipelines counted as unsaved for the next quiet period.
        private static bool Save(DeviceCache entry)
        {
            CacheFile file = entry.File;
            nuint size = 0;
            if (BrovVulkApi.vkGetPipelineCacheData(entry.Device, entry.Cache, (IntPtr)(&size), IntPtr.Zero) < 0)
                return false;
            if (size == 0)
                return true;
            if ((ulong)size > (ulong)MemoryBudget.PipelineCacheFileBytes)
            {
                Stats.Count(ref Stats.OverCap);
                return true;
            }

            lock (entry)
            {
                if (entry.SavedBytes == size)
                    return true;
            }

            lock (file)
            {
                if (file.Writing)
                    return false;
                file.Writing = true;
            }

            nuint total = (nuint)HeaderBytes + size;
            byte* data = (byte*)NativeMemory.Alloc(total);
            string temporary = file.Path + "." + Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture) + "."
                + Interlocked.Increment(ref TemporarySerial).ToString(System.Globalization.CultureInfo.InvariantCulture) + ".tmp";
            try
            {
                nuint got = size;
                if (BrovVulkApi.vkGetPipelineCacheData(entry.Device, entry.Cache, (IntPtr)(&got), (IntPtr)(data + HeaderBytes)) != BrovVulkConstants.VK_SUCCESS)
                    return false;

                ReadOnlySpan<byte> payload = new ReadOnlySpan<byte>(data + HeaderBytes, (int)got);
                WriteHeader(new Span<byte>(data, HeaderBytes), payload, entry.DriverVersion);
                using (FileStream stream = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
                    stream.Write(new ReadOnlySpan<byte>(data, HeaderBytes + (int)got));
                File.Move(temporary, file.Path, true);

                lock (entry)
                    entry.SavedBytes = got;
                Stats.Count(ref Stats.Saves);
                Stats.Count(ref Stats.SavedBytes, (long)got);
                Trim();
                return true;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                Stats.Count(ref Stats.WriteFailed);
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception cleanup) when (cleanup is IOException || cleanup is UnauthorizedAccessException)
                {
                }
                return false;
            }
            finally
            {
                NativeMemory.Free(data);
                lock (file)
                    file.Writing = false;
            }
        }

        private static void Trim()
        {
            GeneralHelper.IO.TrimToBudget(GeneralHelper.IO.FilesToTrim(DirectoryPath, "*.bpc"), MemoryBudget.PipelineCacheDirectoryBytes, TrimGrace, static Entry =>
            {
                try
                {
                    File.Delete(Entry.Path);
                    return true;
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                    return false;
                }
            });
        }

        private abstract class CacheJob : HostJob
        {
            private readonly BrovVulkParks _parks;
            private readonly List<(IntPtr, string)> _cachePins;
            private readonly List<(IntPtr, string)> _ownerPins;
            protected readonly DeviceCache Entry;

            protected CacheJob(BrovVulkParks parks, DeviceCache entry, List<(IntPtr, string)> cachePins, List<(IntPtr, string)> ownerPins)
            {
                _parks = parks;
                Entry = entry;
                _cachePins = cachePins;
                _ownerPins = ownerPins;
            }

            protected abstract void Run();

            internal override Task RunAsync(CancellationToken Token)
            {
                try
                {
                    Run();
                }
                finally
                {
                    Unpin(_parks, _cachePins, _ownerPins);
                    Release(Entry.File);
                }
                return Task.CompletedTask;
            }

            internal override void Complete(BinaryEmulator Instance) => LogFailure();

            internal override void Discard() => LogFailure();

            private void LogFailure()
            {
                if (Failure != null)
                    Utils.LogError("[BrovVulk] a pipeline cache job failed: " + Failure.Message);
            }
        }

        private sealed class LoadJob : CacheJob
        {
            private readonly DriverIdentity _driver;

            internal LoadJob(BrovVulkParks parks, DeviceCache entry, DriverIdentity driver, List<(IntPtr, string)> cachePins, List<(IntPtr, string)> ownerPins)
                : base(parks, entry, cachePins, ownerPins) => _driver = driver;

            // The device stays pinned, so a cache loaded after a release can still be destroyed here.
            protected override void Run()
            {
                bool usable = false;
                IntPtr loaded = IntPtr.Zero;
                try
                {
                    usable = EnsureDirectory();
                    if (usable)
                        loaded = Load(Entry, _driver);
                }
                finally
                {
                    lock (Entry)
                    {
                        Entry.Disabled |= !usable;
                        if (!Entry.Released && loaded != IntPtr.Zero)
                        {
                            Entry.Loaded = loaded;
                            loaded = IntPtr.Zero;
                        }
                        Entry.Busy = false;
                        Monitor.PulseAll(Entry);
                    }
                    if (loaded != IntPtr.Zero)
                        BrovVulkApi.vkDestroyPipelineCache(Entry.Device, loaded, IntPtr.Zero);
                }
            }
        }

        private sealed class SaveJob : CacheJob
        {
            internal SaveJob(BrovVulkParks parks, DeviceCache entry, List<(IntPtr, string)> cachePins, List<(IntPtr, string)> ownerPins)
                : base(parks, entry, cachePins, ownerPins)
            {
            }

            // A device released while this job ran gets what it compiled meanwhile saved here.
            protected override void Run()
            {
                bool usable = EnsureDirectory();
                try
                {
                    while (usable)
                    {
                        int taken;
                        lock (Entry)
                        {
                            taken = Entry.Unsaved;
                            Entry.Unsaved = 0;
                        }

                        bool saved = Save(Entry);
                        lock (Entry)
                        {
                            if (!saved)
                            {
                                Entry.Unsaved += taken;
                                Entry.LastNote = Environment.TickCount64;
                                break;
                            }
                            if (Entry.Unsaved == 0 || !Entry.Released)
                                break;
                        }
                    }
                }
                finally
                {
                    lock (Entry)
                    {
                        Entry.Busy = false;
                        Entry.Disabled |= !usable;
                        Monitor.PulseAll(Entry);
                    }
                }
            }
        }

        private static class Stats
        {
            internal static long Loads;
            internal static long LoadedBytes;
            internal static long Saves;
            internal static long SavedBytes;
            internal static long OverCap;
            internal static long WriteFailed;
            internal static long JobsRefused;
            internal static long SkippedAtEnd;
            internal static long Unavailable;
            private static readonly long[] Rejects = new long[Enum.GetValues<Reject>().Length];

            private static readonly PeriodicStats Log = new PeriodicStats("BROVVULK_PIPELINE_CACHE_STATS", "Pipeline cache:", Describe);

            internal static void Count(ref long counter, long amount = 1)
            {
                if (!Log.Enabled)
                    return;
                Interlocked.Add(ref counter, amount);
                Log.ReportAfter(2000);
            }

            internal static void Rejected(Reject why) => Count(ref Rejects[(int)why]);

            // A load happens once per device, before the timed reports start.
            internal static void Report()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            private static void Describe(StringBuilder sb)
            {
                sb.Append(" loads=").Append(Interlocked.Read(ref Loads)).Append(" loadedBytes=").Append(Interlocked.Read(ref LoadedBytes))
                    .Append(" saves=").Append(Interlocked.Read(ref Saves)).Append(" savedBytes=").Append(Interlocked.Read(ref SavedBytes))
                    .Append(" overCap=").Append(Interlocked.Read(ref OverCap)).Append(" writeFailed=").Append(Interlocked.Read(ref WriteFailed))
                    .Append(" jobsRefused=").Append(Interlocked.Read(ref JobsRefused)).Append(" skippedAtEnd=").Append(Interlocked.Read(ref SkippedAtEnd))
                    .Append(" unavailable=").Append(Interlocked.Read(ref Unavailable));
                for (int i = 1; i < Rejects.Length; i++)
                {
                    long n = Interlocked.Read(ref Rejects[i]);
                    if (n != 0)
                        sb.Append(" rejected.").Append((Reject)i).Append('=').Append(n);
                }
            }
        }
    }
}
