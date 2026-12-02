/* Appended to uc.c. Arch-neutral half of the Brovan extensions: the address
 * reservation, the arena that pins uc/tcg_ctx, and the exported entry points.
 * Everything that needs TCGContext or TranslationBlock lives in
 * brovan_uc_tcg.inc.c and is reached through uc->brov. */

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#endif

/* Address of an object in our own image. Slot contents are stored relative to
 * this rather than to the module base, so no OS module-lookup is needed and the
 * delta stays constant however the loader places the library. */
static const char brov_image_anchor_obj = 0;

static struct {
    uint8_t *base;
    uint64_t size;
    uint32_t slot_count;
    uint8_t *arena;
    size_t arena_used;
    uint64_t retire_limit;
    bool active;
    bool cache_requested;
    bool strict_audit;
} g_brov;

static bool brov_os_reserve(void *want, uint64_t size, void **got)
{
#ifdef _WIN32
    void *p = VirtualAlloc(want, (SIZE_T)size, MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p || (want && p != want)) {
        if (p) {
            VirtualFree(p, 0, MEM_RELEASE);
        }
        return false;
    }
    *got = p;
    return true;
#else
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    void *p;

    /* MAP_FIXED would silently unmap whatever is already there, and
     * MAP_FIXED_NOREPLACE needs Linux 4.17 which Android kernels predate, so
     * fall back to a hint and check what we actually got. */
    if (want) {
        p = mmap(want, (size_t)size, PROT_NONE, flags | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) {
            p = mmap(want, (size_t)size, PROT_NONE, flags, -1, 0);
        }
    } else {
        p = mmap(NULL, (size_t)size, PROT_NONE, flags, -1, 0);
    }

    if (p == MAP_FAILED) {
        return false;
    }
    if (want && p != want) {
        munmap(p, (size_t)size);
        return false;
    }
    *got = p;
    return true;
#endif
}

static void brov_os_release(void *base, uint64_t size)
{
#ifdef _WIN32
    (void)size;
    VirtualFree(base, 0, MEM_RELEASE);
#else
    munmap(base, (size_t)size);
#endif
}

static bool brov_os_commit_rw(void *addr, uint64_t size)
{
#ifdef _WIN32
    return VirtualAlloc(addr, (SIZE_T)size, MEM_COMMIT, PAGE_READWRITE) != NULL;
#else
    return mprotect(addr, (size_t)size, PROT_READ | PROT_WRITE) == 0;
#endif
}

bool brov_commit_rwx(void *addr, uint64_t size)
{
#ifdef _WIN32
    /* Left reserved on Windows: the vectored handler installed by
     * alloc_code_gen_buffer() commits code pages on first touch. */
    (void)addr;
    (void)size;
    return true;
#else
    return mprotect(addr, (size_t)size, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
#endif
}

/* Load bcrypt at runtime to avoid a link dependency. */
static bool brov_os_random(void *buf, size_t len)
{
#ifdef _WIN32
    typedef LONG(WINAPI * brov_gen_random_fn)(void *, unsigned char *, ULONG, ULONG);
    static brov_gen_random_fn gen;

    if (!gen) {
        HMODULE bcrypt = LoadLibraryExW(L"bcrypt.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (bcrypt) {
            gen = (brov_gen_random_fn)GetProcAddress(bcrypt, "BCryptGenRandom");
        }
    }
    /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */
    return gen && len <= 0xffffffffu && gen(NULL, (unsigned char *)buf, (ULONG)len, 2) == 0;
#else
    unsigned char *p = (unsigned char *)buf;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        return false;
    }
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            close(fd);
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    close(fd);
    return true;
#endif
}

/* Cache reload needs the exact saved base. The low range fits 39-bit Android VA. */
static const struct {
    uint64_t lo;
    uint64_t hi;
} brov_random_windows[] = {
    { 0x0000100000000000ull, 0x0000700000000000ull },
    { 0x0000000200000000ull, 0x0000004000000000ull },
};

static const uint64_t brov_legacy_bases[] = {
    0x0000100000000000ull,
    0x0000004000000000ull,
    0x0000000200000000ull,
};

#define BROV_RESERVE_ALIGN 0x10000ull
#define BROV_RESERVE_TRIES 16

static bool brov_is_legacy_base(uint64_t base)
{
    size_t i;

    for (i = 0; i < sizeof(brov_legacy_bases) / sizeof(brov_legacy_bases[0]); i++) {
        if (brov_legacy_bases[i] == base) {
            return true;
        }
    }
    return false;
}

static bool brov_reserve_random(uint64_t lo, uint64_t hi, uint64_t avoid, uint64_t size, void **got)
{
    uint64_t slots;
    int i;

    if (hi <= lo || size > hi - lo) {
        return false;
    }
    slots = (hi - lo - size) / BROV_RESERVE_ALIGN + 1;

    for (i = 0; i < BROV_RESERVE_TRIES; i++) {
        uint64_t r, base;

        if (!brov_os_random(&r, sizeof(r))) {
            return false;
        }
        base = lo + (r % slots) * BROV_RESERVE_ALIGN;
        if (base == avoid || brov_is_legacy_base(base)) {
            continue;
        }
        if (brov_os_reserve((void *)(uintptr_t)base, size, got)) {
            return true;
        }
    }
    return false;
}

static bool brov_reserve_somewhere(uint64_t wanted, uint64_t size, void **got)
{
    size_t i;

    if (wanted && !brov_is_legacy_base(wanted) && brov_os_reserve((void *)(uintptr_t)wanted, size, got)) {
        return true;
    }

    for (i = 0; i < sizeof(brov_random_windows) / sizeof(brov_random_windows[0]); i++) {
        if (brov_reserve_random(brov_random_windows[i].lo, brov_random_windows[i].hi, wanted, size, got)) {
            return true;
        }
    }

    return brov_os_reserve(NULL, size, got);
}

uintptr_t brov_image_base(void)
{
    return (uintptr_t)&brov_image_anchor_obj;
}

/* Where this library is actually mapped. The audit needs real bounds: guessing a
 * window around the anchor flags ordinary constants as image pointers whenever the
 * code buffer happens to land near the library, which is the common case on
 * Android. */
bool brov_image_range(uint64_t *lo, uint64_t *hi)
{
    uintptr_t anchor = (uintptr_t)&brov_image_anchor_obj;

#ifdef _WIN32
    MEMORY_BASIC_INFORMATION info;

    if (VirtualQuery((LPCVOID)anchor, &info, sizeof(info)) == sizeof(info) && info.AllocationBase) {
        const uint8_t *base = (const uint8_t *)info.AllocationBase;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;

        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage) {
                *lo = (uint64_t)(uintptr_t)base;
                *hi = *lo + nt->OptionalHeader.SizeOfImage;
                return true;
            }
        }
    }
    return false;
#else
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512];
    char owner[256];
    bool found = false;

    if (!maps) {
        return false;
    }

    owner[0] = 0;
    while (fgets(line, sizeof(line), maps)) {
        unsigned long long start, end;
        char path[256];
        int fields;

        path[0] = 0;
        fields = sscanf(line, "%llx-%llx %*s %*s %*s %*s %255s", &start, &end, path);
        if (fields < 2) {
            continue;
        }

        if (!found) {
            if (anchor < start || anchor >= end) {
                continue;
            }
            /* Anonymous mapping: nothing to extend over, take this range alone. */
            if (!path[0]) {
                *lo = start;
                *hi = end;
                fclose(maps);
                return true;
            }
            snprintf(owner, sizeof(owner), "%s", path);
            *lo = start;
            *hi = end;
            found = true;
            continue;
        }

        /* The library spans several segments; keep extending while they belong to it. */
        if (path[0] && strcmp(path, owner) == 0 && start <= *hi) {
            *hi = end;
        } else if (start > *hi) {
            break;
        }
    }

    fclose(maps);

    if (found) {
        /* The first segment may not be the lowest one, so sweep again for the start. */
        maps = fopen("/proc/self/maps", "r");
        if (maps) {
            while (fgets(line, sizeof(line), maps)) {
                unsigned long long start, end;
                char path[256];

                path[0] = 0;
                if (sscanf(line, "%llx-%llx %*s %*s %*s %*s %255s", &start, &end, path) >= 3 &&
                    strcmp(path, owner) == 0 && start < *lo) {
                    *lo = start;
                }
            }
            fclose(maps);
        }
    }

    return found;
#endif
}

uint64_t brov_hash_bytes(const void *data, size_t len, uint64_t seed)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed ^ ((uint64_t)len * 0x9e3779b97f4a7c15ULL);
    uint64_t k;

    while (len >= 8) {
        memcpy(&k, p, 8);
        k *= 0xff51afd7ed558ccdULL;
        k ^= k >> 33;
        h ^= k;
        h *= 0xc4ceb9fe1a85ec53ULL;
        h = (h << 31) | (h >> 33);
        p += 8;
        len -= 8;
    }
    if (len) {
        k = 0;
        memcpy(&k, p, len);
        k *= 0xff51afd7ed558ccdULL;
        h ^= k;
        h *= 0xc4ceb9fe1a85ec53ULL;
    }

    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

bool brov_reservation(uint64_t *base, uint64_t *size, uint32_t *slot_count)
{
    if (!g_brov.active) {
        return false;
    }
    if (base) {
        *base = (uint64_t)(uintptr_t)g_brov.base;
    }
    if (size) {
        *size = g_brov.size;
    }
    if (slot_count) {
        *slot_count = g_brov.slot_count;
    }
    return true;
}

bool brov_cache_requested(void)
{
    return g_brov.active && g_brov.cache_requested;
}

bool brov_strict_audit(void)
{
    return g_brov.strict_audit;
}

uint64_t brov_arena_offset(const void *p)
{
    if (!g_brov.active || (const uint8_t *)p < g_brov.arena ||
        (const uint8_t *)p >= g_brov.arena + BROV_ARENA_SIZE) {
        return (uint64_t)-1;
    }
    return (uint64_t)((const uint8_t *)p - g_brov.base);
}

uint64_t brov_arena_used(void)
{
    return (uint64_t)g_brov.arena_used;
}

static void *brov_arena_alloc(size_t size)
{
    size_t aligned = (size + 63u) & ~(size_t)63u;
    void *p;

    if (!g_brov.active || g_brov.arena_used + aligned > BROV_ARENA_SIZE) {
        return NULL;
    }
    p = g_brov.arena + g_brov.arena_used;
    g_brov.arena_used += aligned;
    memset(p, 0, size);
    return p;
}

/* The uc struct is baked into generated code by tcg_const_ptr(uc), so it has to
 * land at the same address on every run for a restored cache to be valid. */
void *brov_alloc_uc(size_t size)
{
    void *p = brov_arena_alloc(size);
    return p ? p : calloc(1, size);
}

/* uc_close clears the struct before it frees it, so it calls this first. */
void brov_release_uc(struct uc_struct *uc)
{
    g_free(uc->brov_ram_starts);
    uc->brov_ram_starts = NULL;
    uc->brov_ram_starts_cap = 0;

    free(uc->brov_alias_set);
    uc->brov_alias_set = NULL;
}

void brov_free_uc(void *p)
{
    if (p) {
        /* Every free(uc) site in uc.c passes the uc_struct, and it is zeroed at
         * allocation, so this is a no-op on the early-teardown paths. */
        brov_release_uc((struct uc_struct *)p);
    }

    if (g_brov.active && (uint8_t *)p >= g_brov.arena &&
        (uint8_t *)p < g_brov.arena + BROV_ARENA_SIZE) {
        return;
    }
    free(p);
}

void *brov_alloc_arena(size_t size)
{
    void *p = brov_arena_alloc(size);
    return p ? p : g_malloc0(size);
}

void brov_free_arena(void *p)
{
    if (brov_arena_offset(p) == (uint64_t)-1) {
        g_free(p);
    }
}

static int64_t brov_host_ticks(void)
{
#ifdef _WIN32
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (int64_t)t.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
#endif
}

uint64_t brov_tsc_now(struct uc_struct *uc)
{
    brov_tsc_t *t = &uc->brov_tsc;
    int64_t elapsed = brov_host_ticks() - t->host_start;
    int64_t counts;

    if (elapsed < 0) {
        elapsed = 0;
    }
    if (t->host_freq == t->qpc_freq) {
        counts = elapsed;
    } else {
        counts = (elapsed / t->host_freq) * t->qpc_freq + ((elapsed % t->host_freq) * t->qpc_freq) / t->host_freq;
    }
    return (uint64_t)(counts + t->skew_counts) * t->tsc_per_qpc;
}

UNICORN_EXPORT
uc_err brov_tsc_configure(uc_engine *uc, int64_t host_start, int64_t host_freq, int64_t qpc_freq,
                          uint64_t tsc_per_qpc, int64_t skew_counts, uint32_t armed)
{
    if (!uc || host_freq <= 0 || qpc_freq <= 0) {
        return UC_ERR_ARG;
    }
    uc->brov_tsc.host_start = host_start;
    uc->brov_tsc.host_freq = host_freq;
    uc->brov_tsc.qpc_freq = qpc_freq;
    uc->brov_tsc.tsc_per_qpc = tsc_per_qpc;
    uc->brov_tsc.skew_counts = skew_counts;
    uc->brov_tsc.armed = armed;
    return UC_ERR_OK;
}

/* A block keeps the cflags it was translated with, so the mode is set before the first block or blob. */
UNICORN_EXPORT
uc_err brov_set_parallel(uc_engine *uc, bool on)
{
    brov_cc_info_t info;

    if (!uc) {
        return UC_ERR_ARG;
    }
    if (uc->init_done && uc->brov.info) {
        memset(&info, 0, sizeof(info));
        info.struct_size = sizeof(info);
        if (uc->brov.info(uc, &info) != UC_ERR_OK || info.tb_count != 0) {
            return UC_ERR_ARG;
        }
    }
    uc->brov_parallel = on;
    return UC_ERR_OK;
}

#ifdef _MSC_VER
__declspec(thread) brov_running_t brov_running;
#else
__thread brov_running_t brov_running;
#endif

QEMU_BUILD_BUG_ON(BROV_MAX_NESTED != UC_MAX_NESTED_LEVEL);

/* The translation lock, a leaf below the binding's locks. A zeroed SRWLOCK or pthread_mutex_t is unlocked, and uc
 * comes zeroed. The owner may take it again, because invalidation runs inside translation paths. */
#ifdef _WIN32
typedef SRWLOCK brov_mutex_t;
#define brov_mutex_lock(m) AcquireSRWLockExclusive(m)
#define brov_mutex_unlock(m) ReleaseSRWLockExclusive(m)
static uintptr_t brov_thread_self(void)
{
    return (uintptr_t)GetCurrentThreadId();
}
static __declspec(thread) unsigned brov_tb_held_here;
#else
typedef pthread_mutex_t brov_mutex_t;
#define brov_mutex_lock(m) pthread_mutex_lock(m)
#define brov_mutex_unlock(m) pthread_mutex_unlock(m)
static uintptr_t brov_thread_self(void)
{
    return (uintptr_t)pthread_self();
}
static __thread unsigned brov_tb_held_here;
#endif

QEMU_BUILD_BUG_ON(sizeof(brov_mutex_t) > sizeof(((struct uc_struct *)0)->brov_tb_mutex));

signed char brov_lock_checks = -1;

void brov_tb_lock(struct uc_struct *uc)
{
    uintptr_t self = brov_thread_self();

    if (atomic_read(&uc->brov_tb_owner) == self) {
        uc->brov_tb_depth++;
        return;
    }
    brov_mutex_lock((brov_mutex_t *)uc->brov_tb_mutex);
    atomic_set(&uc->brov_tb_owner, self);
    uc->brov_tb_depth = 1;
    if (brov_lock_checks != 0) {
        brov_tb_held_here++;
    }
}

void brov_tb_unlock(struct uc_struct *uc)
{
    if (--uc->brov_tb_depth != 0) {
        return;
    }
    atomic_set(&uc->brov_tb_owner, 0);
    if (brov_lock_checks != 0) {
        brov_tb_held_here--;
    }
    brov_mutex_unlock((brov_mutex_t *)uc->brov_tb_mutex);
}

bool brov_tb_held(struct uc_struct *uc)
{
    return atomic_read(&uc->brov_tb_owner) == brov_thread_self();
}

void brov_tb_release(struct uc_struct *uc)
{
    if (brov_tb_held(uc)) {
        uc->brov_tb_depth = 1;
        brov_tb_unlock(uc);
    }
}

/* A fault inside translation that the abandon does not cover leaves through the loop's landing, which releases the
 * lock. */
void brov_tb_landing(CPUState *cpu)
{
    if (atomic_read(&cpu->uc->brov_tb_owner) != 0) {
        brov_tb_release(cpu->uc);
    }
}

static bool brov_lock_checks_on(void)
{
    if (brov_lock_checks < 0) {
        const char *v = getenv("BROVAN_LOCK_ORDER");

        brov_lock_checks = v != NULL && v[0] == '1';
    }
    return brov_lock_checks != 0;
}

void brov_tb_check(bool held)
{
    if (!brov_lock_checks_on()) {
        return;
    }
    if (held != (brov_tb_held_here != 0)) {
        fprintf(stderr, "[brov-lock] translation lock %s\n",
                held ? "not held at a link, chain or invalidation" : "held at a hook call or a loop exit");
        abort();
    }
}

/* The bodies are uc.c's own uc_hook_add and uc_hook_del, renamed by the manifest. */
UNICORN_EXPORT
uc_err uc_hook_add(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin,
                   uint64_t end, ...)
{
    va_list args;
    uc_err err;

    va_start(args, end);
    brov_tb_lock(uc);
    err = brov_hook_add_body(uc, hh, type, callback, user_data, begin, end, args);
    brov_tb_unlock(uc);
    va_end(args);
    return err;
}

UNICORN_EXPORT
uc_err uc_hook_del(uc_engine *uc, uc_hook hh)
{
    uc_err err;

    brov_tb_lock(uc);
    err = brov_hook_del_body(uc, hh);
    brov_tb_unlock(uc);
    return err;
}

/* A split unmaps the region and maps its pieces. Other processors read the published view, so the commits wait for the
 * release, and the view has the region or its pieces, never neither. */
static bool split_region(uc_engine *uc, MemoryRegion *mr, uint64_t address, uint64_t size, bool do_delete)
{
    bool ok;

    uc->brov.commit_hold(uc);
    ok = brov_split_region_body(uc, mr, address, size, do_delete);
    uc->brov.commit_release(uc);
    return ok;
}

static bool split_mmio_region(uc_engine *uc, MemoryRegion *mr, uint64_t address, uint64_t size, bool do_delete)
{
    bool ok;

    uc->brov.commit_hold(uc);
    ok = brov_split_mmio_body(uc, mr, address, size, do_delete);
    uc->brov.commit_release(uc);
    return ok;
}

/* The published view still has the region the split removed, so a piece that the engine allocated takes its bytes in
 * its own block. */
static uc_err brov_split_fill(uc_engine *uc, uint64_t address, const uint8_t *bytes, uint64_t size)
{
    int i = bsearch_mapped_blocks(uc, address);
    MemoryRegion *mr;

    if (i < 0 || (uint32_t)i >= uc->mapped_block_count) {
        return UC_ERR_NOMEM;
    }
    mr = uc->mapped_blocks[i];
    if (!mr->ram_block || address < mr->addr || size > mr->end - address) {
        return UC_ERR_NOMEM;
    }
    memcpy((uint8_t *)mr->ram_block->host + (address - mr->addr), bytes, size);
    return UC_ERR_OK;
}

/* A processor waiting for the exclusive section holds nothing a run holds (brovan_parallel.inc.h). */
static bool brov_run_out(CPUState *cpu)
{
    return atomic_read(&cpu->brov_run.exclusive_waiting) != 0;
}

/* Inside a run, with other processors, a flush is pending until the binding completes it after the runs in progress
 * have ended (brov_flush_try). Outside every run it runs at once, because the caller holds them out, which
 * BROVAN_LOCK_ORDER=1 checks. A processor waiting for the exclusive section counts as out. */
bool brov_tb_flush_deferred(struct uc_struct *uc)
{
    uint32_t i;

    if (!brov_engine_shared(uc)) {
        return false;
    }
    if (brov_running.uc != uc) {
        if (brov_lock_checks_on() && atomic_read(&uc->brov_flush_pending) == 0) {
            for (i = 0; i < uc->brov_cpu_count; i++) {
                if (atomic_read(&uc->brov_cpus[i]->brov_run.run_gen) != 0 && !brov_run_out(uc->brov_cpus[i])) {
                    fprintf(stderr, "[brov-lock] block flush outside a run while processor %u runs\n", i);
                    abort();
                }
            }
        }
        return false;
    }
    atomic_set(&uc->brov_flush_pending, 1);
    brov_stop_cpu(brov_running.cpu);
    return true;
}

UNICORN_EXPORT
uc_err brov_flush_pending_ptr(uc_engine *uc, int **ptr)
{
    if (!uc || !ptr) {
        return UC_ERR_ARG;
    }
    *ptr = &uc->brov_flush_pending;
    return UC_ERR_OK;
}

/* Demand-zero memory, so the jump table in the tail becomes resident only as it fills. Every processor of one
 * engine has the same object size. */
void *brov_cpu_alloc(struct uc_struct *uc, size_t size)
{
    size_t bytes = BROV_TAIL_OFFSET(size) + sizeof(brov_proc_tail);
    void *p = NULL;

    if (!brov_os_reserve(NULL, bytes, &p)) {
        return NULL;
    }
    if (!brov_os_commit_rw(p, bytes)) {
        brov_os_release(p, bytes);
        return NULL;
    }
    uc->brov_cpu_bytes = bytes;
    return p;
}

/* Processors are freed last first, and each one leaves the table, so a later retire, such as the flat views uc_close
 * drops, reads no run of it. */
void brov_cpu_free(struct uc_struct *uc, void *cpu)
{
    if (cpu) {
        if (uc->brov_cpu_count > 0 && uc->brov_cpus[uc->brov_cpu_count - 1] == cpu) {
            uc->brov_cpus[--uc->brov_cpu_count] = NULL;
        }
        brov_os_release(cpu, uc->brov_cpu_bytes);
    }
}

/* The CPU constructor calls this once its object is cleared. The first CPU is processor 0, and uc->cpu. */
void brov_cpu_register(struct uc_struct *uc, CPUState *cpu)
{
    brov_proc_tail *tail = (brov_proc_tail *)((uint8_t *)cpu + uc->brov_cpu_bytes - sizeof(brov_proc_tail));

    if (uc->cpu == NULL) {
        uc->cpu = cpu;
        if (brov_switch_set(BROV_SWITCH_NO_JMP_FAST)) {
            uc->brov_jmp_off = 1;
        }
    }
    tail->lookup.flags = BROV_LOOKUP_NO_FLAGS;
    tail->lookup.key = 0;
    tail->lookup.table = tail->jmp;
    cpu->brov_run.tail = tail;
    cpu->brov_run.id = uc->brov_cpu_count;
    uc->brov_cpus[uc->brov_cpu_count++] = cpu;
}

/* uc_close releases processor 0 itself. */
void brov_processors_release(struct uc_struct *uc)
{
    while (uc->brov_cpu_count > 1) {
        CPUState *cpu = uc->brov_cpus[--uc->brov_cpu_count];

        uc->brov_cpus[uc->brov_cpu_count] = NULL;
        uc->brov.release_cpu(cpu);
        brov_cpu_free(uc, cpu);
    }
}

void brov_stop_cpu(CPUState *cpu)
{
    if (brov_running.cpu == cpu) {
        cpu->brov_run.stop_local = true;
    }
    cpu->brov_run.stop_request = true;
    if (!cpu->brov_run.emulation_done) {
        cpu_exit(cpu);
    }
}

/* Runs after the run's start has cleared the exit flags, so a stopper that sees this generation cannot have its
 * exit cleared. */
void brov_run_begin(CPUState *cpu)
{
    uint64_t gen = cpu->brov_run.start_gen;
    uint64_t stop;

    if (atomic_read(&cpu->uc->brov_flush_pending) != 0) {
        brov_proc_count(cpu, BROV_SMP_PENDING_EXITS);
        brov_stop_cpu(cpu);
    }
    if (gen == 0) {
        return;
    }
    atomic_set(&cpu->brov_run.run_gen, gen);
    smp_mb();
    stop = atomic_read(&cpu->brov_run.stop_gen);
    if (stop != 0 && stop <= gen) {
        brov_stop_cpu(cpu);
    }
}

static CPUState *brov_processor(uc_engine *uc, uint32_t id)
{
    return id < uc->brov_cpu_count ? uc->brov_cpus[id] : NULL;
}

/* One processor's counts (BROV_PROC_COUNTS, in their enum order). UC_ERR_ARG for an id that names no processor. */
UNICORN_EXPORT
uc_err brov_processor_counts(uc_engine *uc, uint32_t id, uint64_t *counts, uint32_t count)
{
    CPUState *cpu;
    uint32_t i;

    if (!uc || !counts || count != BROV_PROC_COUNTS) {
        return UC_ERR_ARG;
    }
    cpu = brov_processor(uc, id);
    if (!cpu) {
        return UC_ERR_ARG;
    }
    for (i = 0; i < count; i++) {
        counts[i] = cpu->brov_run.counts[i];
    }
    return UC_ERR_OK;
}

/* The section the exclusive step runs in with more than one processor (brovan_parallel.inc.h). Set before the second
 * processor, which brov_processor_create refuses until it is set. */
UNICORN_EXPORT
uc_err brov_set_exclusive(uc_engine *uc, brov_exclusive_take_fn take, brov_exclusive_give_fn give, void *user)
{
    if (!uc || !take || !give) {
        return UC_ERR_ARG;
    }
    if (uc->brov_cpu_count > 1) {
        return UC_ERR_RESOURCE;
    }
    uc->brov_excl_take = take;
    uc->brov_excl_give = give;
    uc->brov_excl_user = user;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_processor_create(uc_engine *uc, uint32_t limit, uint32_t block_entries, uint32_t *id)
{
    CPUState *cpu;

    if (!uc || !id) {
        return UC_ERR_ARG;
    }
    UC_INIT(uc);
    restore_jit_state(uc);
    if (!uc->brov_parallel || uc->arch != UC_ARCH_X86 || !uc->brov.create_cpu || !brov_budget_mode_wanted(uc) ||
        !uc->brov_excl_take || uc->brov_cpu_count >= limit || uc->brov_cpu_count >= BROV_MAX_PROCESSORS) {
        return UC_ERR_RESOURCE;
    }
    cpu = uc->brov.create_cpu(uc, block_entries);
    if (!cpu) {
        return UC_ERR_NOMEM;
    }
    /* Aliases added while the engine had one processor still take fast stores. */
    if (uc->brov_cpu_count == 2) {
        const brov_alias_set *set = uc->brov_alias_set;
        uint32_t i;

        for (i = 0; set && i < set->count; i++) {
            brov_alias_slow_now(uc, set->ranges[i].host, set->ranges[i].size);
        }
    }
    *id = cpu->brov_run.id;
    return UC_ERR_OK;
}

/* On the processor's own thread, outside its run or from a hook of it. */
UNICORN_EXPORT
uc_err brov_processor_flush(uc_engine *uc, uint32_t id)
{
    CPUState *cpu;

    if (!uc) {
        return UC_ERR_ARG;
    }
    UC_INIT(uc);
    restore_jit_state(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        return UC_ERR_ARG;
    }
    uc->brov.flush_cpu(cpu);
    return UC_ERR_OK;
}

/* Any thread. Ends the run with this generation, or the first later one. */
UNICORN_EXPORT
uc_err brov_processor_stop(uc_engine *uc, uint32_t id, uint64_t generation)
{
    CPUState *cpu;
    uint64_t run;

    if (!uc || generation == 0) {
        return UC_ERR_ARG;
    }
    cpu = brov_processor(uc, id);
    if (!cpu) {
        return UC_ERR_ARG;
    }
    atomic_set(&cpu->brov_run.stop_gen, generation);
    smp_mb();
    run = atomic_read(&cpu->brov_run.run_gen);
    if (run != 0 && generation <= run) {
        brov_stop_cpu(cpu);
    }
    return UC_ERR_OK;
}

/* A section counts as a run of its processor: the run sequence is odd, so a retire waits for it, and the engine finds
 * the processor as the calling thread's. Returns the section's generation. */
static uint64_t brov_section_begin(struct uc_struct *uc, CPUState *cpu, brov_running_t *saved)
{
    *saved = brov_running;
    brov_running.uc = uc;
    brov_running.cpu = cpu;
    return atomic_fetch_inc(&cpu->brov_run.run_seq) + 1;
}

static void brov_section_end(CPUState *cpu, const brov_running_t *saved)
{
    atomic_inc(&cpu->brov_run.run_seq);
    brov_running = *saved;
}

/* The timer thread of a timeout stops processor 0, so only processor 0 runs with one. */
UNICORN_EXPORT
uc_err brov_emu_start(uc_engine *uc, uint32_t id, uint64_t begin, uint64_t until, uint64_t timeout, size_t count)
{
    brov_running_t saved;
    CPUState *cpu;
    uint64_t generation;
    uint64_t stop;
    uc_err err;

    if (!uc) {
        return UC_ERR_ARG;
    }
    UC_INIT(uc);
    restore_jit_state(uc);
    cpu = brov_processor(uc, id);
    if (!cpu || (id != 0 && timeout != 0) || cpu->brov_run.nested_level != 0) {
        return UC_ERR_ARG;
    }

    generation = brov_section_begin(uc, cpu, &saved);
    cpu->brov_run.start_gen = generation;
    cpu->brov_run.stop_local = false;
    err = uc_emu_start(uc, begin, until, timeout, count);
    cpu->brov_run.start_gen = 0;
    atomic_set(&cpu->brov_run.run_gen, 0);
    stop = atomic_read(&cpu->brov_run.stop_gen);
    if (stop != 0 && stop <= generation) {
        atomic_cmpxchg(&cpu->brov_run.stop_gen, stop, 0);
    }
    brov_section_end(cpu, &saved);
    return err;
}

/* Odd while the processor is inside brov_emu_start. It names the run for brov_processor_stop, and a free or a block
 * flush waits for the runs it saw odd, because a run keeps engine pointers across its hooks. Valid until uc_close. */
UNICORN_EXPORT
uc_err brov_run_seq_ptr(uc_engine *uc, uint32_t id, uint64_t **ptr)
{
    CPUState *cpu;

    if (!uc || !ptr) {
        return UC_ERR_ARG;
    }
    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        return UC_ERR_ARG;
    }
    *ptr = &cpu->brov_run.run_seq;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_reg_read(uc_engine *uc, uint32_t id, int regid, void *value)
{
    CPUState *cpu;
    size_t size = (size_t)-1;
    uc_err err;

    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    err = cpu ? uc->reg_read(cpu->env_ptr, uc->mode, regid, value, &size) : UC_ERR_ARG;
    restore_jit_state(uc);
    return err;
}

/* A segment register load reads its descriptor through the processor's own TLB and view. Outside a run, with other
 * processors, the load counts as a run of that processor: a retire waits for it, it syncs its map first, and the engine
 * finds it as the calling thread's processor. */
static bool brov_reg_loads_memory(struct uc_struct *uc, int regid)
{
    if (uc->arch != UC_ARCH_X86 || !brov_engine_shared(uc) || brov_running.uc == uc) {
        return false;
    }
    switch (regid) {
    case UC_X86_REG_CS:
    case UC_X86_REG_SS:
    case UC_X86_REG_DS:
    case UC_X86_REG_ES:
    case UC_X86_REG_FS:
    case UC_X86_REG_GS:
    case UC_X86_REG_LDTR:
    case UC_X86_REG_TR:
        return true;
    default:
        return false;
    }
}

static void brov_access_begin(struct uc_struct *uc, CPUState *cpu, brov_running_t *saved)
{
    brov_section_begin(uc, cpu, saved);
    uc->brov.sync_cpu(cpu);
}

/* A pc write ends the block, as uc_reg_write() does. */
UNICORN_EXPORT
uc_err brov_reg_write(uc_engine *uc, uint32_t id, int regid, const void *value)
{
    brov_running_t saved;
    CPUState *cpu;
    size_t size = (size_t)-1;
    int setpc = 0;
    bool access;
    uc_err err;

    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        restore_jit_state(uc);
        return UC_ERR_ARG;
    }
    access = brov_reg_loads_memory(uc, regid);
    if (access) {
        brov_access_begin(uc, cpu, &saved);
    }
    err = uc->reg_write(cpu->env_ptr, uc->mode, regid, value, &size, &setpc);
    if (access) {
        brov_section_end(cpu, &saved);
    }
    if (err == UC_ERR_OK && setpc) {
        cpu->brov_run.quit_request = true;
        cpu->brov_run.skip_sync_pc_on_exit = true;
        if (!cpu->brov_run.emulation_done) {
            cpu_exit(cpu);
        }
    }
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_reg_read_batch(uc_engine *uc, uint32_t id, int const *regs, void **vals, int count)
{
    CPUState *cpu;
    uc_err err = UC_ERR_OK;
    int i;

    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        err = UC_ERR_ARG;
    }
    for (i = 0; err == UC_ERR_OK && i < count; i++) {
        size_t size = (size_t)-1;
        err = uc->reg_read(cpu->env_ptr, uc->mode, regs[i], vals[i], &size);
    }
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_reg_write_batch(uc_engine *uc, uint32_t id, int const *regs, void *const *vals, int count)
{
    brov_running_t saved;
    CPUState *cpu;
    uc_err err = UC_ERR_OK;
    int setpc = 0;
    bool access = false;
    int i;

    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        err = UC_ERR_ARG;
    }
    for (i = 0; err == UC_ERR_OK && i < count && !access; i++) {
        access = brov_reg_loads_memory(uc, regs[i]);
    }
    if (access) {
        brov_access_begin(uc, cpu, &saved);
    }
    for (i = 0; err == UC_ERR_OK && i < count; i++) {
        size_t size = (size_t)-1;
        err = uc->reg_write(cpu->env_ptr, uc->mode, regs[i], vals[i], &size, &setpc);
    }
    if (access) {
        brov_section_end(cpu, &saved);
    }
    if (err == UC_ERR_OK && setpc) {
        cpu->brov_run.quit_request = true;
        if (!cpu->brov_run.emulation_done) {
            cpu_exit(cpu);
        }
    }
    restore_jit_state(uc);
    return err;
}

static size_t brov_alias_set_bytes(uint32_t count)
{
    return offsetof(brov_alias_set, ranges) + (size_t)count * sizeof(brov_alias_range);
}

static void brov_free_alias_set(void *p, void *arg)
{
    (void)arg;
    free(p);
}

static void brov_alias_publish(struct uc_struct *uc, brov_alias_set *set)
{
    brov_alias_set *old = uc->brov_alias_set;

    atomic_rcu_set(&uc->brov_alias_set, set);
    if (old) {
        brov_retire(uc, brov_free_alias_set, old, NULL, brov_alias_set_bytes(old->count), false);
    }
}

static void brov_alias_put(brov_alias_set *set, uint64_t guest, uint64_t size, uintptr_t host)
{
    set->ranges[set->count].guest = guest;
    set->ranges[set->count].size = size;
    set->ranges[set->count].host = host;
    set->count++;
}

/* The caller serializes the changes. */
UNICORN_EXPORT
uc_err brov_mem_alias_add(uc_engine *uc, uint64_t address, uint64_t size, void *host)
{
    const brov_alias_set *old;
    brov_alias_set *set;
    uint32_t count, i;

    if (!uc || !host || size == 0 || address + size < address) {
        return UC_ERR_ARG;
    }

    old = uc->brov_alias_set;
    count = old ? old->count : 0;
    for (i = 0; i < count; i++) {
        const brov_alias_range *alias = &old->ranges[i];

        if (alias->guest == address && alias->size == size && alias->host == (uintptr_t)host) {
            return UC_ERR_OK;
        }
    }

    set = malloc(brov_alias_set_bytes(count + 1));
    if (!set) {
        return UC_ERR_NOMEM;
    }
    set->count = count;
    if (count != 0) {
        memcpy(set->ranges, old->ranges, (size_t)count * sizeof(brov_alias_range));
    }
    brov_alias_put(set, address, size, (uintptr_t)host);
    brov_alias_publish(uc, set);
    brov_alias_slow_now(uc, (uintptr_t)host, size);
    return UC_ERR_OK;
}

/* The caller serializes the changes. */
UNICORN_EXPORT
uc_err brov_mem_alias_remove(uc_engine *uc, uint64_t address, uint64_t size)
{
    uint64_t end = address + size;
    const brov_alias_set *old;
    brov_alias_set *set;
    bool changed = false;
    uint32_t i;

    if (!uc || size == 0 || end < address) {
        return UC_ERR_ARG;
    }
    old = uc->brov_alias_set;
    if (!old) {
        return UC_ERR_OK;
    }

    /* Mappings do not overlap, so one removal splits at most one range. */
    set = malloc(brov_alias_set_bytes(old->count + 1));
    if (!set) {
        return UC_ERR_NOMEM;
    }
    set->count = 0;
    for (i = 0; i < old->count; i++) {
        const brov_alias_range *alias = &old->ranges[i];
        uint64_t alias_end = alias->guest + alias->size;

        if (alias_end <= address || alias->guest >= end) {
            brov_alias_put(set, alias->guest, alias->size, alias->host);
            continue;
        }
        changed = true;
        if (alias->guest < address) {
            brov_alias_put(set, alias->guest, address - alias->guest, alias->host);
        }
        if (alias_end > end) {
            brov_alias_put(set, end, alias_end - end, alias->host + (uintptr_t)(end - alias->guest));
        }
    }

    if (changed) {
        brov_alias_publish(uc, set);
    } else {
        free(set);
    }
    return UC_ERR_OK;
}

/* True when a region of the guest range is executable. */
static bool brov_guest_range_exec(struct uc_struct *uc, uint64_t guest, uint64_t size)
{
    uint64_t end = guest + size;

    while (guest < end) {
        MemoryRegion *mr = uc->memory_mapping(uc, guest);

        if (mr && (mr->perms & UC_PROT_EXEC) != 0) {
            return true;
        }
        guest = mr && mr->end > guest ? mr->end : (guest | 0xfffull) + 1;
    }
    return false;
}

/* With several processors a store into a page that a mapping executes takes the slow path, where the code store rule
 * (brov_code_store_note) covers it, because a fast store can land while another processor translates the page through
 * that mapping. Only an executable mapping is translated, so a page mapped twice without one keeps fast stores, in
 * the TLB and in the direct window. */
bool brov_alias_slow_stores(struct uc_struct *uc, uintptr_t host, uint64_t size)
{
    const brov_alias_set *set;
    brov_alias_range part;
    uint32_t next = 0;

    if (!brov_engine_shared(uc)) {
        return false;
    }
    set = atomic_rcu_read(&uc->brov_alias_set);
    while (brov_alias_next(set, host, size, &next, &part)) {
        if (brov_guest_range_exec(uc, part.guest, part.size)) {
            return true;
        }
    }
    return false;
}

/* Called once host pages may have started to take slow stores: at an alias add, when a mapping of them becomes
 * executable, and when the engine gets its second processor. Every processor's write entries and the direct window's
 * write for every mapping of them go, so the next store through any of them reaches brov_alias_slow_stores. A promote
 * either checks again after this and sees the new state, or comes before it and this makes it slow. */
void brov_alias_slow_now(struct uc_struct *uc, uintptr_t host, uint64_t size)
{
    const brov_alias_set *set;
    brov_alias_range part;
    uint32_t next = 0;

    if (!brov_alias_slow_stores(uc, host, size)) {
        return;
    }
    set = atomic_rcu_read(&uc->brov_alias_set);
    while (brov_alias_next(set, host, size, &next, &part)) {
        if (uc->brov.reset_write) {
            uc->brov.reset_write(uc, part.guest, part.size);
        }
        brov_window_drop_write(uc, part.guest, part.size, part.host);
    }
}

/* brov_budget_mode is armed by the first uc_emu_start(). A cache load runs before that and asks here. */
uint32_t brov_budget_mode_wanted(struct uc_struct *uc)
{
    int foreign_code_hooks;
    static int disabled = -1;

    if (disabled < 0) {
        /* Kill switch: the budget changes when a slice ends and how the guest
         * PC is recovered, so keep a way to fall back to Unicorn's own counting
         * without a rebuild. */
        disabled = getenv("BROVAN_NO_BUDGET") != NULL;
    }

    if (disabled || !uc->brov.set_budget) {
        return 0;
    }

    foreign_code_hooks = uc->hooks_count[UC_HOOK_CODE_IDX] - (uc->count_hook ? 1 : 0);
    return foreign_code_hooks > 0 ? 0u : 1u;
}

/* The per-access exit poll is only kept while a hook that fires on a successful
 * access exists, and blocks translated under one hook set cannot serve another. */
static uint32_t brov_mem_hook_signature(struct uc_struct *uc)
{
    return (uint32_t)(uc->hooks_count[UC_HOOK_MEM_READ_IDX] + uc->hooks_count[UC_HOOK_MEM_WRITE_IDX] +
                      uc->hooks_count[UC_HOOK_MEM_FETCH_IDX] + uc->hooks_count[UC_HOOK_MEM_READ_AFTER_IDX]);
}

uint32_t brov_access_exit_check_elided(struct uc_struct *uc)
{
    return uc->brov_budget_mode && uc->brov_mem_hook_sig == 0;
}

/* A run with an embedder code hook keeps Unicorn's own counting, since it already
 * pays the per-instruction preamble the budget exists to avoid. */
void brov_arm_budget(struct uc_struct *uc, size_t count)
{
    uint32_t want = brov_budget_mode_wanted(uc);
    uint32_t sig = brov_mem_hook_signature(uc);

    if (sig != uc->brov_mem_hook_sig) {
        uc->brov_mem_hook_sig = sig;
        uc->tb_flush(uc);
    }

    if (want != uc->brov_budget_mode) {
        uc->brov_budget_mode = want;
        uc->tb_flush(uc);
    }

    if (!want) {
        return;
    }

    if (uc->count_hook) {
        uc_hook_del(uc, uc->count_hook);
        uc->count_hook = 0;
        uc->tb_flush(uc);
    }

    uc->brov.set_budget(brov_cpu(uc), count > 0 && count < (size_t)INT32_MAX ? (int32_t)count : INT32_MAX);
}

UNICORN_EXPORT
uc_err brov_abi_version(uint32_t *abi)
{
    if (!abi) {
        return UC_ERR_ARG;
    }
    *abi = BROV_ABI_VERSION;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_configure(const brov_config_t *cfg)
{
    uint64_t size;
    uint32_t slots;
    void *got = NULL;

    if (!cfg || cfg->struct_size != sizeof(brov_config_t)) {
        return UC_ERR_ARG;
    }
    if (g_brov.active) {
        return UC_ERR_OK;
    }

    slots = cfg->slot_count ? cfg->slot_count : BROV_DEFAULT_SLOTS;
    if (slots > BROV_MAX_SLOTS) {
        return UC_ERR_ARG;
    }

    size = cfg->reserve_size ? cfg->reserve_size
                             : (BROV_RESERVE_HEADER_SIZE + (1024ull * 1024ull * 1024ull));
    size = (size + 0xffffull) & ~0xffffull;
    if (size <= BROV_RESERVE_HEADER_SIZE) {
        return UC_ERR_ARG;
    }

    if (!brov_reserve_somewhere(cfg->reserve_base, size, &got)) {
        return UC_ERR_NOMEM;
    }

    if (!brov_os_commit_rw(got, BROV_RESERVE_HEADER_SIZE)) {
        brov_os_release(got, size);
        return UC_ERR_NOMEM;
    }
    memset(got, 0, BROV_RESERVE_HEADER_SIZE);

    g_brov.base = (uint8_t *)got;
    g_brov.size = size;
    g_brov.slot_count = slots;
    g_brov.arena = g_brov.base + BROV_SLOT_AREA_SIZE;
    g_brov.arena_used = 0;
    g_brov.retire_limit = cfg->retire_limit;
    g_brov.cache_requested = (cfg->flags & BROV_CFG_ENABLE_CACHE) != 0;
    g_brov.strict_audit = (cfg->flags & BROV_CFG_STRICT_AUDIT) != 0;
    g_brov.active = true;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_reservation_info(uint64_t *base, uint64_t *size)
{
    if (!brov_reservation(base, size, NULL)) {
        return UC_ERR_RESOURCE;
    }
    return UC_ERR_OK;
}

/* Lets the caller learn which base a blob needs without duplicating the header
 * layout outside this file. */
UNICORN_EXPORT
uc_err brov_blob_reservation(const void *blob, size_t len, uint64_t *base, uint64_t *size)
{
    const brov_blob_header_t *h = (const brov_blob_header_t *)blob;

    if (!blob || len < sizeof(brov_blob_header_t) || !base || !size) {
        return UC_ERR_ARG;
    }
    if (h->magic != BROV_BLOB_MAGIC || h->abi != BROV_ABI_VERSION) {
        return UC_ERR_ARG;
    }
    *base = h->reservation_base;
    *size = h->reservation_size;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_last_reason(uc_engine *uc, uint32_t *reason)
{
    if (!uc || !reason) {
        return UC_ERR_ARG;
    }
    *reason = uc->brov_last_reason;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_cc_info(uc_engine *uc, brov_cc_info_t *out)
{
    uc_err err;

    if (!uc || !out || out->struct_size != sizeof(brov_cc_info_t)) {
        return UC_ERR_ARG;
    }

    UC_INIT(uc);
    err = uc->brov.info ? (uc_err)uc->brov.info(uc, out) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_cc_validate(uc_engine *uc, brov_audit_result_t *out)
{
    uc_err err;

    if (!uc || !out || out->struct_size != sizeof(brov_audit_result_t)) {
        return UC_ERR_ARG;
    }

    UC_INIT(uc);
    err = uc->brov.audit ? (uc_err)uc->brov.audit(uc, out) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_cc_save(uc_engine *uc, void **blob, size_t *len)
{
    uc_err err;

    if (!uc || !blob || !len) {
        return UC_ERR_ARG;
    }

    UC_INIT(uc);
    err = uc->brov.save ? (uc_err)uc->brov.save(uc, blob, len) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_cc_load(uc_engine *uc, const void *blob, size_t len)
{
    uc_err err;

    if (!uc || !blob) {
        return UC_ERR_ARG;
    }

    UC_INIT(uc);
    err = uc->brov.load ? (uc_err)uc->brov.load(uc, blob, len) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

/* Retries blocks the load could not verify because their pages were not mapped
 * yet. Cheap and idempotent; call it periodically while remaining is non-zero. */
UNICORN_EXPORT
uc_err brov_cc_resolve(uc_engine *uc, uint32_t *resolved, uint32_t *remaining)
{
    uc_err err;

    if (!uc) {
        return UC_ERR_HANDLE;
    }

    UC_INIT(uc);
    err = uc->brov.resolve ? (uc_err)uc->brov.resolve(uc, resolved, remaining) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

UNICORN_EXPORT
uc_err brov_cc_free(void *blob)
{
    free(blob);
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err brov_reg_ptr(uc_engine *uc, uint32_t id, int regid, void **ptr, size_t *size, uint32_t *flags)
{
    CPUState *cpu;
    uc_err err;

    if (!uc || !ptr || !size || !flags) {
        return UC_ERR_ARG;
    }

    UC_INIT(uc);
    cpu = brov_processor(uc, id);
    err = !cpu ? UC_ERR_ARG
               : uc->brov.reg_ptr ? (uc_err)uc->brov.reg_ptr(cpu, regid, ptr, size, flags) : UC_ERR_RESOURCE;
    restore_jit_state(uc);
    return err;
}

/* The field never moves, because CPUState is allocated once. A host register can hold the budget while
 * translated code runs, so a write counts only from a callback of the running slice or between slices. */
UNICORN_EXPORT
uc_err brov_budget_ptr(uc_engine *uc, uint32_t id, int32_t **ptr)
{
    CPUState *cpu;

    if (!uc || !ptr || !uc->brov.budget_ptr) {
        return UC_ERR_ARG;
    }
    UC_INIT(uc);
    restore_jit_state(uc);
    cpu = brov_processor(uc, id);
    if (!cpu) {
        return UC_ERR_ARG;
    }
    *ptr = uc->brov.budget_ptr(cpu);
    return UC_ERR_OK;
}

bool brov_jmp_enabled(struct uc_struct *uc)
{
    return uc && !uc->brov_jmp_off;
}

static unsigned brov_flagkey_find(struct uc_struct *uc, unsigned n, uint32_t flags, uint32_t cf_mask)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        if (uc->brov_flagsets[i].flags == flags &&
            uc->brov_flagsets[i].cf_mask == cf_mask) {
            return i + 1;
        }
    }
    return 0;
}

/* Ids start at 1, so a cleared entry never matches a real pc. Readers take no lock, so an entry is complete before
 * the count that shows it. */
unsigned brov_flagkey(struct uc_struct *uc, uint32_t flags, uint32_t cf_mask)
{
    unsigned id = brov_flagkey_find(uc, atomic_rcu_read(&uc->brov_flagset_n), flags, cf_mask);
    unsigned n;

    if (id != 0) {
        return id;
    }
    brov_tb_lock(uc);
    n = uc->brov_flagset_n;
    id = brov_flagkey_find(uc, n, flags, cf_mask);
    if (id == 0 && n < BROV_JMP_FLAGSETS) {
        uc->brov_flagsets[n].flags = flags;
        uc->brov_flagsets[n].cf_mask = cf_mask;
        atomic_rcu_set(&uc->brov_flagset_n, n + 1);
        id = n + 1;
    }
    brov_tb_unlock(uc);
    return id;
}

QEMU_BUILD_BUG_ON(sizeof(brov_jmp_entry) != 1u << BROV_JMP_ENTRY_SHIFT);
QEMU_BUILD_BUG_ON(offsetof(brov_proc_tail, jmp) % (BROV_JMP_WAYS << BROV_JMP_ENTRY_SHIFT) != 0);

/* Unconditional and by set, both ways, in every processor's table. tb_phys_invalidate clears its jump cache slot only
 * when the slot still holds the block, but this table can hold it when the jump cache no longer does.
 *
 * Other processors read their tables while this runs, so only the key is cleared. A reader between its key and
 * tc_ptr loads still jumps to the old block, whose code stays until a flush. The fence orders CF_INVALID before the
 * clears, against the owner's recheck in brov_lookup_tb_ptr. */
void brov_jmp_clear_pc(struct uc_struct *uc, uint64_t pc)
{
    unsigned set = brov_jmp_set(pc);
    uint32_t i;
    unsigned w;

    smp_mb();
    for (i = 0; i < uc->brov_cpu_count; i++) {
        for (w = 0; w < BROV_JMP_WAYS; w++) {
            atomic_set(&uc->brov_cpus[i]->brov_run.tail->jmp[set + w].key, 0);
        }
    }
}

void brov_jmp_clear_cpu(CPUState *cpu)
{
    brov_proc_tail *tail = cpu->brov_run.tail;

    if (tail && tail->jmp_dirty) {
        memset(tail->jmp, 0, sizeof(tail->jmp));
        tail->jmp_dirty = 0;
    }
}

bool brov_mem_protect_unchanged(struct uc_struct *uc, uint64_t address, uint64_t size, uint32_t perms)
{
    uint64_t addr = address;
    uint64_t count = 0;

    while (count < size) {
        MemoryRegion *mr = uc->memory_mapping(uc, addr);
        uint64_t len;

        if (mr == NULL || mr->perms != perms) {
            return false;
        }
        len = memory_region_len(uc, mr, addr, size - count);
        count += len;
        addr += len;
    }
    return true;
}

/* uc_invalidate_tb() takes one contiguous ram range, and each mapped region has its own RAMBlock. */
void brov_invalidate_code_range(struct uc_struct *uc, uint64_t address, uint64_t end)
{
    uint32_t i;

    for (i = (uint32_t)bsearch_mapped_blocks(uc, address);
         i < uc->mapped_block_count && uc->mapped_blocks[i]->addr < end; i++) {
        MemoryRegion *mr = uc->mapped_blocks[i];
        uint64_t lo = MAX(address, mr->addr);
        uint64_t hi = MIN(end, (uint64_t)mr->end);

        if (lo < hi && mr->ram) {
            uc->uc_invalidate_tb(uc, lo, hi - lo);
        }
    }
}
