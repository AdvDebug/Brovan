#define _GNU_SOURCE

#include "brovmem.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BROVMEM_EXPORT __attribute__((visibility("default")))

#define BROVMEM_RECOUNT 4096
#define BROVMEM_HOST_HEADROOM 8192

typedef struct {
    uint64_t start;
    uint64_t size;
} brovmem_range;

/* The file allocator. Its mutex is internal; the window lock below never nests it. */
static struct {
    pthread_mutex_t lock;
    bool tried;
    int open_result;
    int fd;
    uint8_t *home;
    uint64_t size;
    uint64_t top;
    brovmem_range *free;
    uint32_t free_count;
    uint32_t free_cap;
} g_file = { PTHREAD_MUTEX_INITIALIZER, false, 0, -1 };

/* After the open, the mappings of the reservation change only under the lock. The lock is a leaf. */
static struct {
    int lock;
    uint8_t *base;
    bool closed;
    const char *close_reason;
    uint32_t mapping_budget;
    uint32_t since_recount;
} g_window;

static void brovmem_cpu_relax(void)
{
#if defined(__aarch64__)
    __asm__ __volatile__("yield");
#endif
}

static uint64_t brovmem_round(uint64_t size)
{
    return (size + BROVMEM_PAGE - 1) & ~(BROVMEM_PAGE - 1);
}

static uint32_t brovmem_read_count(const char *path, bool lines)
{
    char buf[4096];
    uint64_t count = 0;
    ssize_t got;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        return 0;
    }
    while ((got = read(fd, buf, sizeof(buf))) > 0) {
        ssize_t i;

        for (i = 0; i < got; i++) {
            if (lines) {
                count += buf[i] == 0x0a;
            } else if (buf[i] >= '0' && buf[i] <= '9') {
                count = count * 10 + (uint64_t)(buf[i] - '0');
            }
        }
    }
    close(fd);
    return count > UINT32_MAX ? UINT32_MAX : (uint32_t)count;
}

static uint8_t *brovmem_reserve(uint32_t mapping_budget)
{
    uint32_t host_limit = brovmem_read_count("/proc/sys/vm/max_map_count", false);
    const uint64_t reserved = BROVMEM_WINDOW_SIZE + 2 * BROVMEM_WINDOW_GUARD;
    uint8_t *p;
    uint8_t *start;

    if (host_limit != 0) {
        if (host_limit <= BROVMEM_HOST_HEADROOM) {
            return NULL;
        }
        if (host_limit - BROVMEM_HOST_HEADROOM < mapping_budget) {
            mapping_budget = host_limit - BROVMEM_HOST_HEADROOM;
        }
    }
    /* The base is aligned to the guard size, so one more guard of slack is reserved and trimmed. */
    p = mmap(NULL, (size_t)(reserved + BROVMEM_WINDOW_GUARD), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) {
        return NULL;
    }
    start = (uint8_t *)(((uintptr_t)p + BROVMEM_WINDOW_GUARD - 1) & ~(uintptr_t)(BROVMEM_WINDOW_GUARD - 1));
    if (start > p) {
        munmap(p, (size_t)(start - p));
    }
    if (p + BROVMEM_WINDOW_GUARD > start) {
        munmap(start + reserved, (size_t)(p + BROVMEM_WINDOW_GUARD - start));
    }
    g_window.mapping_budget = mapping_budget;
    return start + BROVMEM_WINDOW_GUARD;
}

static void brovmem_release(uint8_t *base)
{
    munmap(base - BROVMEM_WINDOW_GUARD, (size_t)(BROVMEM_WINDOW_SIZE + 2 * BROVMEM_WINDOW_GUARD));
}

/* The window is reserved before the home view is mapped, so the view cannot take its host range. Its base is
 * published only once the whole open succeeded. */
static int brovmem_open_once(uint64_t file_bytes, uint32_t mapping_budget)
{
    uint64_t size = brovmem_round(file_bytes);
    uint8_t *base;
    int fd;
    void *home;
    int err;

    if (size == 0 || sysconf(_SC_PAGESIZE) != (long)BROVMEM_PAGE) {
        return EINVAL;
    }
    base = brovmem_reserve(mapping_budget);
    if (!base) {
        return ENOMEM;
    }
    fd = (int)syscall(__NR_memfd_create, "brovan-guest", 1u /* MFD_CLOEXEC */);
    if (fd < 0) {
        err = errno;
        brovmem_release(base);
        return err;
    }
    if (ftruncate(fd, (off_t)size) != 0) {
        close(fd);
        brovmem_release(base);
        return ENOMEM;
    }
    home = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, fd, 0);
    if (home == MAP_FAILED) {
        close(fd);
        brovmem_release(base);
        return ENOMEM;
    }
    g_file.fd = fd;
    g_file.home = (uint8_t *)home;
    g_file.size = size;
    __atomic_store_n(&g_window.base, base, __ATOMIC_RELEASE);
    return 0;
}

BROVMEM_EXPORT int brovmem_open(uint64_t file_bytes, uint32_t mapping_budget)
{
    int result;

    pthread_mutex_lock(&g_file.lock);
    if (!g_file.tried) {
        g_file.open_result = brovmem_open_once(file_bytes, mapping_budget);
        g_file.tried = true;
    }
    result = g_file.open_result;
    pthread_mutex_unlock(&g_file.lock);
    return result;
}

BROVMEM_EXPORT bool brovmem_owns(const void *ptr, uint64_t size)
{
    const uint8_t *p = (const uint8_t *)ptr;

    return g_file.home && p >= g_file.home && (uint64_t)(p - g_file.home) <= g_file.size &&
           size <= g_file.size - (uint64_t)(p - g_file.home);
}

static bool brovmem_offset(const void *ptr, uint64_t size, uint64_t *offset)
{
    if (!brovmem_owns(ptr, size)) {
        return false;
    }
    *offset = (uint64_t)((const uint8_t *)ptr - g_file.home);
    return true;
}

/* A freed range is punched, so it reads zero when it is given out again. */
static bool brovmem_punch(uint64_t offset, uint64_t size)
{
    if (syscall(__NR_fallocate, g_file.fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)offset, (off_t)size) == 0 ||
        madvise(g_file.home + offset, (size_t)size, MADV_REMOVE) == 0) {
        return true;
    }
    fprintf(stderr, "[brovan] backing file: punch of 0x%llx bytes at 0x%llx failed, errno %d\n",
            (unsigned long long)size, (unsigned long long)offset, errno);
    return false;
}

/* The free list is sorted by start, and no range touches another or ends at top. */
static bool brovmem_give_back(uint64_t start, uint64_t size)
{
    brovmem_range *r = g_file.free;
    uint32_t n = g_file.free_count;
    uint32_t i = 0;

    if (start + size == g_file.top) {
        g_file.top = start;
        if (n > 0 && r[n - 1].start + r[n - 1].size == start) {
            g_file.top = r[n - 1].start;
            g_file.free_count = n - 1;
        }
        return true;
    }
    while (i < n && r[i].start < start) {
        i++;
    }
    if (i > 0 && r[i - 1].start + r[i - 1].size == start) {
        i--;
        r[i].size += size;
    } else {
        if (n == g_file.free_cap) {
            uint32_t cap = n ? n * 2 : 64;
            brovmem_range *grown = realloc(r, (size_t)cap * sizeof(*r));

            if (!grown) {
                return false;
            }
            g_file.free = r = grown;
            g_file.free_cap = cap;
        }
        memmove(&r[i + 1], &r[i], (size_t)(n - i) * sizeof(*r));
        r[i].start = start;
        r[i].size = size;
        g_file.free_count = ++n;
    }
    if (i + 1 < n && r[i].start + r[i].size == r[i + 1].start) {
        r[i].size += r[i + 1].size;
        memmove(&r[i + 1], &r[i + 2], (size_t)(n - i - 2) * sizeof(*r));
        g_file.free_count = --n;
    }
    return true;
}

BROVMEM_EXPORT void *brovmem_alloc(uint64_t size)
{
    uint8_t *p = NULL;
    uint32_t i;

    size = brovmem_round(size);
    if (size == 0) {
        return NULL;
    }
    pthread_mutex_lock(&g_file.lock);
    if (g_file.home) {
        for (i = 0; i < g_file.free_count; i++) {
            brovmem_range *r = &g_file.free[i];

            if (r->size >= size) {
                p = g_file.home + r->start;
                r->start += size;
                r->size -= size;
                if (r->size == 0) {
                    memmove(r, r + 1, (size_t)(g_file.free_count - i - 1) * sizeof(*r));
                    g_file.free_count--;
                }
                break;
            }
        }
        if (!p && size <= g_file.size - g_file.top) {
            p = g_file.home + g_file.top;
            g_file.top += size;
        }
    }
    pthread_mutex_unlock(&g_file.lock);
    return p;
}

BROVMEM_EXPORT bool brovmem_free(void *ptr, uint64_t size)
{
    uint64_t offset;

    size = brovmem_round(size);
    pthread_mutex_lock(&g_file.lock);
    if (!brovmem_offset(ptr, size, &offset)) {
        pthread_mutex_unlock(&g_file.lock);
        return false;
    }
    if (brovmem_punch(offset, size) && !brovmem_give_back(offset, size)) {
        fprintf(stderr, "[brovan] backing file: 0x%llx bytes at 0x%llx not reusable, no memory for the free list\n",
                (unsigned long long)size, (unsigned long long)offset);
    }
    pthread_mutex_unlock(&g_file.lock);
    return true;
}

BROVMEM_EXPORT bool brovmem_discard(void *ptr, uint64_t size)
{
    uint64_t offset;
    bool owned;

    size = brovmem_round(size);
    pthread_mutex_lock(&g_file.lock);
    owned = brovmem_offset(ptr, size, &offset);
    if (owned) {
        brovmem_punch(offset, size);
    }
    pthread_mutex_unlock(&g_file.lock);
    return owned;
}

BROVMEM_EXPORT void brovmem_lock(void)
{
    while (__atomic_exchange_n(&g_window.lock, 1, __ATOMIC_SEQ_CST) != 0) {
        while (__atomic_load_n(&g_window.lock, __ATOMIC_RELAXED) != 0) {
            brovmem_cpu_relax();
        }
    }
}

BROVMEM_EXPORT bool brovmem_trylock(void)
{
    return __atomic_load_n(&g_window.lock, __ATOMIC_RELAXED) == 0 &&
           __atomic_exchange_n(&g_window.lock, 1, __ATOMIC_SEQ_CST) == 0;
}

BROVMEM_EXPORT void brovmem_unlock(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&g_window.lock, 0, __ATOMIC_RELAXED);
}

BROVMEM_EXPORT uint8_t *brovmem_window_base(void)
{
    return __atomic_load_n(&g_window.base, __ATOMIC_ACQUIRE);
}

BROVMEM_EXPORT bool brovmem_window_open(void)
{
    return brovmem_window_base() && !__atomic_load_n(&g_window.closed, __ATOMIC_ACQUIRE);
}

BROVMEM_EXPORT const char *brovmem_close_reason(void)
{
    return __atomic_load_n(&g_window.close_reason, __ATOMIC_ACQUIRE);
}

static bool brovmem_in_window(uint64_t guest, uint64_t size)
{
    return brovmem_window_open() && guest < BROVMEM_WINDOW_SIZE && size <= BROVMEM_WINDOW_SIZE - guest;
}

BROVMEM_EXPORT bool brovmem_backs(uint64_t guest, uint64_t size, const void *host)
{
    return brovmem_in_window(guest, size) && brovmem_owns(host, size);
}

/* Views and protection runs split the reservation into host mappings, and the host limits mappings per process. */
static int brovmem_count(uint32_t added)
{
    uint32_t mappings;

    g_window.since_recount += added;
    if (g_window.since_recount < BROVMEM_RECOUNT) {
        return BROVMEM_OK;
    }
    g_window.since_recount = 0;
    mappings = brovmem_read_count("/proc/self/maps", true);
    return mappings == 0 || mappings > g_window.mapping_budget ? BROVMEM_OVER_BUDGET : BROVMEM_OK;
}

BROVMEM_EXPORT int brovmem_map_view(uint64_t guest, uint64_t size, const void *host, int prot)
{
    uint64_t offset;

    if (!brovmem_in_window(guest, size) || !brovmem_offset(host, size, &offset) ||
        mmap(g_window.base + guest, (size_t)size, prot, MAP_SHARED | MAP_FIXED, g_file.fd, (off_t)offset) == MAP_FAILED) {
        return BROVMEM_FAILED;
    }
    return brovmem_count(2);
}

BROVMEM_EXPORT int brovmem_unmap_view(uint64_t guest, uint64_t size)
{
    if (!brovmem_in_window(guest, size) || mmap(g_window.base + guest, (size_t)size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE,
             -1, 0) == MAP_FAILED) {
        return BROVMEM_FAILED;
    }
    return BROVMEM_OK;
}

BROVMEM_EXPORT int brovmem_protect(uint64_t guest, uint64_t size, int prot)
{
    if (!brovmem_in_window(guest, size) || mprotect(g_window.base + guest, (size_t)size, prot) != 0) {
        return BROVMEM_FAILED;
    }
    return brovmem_count(2);
}

BROVMEM_EXPORT int brovmem_lock_map_view(uint64_t guest, uint64_t size, const void *host, int prot)
{
    int status;

    brovmem_lock();
    status = brovmem_map_view(guest, size, host, prot);
    if (status != BROVMEM_OK && brovmem_unmap_view(guest, size) != BROVMEM_OK) {
        status = BROVMEM_STUCK;
    }
    brovmem_unlock();
    return status;
}

BROVMEM_EXPORT int brovmem_lock_unmap_view(uint64_t guest, uint64_t size)
{
    int status;

    brovmem_lock();
    status = brovmem_unmap_view(guest, size);
    brovmem_unlock();
    return status;
}

BROVMEM_EXPORT int brovmem_lock_protect(uint64_t guest, uint64_t size, int prot)
{
    int status;

    brovmem_lock();
    status = brovmem_protect(guest, size, prot);
    brovmem_unlock();
    return status;
}

/* A closed window stays reserved with no access, so a stale view cannot be reached through it. */
BROVMEM_EXPORT void brovmem_close_window(const char *why)
{
    if (!g_window.base || __atomic_load_n(&g_window.closed, __ATOMIC_RELAXED)) {
        return;
    }
    __atomic_store_n(&g_window.closed, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_window.close_reason, why, __ATOMIC_RELEASE);
    if (mmap(g_window.base, (size_t)BROVMEM_WINDOW_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE,
             -1, 0) == MAP_FAILED) {
        fprintf(stderr, "[brovan] direct window: no-access remap failed, errno %d\n", errno);
        abort();
    }
}
