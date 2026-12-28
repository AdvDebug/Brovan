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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BROVMEM_EXPORT __attribute__((visibility("default")))

#define BROVMEM_RECOUNT 4096
#define BROVMEM_HOST_HEADROOM 8192

typedef struct {
    uint64_t start;
    uint64_t size;
} brovmem_range;

/* The window lock never nests the file allocator lock. */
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

/* After open, reservation mappings change only under this leaf lock. */
static struct {
    int lock;
    uint8_t *base;
    bool closed;
    const char *close_reason;
    uint32_t mapping_budget;
    uint32_t host_limit;
    uint32_t since_recount;
    uint32_t recount_at;
    /* As of the last recount, whichever call made it. */
    bool over_budget;
} g_window;

#define BROVMEM_WINDOW_PAGES (BROVMEM_WINDOW_SIZE / BROVMEM_PAGE)
#define BROVMEM_NO_SLOT UINT32_MAX

typedef struct {
    uint64_t guest;
    uint64_t size;
    uint64_t offset;
    uint32_t source;
    uint32_t next;
} brovmem_view;

/* Source 0 is the guest file. */
typedef struct {
    int fd;
    dev_t dev;
    ino_t ino;
    uint32_t refs;
    uint64_t file_size;
    uint64_t *code;
    uint64_t code_bytes;
} brovmem_source;

typedef struct {
    const uint8_t *host;
    uint64_t size;
    uint64_t offset;
    uint32_t source;
} brovmem_adoption;

/* The window lock guards both view indexes. Coalescing keeps their entry count within the host mapping count. */
static struct {
    bool on;
    uint32_t capacity;
    uint32_t count;
    uint32_t high_water;
    uint32_t free_slot;
    brovmem_view *slots;
    uint32_t *by_guest;
    uint32_t *by_backing;
    /* By backing position: the largest end offset of the views of the same source up to that position. */
    uint64_t *reach;
    uint64_t *asks_write;
    brovmem_source *sources;
    uint32_t source_count;
    brovmem_adoption *adoptions;
    uint32_t adoption_count;
    uint32_t adoption_cap;
} g_views;

static uint64_t *g_code_map;

static void brovmem_forget_code(uint64_t offset, uint64_t size);
static void brovmem_source_release(uint32_t source);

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
    if (got < 0) {
        return 0;
    }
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
    /* Reserve one extra guard so the base can be aligned to the guard size. */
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
    g_window.host_limit = host_limit;
    g_window.recount_at = BROVMEM_RECOUNT;
    return start + BROVMEM_WINDOW_GUARD;
}

static void brovmem_release(uint8_t *base)
{
    munmap(base - BROVMEM_WINDOW_GUARD, (size_t)(BROVMEM_WINDOW_SIZE + 2 * BROVMEM_WINDOW_GUARD));
}

/* Reserve the window before mapping home so mmap cannot take its range. Publish the base only on success. */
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
    g_file.home = home;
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
        g_file.free_count = n - 1;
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
    if (brovmem_offset(ptr, size, &offset)) {
        brovmem_forget_code(offset, size);
    }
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
    if (brovmem_offset(ptr, size, &offset)) {
        brovmem_forget_code(offset, size);
    }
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

/* Views and protection runs split the reservation into host mappings, and the host limits mappings per process.
 * One host call on the window splits at most the two mappings at its edges, so no recount is due before the
 * calls since the last one could reach the budget. */
static void brovmem_charge(void)
{
    g_window.since_recount += 2;
}

static int brovmem_mprotect(uint64_t guest, uint64_t size, int prot)
{
    brovmem_charge();
    return mprotect(g_window.base + guest, (size_t)size, prot);
}

static int brovmem_count(void)
{
    uint32_t mappings;

    if (g_window.since_recount < g_window.recount_at) {
        return BROVMEM_OK;
    }
    g_window.since_recount = 0;
    g_window.recount_at = BROVMEM_RECOUNT;
    mappings = brovmem_read_count("/proc/self/maps", true);
    g_window.over_budget = mappings == 0 || mappings > g_window.mapping_budget;
    if (g_window.over_budget) {
        return BROVMEM_OVER_BUDGET;
    }
    if (g_window.mapping_budget - mappings > BROVMEM_RECOUNT) {
        g_window.recount_at = g_window.mapping_budget - mappings;
    }
    return BROVMEM_OK;
}

static void *brovmem_zeroed(uint64_t bytes)
{
    void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

    return p == MAP_FAILED ? NULL : p;
}

static bool brovmem_bit(const uint64_t *bits, uint64_t index)
{
    return (bits[index >> 6] >> (index & 63)) & 1;
}

static void brovmem_set_bits(uint64_t *bits, uint64_t first, uint64_t count, bool on)
{
    while (count != 0 && (first & 63) != 0) {
        bits[first >> 6] = on ? bits[first >> 6] | (1ull << (first & 63)) : bits[first >> 6] & ~(1ull << (first & 63));
        first++;
        count--;
    }
    while (count >= 64) {
        bits[first >> 6] = on ? ~0ull : 0;
        first += 64;
        count -= 64;
    }
    while (count != 0) {
        bits[first >> 6] = on ? bits[first >> 6] | (1ull << (first & 63)) : bits[first >> 6] & ~(1ull << (first & 63));
        first++;
        count--;
    }
}

/* Readers outside the lock see each word change whole. */
static void brovmem_code_map_change(uint64_t page, uint64_t count, bool on)
{
    while (count != 0) {
        uint64_t bit = page & 63;
        uint64_t n = 64 - bit < count ? 64 - bit : count;
        uint64_t mask = (n == 64 ? ~0ull : (1ull << n) - 1) << bit;

        if (on) {
            __atomic_fetch_or(&g_code_map[page >> 6], mask, __ATOMIC_RELEASE);
        } else {
            __atomic_fetch_and(&g_code_map[page >> 6], ~mask, __ATOMIC_RELEASE);
        }
        page += n;
        count -= n;
    }
}

static void brovmem_code_map_follow(uint64_t guest, uint64_t size, uint32_t source, uint64_t offset)
{
    const uint64_t *code = g_views.sources[source].code;
    uint64_t first = offset / BROVMEM_PAGE;
    uint64_t count = size / BROVMEM_PAGE;
    uint64_t i = 0;

    brovmem_code_map_change(guest / BROVMEM_PAGE, count, false);
    while (i < count) {
        uint64_t index = first + i;
        uint64_t word = code[index >> 6] >> (index & 63);

        if (word == 0) {
            i += 64 - (index & 63);
            continue;
        }
        if (word & 1) {
            brovmem_code_map_change(guest / BROVMEM_PAGE + i, 1, true);
        }
        i++;
    }
}

static int brovmem_backing_cmp(const brovmem_view *a, const brovmem_view *b)
{
    if (a->source != b->source) {
        return a->source < b->source ? -1 : 1;
    }
    if (a->offset != b->offset) {
        return a->offset < b->offset ? -1 : 1;
    }
    return a->guest < b->guest ? -1 : a->guest > b->guest ? 1 : 0;
}

/* The first position whose view starts at or after guest. */
static uint32_t brovmem_guest_pos(uint64_t guest)
{
    uint32_t low = 0, high = g_views.count;

    while (low < high) {
        uint32_t mid = low + (high - low) / 2;

        if (g_views.slots[g_views.by_guest[mid]].guest < guest) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return low;
}

/* The first position whose view is not before key. */
static uint32_t brovmem_backing_pos(const brovmem_view *key)
{
    uint32_t low = 0, high = g_views.count;

    while (low < high) {
        uint32_t mid = low + (high - low) / 2;

        if (brovmem_backing_cmp(&g_views.slots[g_views.by_backing[mid]], key) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return low;
}

static uint32_t brovmem_slot_new(void)
{
    uint32_t id = g_views.free_slot;

    if (id != BROVMEM_NO_SLOT) {
        g_views.free_slot = g_views.slots[id].next;
        return id;
    }
    return g_views.high_water < g_views.capacity ? g_views.high_water++ : BROVMEM_NO_SLOT;
}

static void brovmem_slot_drop(uint32_t id)
{
    g_views.slots[id].next = g_views.free_slot;
    g_views.free_slot = id;
}

static uint64_t brovmem_reach_at(uint32_t pos)
{
    brovmem_view *v = &g_views.slots[g_views.by_backing[pos]];
    uint64_t reach = v->offset + v->size;

    if (pos > 0 && g_views.slots[g_views.by_backing[pos - 1]].source == v->source && g_views.reach[pos - 1] > reach) {
        reach = g_views.reach[pos - 1];
    }
    return reach;
}

/* Once the prefix maximum stays the same, later entries need no update. */
static void brovmem_reach_from(uint32_t pos)
{
    if (pos >= g_views.count) {
        return;
    }
    g_views.reach[pos] = brovmem_reach_at(pos);
    for (pos++; pos < g_views.count; pos++) {
        uint64_t reach = brovmem_reach_at(pos);

        if (reach == g_views.reach[pos]) {
            break;
        }
        g_views.reach[pos] = reach;
    }
}

static void brovmem_view_resized(const brovmem_view *v)
{
    brovmem_reach_from(brovmem_backing_pos(v));
}

static void brovmem_view_link(uint32_t id)
{
    brovmem_view *v = &g_views.slots[id];
    uint32_t gp = brovmem_guest_pos(v->guest);
    uint32_t bp = brovmem_backing_pos(v);

    memmove(&g_views.by_guest[gp + 1], &g_views.by_guest[gp], (size_t)(g_views.count - gp) * sizeof(uint32_t));
    g_views.by_guest[gp] = id;
    memmove(&g_views.by_backing[bp + 1], &g_views.by_backing[bp], (size_t)(g_views.count - bp) * sizeof(uint32_t));
    memmove(&g_views.reach[bp + 1], &g_views.reach[bp], (size_t)(g_views.count - bp) * sizeof(uint64_t));
    g_views.by_backing[bp] = id;
    g_views.count++;
    brovmem_reach_from(bp);
}

static void brovmem_view_unlink(uint32_t id)
{
    brovmem_view *v = &g_views.slots[id];
    uint32_t gp = brovmem_guest_pos(v->guest);
    uint32_t bp = brovmem_backing_pos(v);

    g_views.count--;
    memmove(&g_views.by_guest[gp], &g_views.by_guest[gp + 1], (size_t)(g_views.count - gp) * sizeof(uint32_t));
    memmove(&g_views.by_backing[bp], &g_views.by_backing[bp + 1], (size_t)(g_views.count - bp) * sizeof(uint32_t));
    memmove(&g_views.reach[bp], &g_views.reach[bp + 1], (size_t)(g_views.count - bp) * sizeof(uint64_t));
    brovmem_reach_from(bp);
}

static brovmem_view *brovmem_view_at(uint64_t guest)
{
    uint32_t pos = brovmem_guest_pos(guest + 1);
    brovmem_view *v;

    if (pos == 0) {
        return NULL;
    }
    v = &g_views.slots[g_views.by_guest[pos - 1]];
    return guest < v->guest + v->size ? v : NULL;
}

/* The host mapping split guarantees a slot for the second view. */
static bool brovmem_views_cut(uint64_t guest, uint64_t size)
{
    uint64_t end = guest + size;
    uint32_t pos = brovmem_guest_pos(guest);

    if (pos > 0) {
        brovmem_view *prev = &g_views.slots[g_views.by_guest[pos - 1]];

        if (prev->guest + prev->size > guest) {
            pos--;
        }
    }
    while (pos < g_views.count) {
        uint32_t id = g_views.by_guest[pos];
        brovmem_view *v = &g_views.slots[id];
        uint64_t start = v->guest;
        uint64_t stop = v->guest + v->size;

        if (start >= end) {
            break;
        }
        if (start < guest && stop > end) {
            uint32_t tail = brovmem_slot_new();

            if (tail == BROVMEM_NO_SLOT) {
                return false;
            }
            g_views.slots[tail] = (brovmem_view){ end, stop - end, v->offset + (end - start), v->source, 0 };
            v->size = guest - start;
            brovmem_view_resized(v);
            brovmem_view_link(tail);
            break;
        }
        if (start < guest) {
            v->size = guest - start;
            brovmem_view_resized(v);
            pos++;
            continue;
        }
        brovmem_view_unlink(id);
        if (stop > end) {
            v->offset += end - start;
            v->size = stop - end;
            v->guest = end;
            brovmem_view_link(id);
            break;
        }
        brovmem_slot_drop(id);
        if (v->source != 0) {
            brovmem_source_release(v->source);
        }
    }
    return true;
}

/* The caller must cut the range from the table first. */
static bool brovmem_views_add(uint64_t guest, uint64_t size, uint32_t source, uint64_t offset)
{
    uint32_t pos = brovmem_guest_pos(guest);
    brovmem_view *prev = pos > 0 ? &g_views.slots[g_views.by_guest[pos - 1]] : NULL;
    brovmem_view *next = pos < g_views.count ? &g_views.slots[g_views.by_guest[pos]] : NULL;
    bool joins_prev = prev && prev->guest + prev->size == guest && prev->source == source && prev->offset + prev->size == offset;
    bool joins_next = next && guest + size == next->guest && next->source == source && offset + size == next->offset;
    uint32_t id;

    if (joins_prev) {
        if (joins_next) {
            uint32_t next_id = g_views.by_guest[pos];

            brovmem_view_unlink(next_id);
            prev->size += next->size;
            brovmem_slot_drop(next_id);
        }
        prev->size += size;
        brovmem_view_resized(prev);
        return true;
    }
    if (joins_next) {
        id = g_views.by_guest[pos];
        brovmem_view_unlink(id);
        next->guest = guest;
        next->offset = offset;
        next->size += size;
        brovmem_view_link(id);
        return true;
    }
    id = brovmem_slot_new();
    if (id == BROVMEM_NO_SLOT) {
        return false;
    }
    g_views.slots[id] = (brovmem_view){ guest, size, offset, source, 0 };
    brovmem_view_link(id);
    return true;
}

static void brovmem_backing_views(uint32_t source, uint64_t offset, void (*each)(brovmem_view *v, void *context), void *context)
{
    brovmem_view key = { UINT64_MAX, 0, offset, source, 0 };
    uint32_t pos = brovmem_backing_pos(&key);

    while (pos > 0) {
        brovmem_view *v = &g_views.slots[g_views.by_backing[--pos]];

        if (v->source != source || g_views.reach[pos] <= offset) {
            break;
        }
        if (offset < v->offset + v->size) {
            each(v, context);
        }
    }
}

static bool brovmem_page_code(const brovmem_view *v, uint64_t guest)
{
    return brovmem_bit(g_views.sources[v->source].code, (v->offset + (guest - v->guest)) / BROVMEM_PAGE);
}

static bool brovmem_range_code(uint64_t guest, uint64_t size)
{
    brovmem_view *v = NULL;
    uint64_t page;

    for (page = guest; page < guest + size; page += BROVMEM_PAGE) {
        if (!v || page >= v->guest + v->size) {
            v = brovmem_view_at(page);
        }
        if (v && brovmem_page_code(v, page)) {
            return true;
        }
    }
    return false;
}

/* Keep write access off code-marked pages throughout the protection change. */
static bool brovmem_apply(uint64_t guest, uint64_t size, int prot)
{
    brovmem_view *v = NULL;
    uint64_t page;
    uint64_t run = 0;
    uint64_t run_start = 0;

    if (!(prot & PROT_WRITE) || !brovmem_range_code(guest, size)) {
        return brovmem_mprotect(guest, size, prot) == 0;
    }
    if (brovmem_mprotect(guest, size, prot & ~PROT_WRITE) != 0) {
        return false;
    }
    for (page = guest; page <= guest + size; page += BROVMEM_PAGE) {
        bool writable = false;

        if (page < guest + size) {
            if (!v || page >= v->guest + v->size) {
                v = brovmem_view_at(page);
            }
            writable = !v || !brovmem_page_code(v, page);
        }
        if (writable) {
            if (run == 0) {
                run_start = page;
            }
            run += BROVMEM_PAGE;
        } else if (run != 0) {
            if (brovmem_mprotect(run_start, run, prot) != 0) {
                return false;
            }
            run = 0;
        }
    }
    return true;
}

static bool brovmem_backing(const void *host, uint64_t size, uint32_t *source, uint64_t *offset)
{
    const uint8_t *p = (const uint8_t *)host;
    uint32_t i;

    if (brovmem_offset(host, size, offset)) {
        *source = 0;
        return true;
    }
    if (!g_views.on) {
        return false;
    }
    for (i = 0; i < g_views.adoption_count; i++) {
        brovmem_adoption *a = &g_views.adoptions[i];

        if (p >= a->host && (uint64_t)(p - a->host) <= a->size && size <= a->size - (uint64_t)(p - a->host)) {
            *source = a->source;
            *offset = a->offset + (uint64_t)(p - a->host);
            return true;
        }
    }
    return false;
}

BROVMEM_EXPORT int brovmem_map_view(uint64_t guest, uint64_t size, const void *host, int prot)
{
    uint32_t source;
    uint64_t offset;

    if (!brovmem_in_window(guest, size) || !brovmem_backing(host, size, &source, &offset)) {
        return BROVMEM_FAILED;
    }
    brovmem_charge();
    if (!g_views.on) {
        if (mmap(g_window.base + guest, (size_t)size, prot, MAP_SHARED | MAP_FIXED, g_file.fd, (off_t)offset) == MAP_FAILED) {
            return BROVMEM_FAILED;
        }
        return brovmem_count();
    }
    /* A cut may split one entry and the new view may need its own. */
    if (g_views.capacity - g_views.count < 2) {
        return BROVMEM_FULL;
    }
    if (mmap(g_window.base + guest, (size_t)size, prot & ~PROT_WRITE, MAP_SHARED | MAP_FIXED, g_views.sources[source].fd,
             (off_t)offset) == MAP_FAILED) {
        return BROVMEM_FAILED;
    }
    brovmem_views_cut(guest, size);
    brovmem_views_add(guest, size, source, offset);
    brovmem_code_map_follow(guest, size, source, offset);
    brovmem_set_bits(g_views.asks_write, guest / BROVMEM_PAGE, size / BROVMEM_PAGE, (prot & PROT_WRITE) != 0);
    if ((prot & PROT_WRITE) && !brovmem_apply(guest, size, prot)) {
        return BROVMEM_FAILED;
    }
    return brovmem_count();
}

BROVMEM_EXPORT int brovmem_unmap_view(uint64_t guest, uint64_t size)
{
    brovmem_charge();
    if (!brovmem_in_window(guest, size) || mmap(g_window.base + guest, (size_t)size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE,
             -1, 0) == MAP_FAILED) {
        return BROVMEM_FAILED;
    }
    if (g_views.on) {
        brovmem_set_bits(g_views.asks_write, guest / BROVMEM_PAGE, size / BROVMEM_PAGE, false);
        brovmem_code_map_change(guest / BROVMEM_PAGE, size / BROVMEM_PAGE, false);
        if (!brovmem_views_cut(guest, size)) {
            fprintf(stderr, "[brovan] direct window: the view table has no slot for a split the host made\n");
            brovmem_close_window("the view table lost track of a view");
            return BROVMEM_FAILED;
        }
    }
    return BROVMEM_OK;
}

BROVMEM_EXPORT int brovmem_protect(uint64_t guest, uint64_t size, int prot)
{
    if (!brovmem_in_window(guest, size)) {
        return BROVMEM_FAILED;
    }
    if (g_views.on) {
        brovmem_set_bits(g_views.asks_write, guest / BROVMEM_PAGE, size / BROVMEM_PAGE, (prot & PROT_WRITE) != 0);
        if (!brovmem_apply(guest, size, prot)) {
            return BROVMEM_FAILED;
        }
    } else if (brovmem_mprotect(guest, size, prot) != 0) {
        return BROVMEM_FAILED;
    }
    return brovmem_count();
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

/* mmap with MAP_FIXED can fail after the old mapping is gone. */
static bool brovmem_restore_views(uint64_t guest, uint64_t size, int prot)
{
    uint64_t page = guest;

    while (page < guest + size) {
        brovmem_view *v = brovmem_view_at(page);
        uint64_t stop;

        if (!v) {
            page += BROVMEM_PAGE;
            continue;
        }
        stop = v->guest + v->size < guest + size ? v->guest + v->size : guest + size;
        if (mmap(g_window.base + page, (size_t)(stop - page), prot, MAP_SHARED | MAP_FIXED, g_views.sources[v->source].fd,
                 (off_t)(v->offset + (page - v->guest))) == MAP_FAILED) {
            return false;
        }
        page = stop;
    }
    return true;
}

static int brovmem_replace_view(uint64_t guest, uint64_t size, const void *host, int prot, bool *held_code)
{
    uint32_t source;
    uint64_t offset;

    if (!g_views.on || (prot & PROT_WRITE) || !brovmem_in_window(guest, size) || !brovmem_backing(host, size, &source, &offset)) {
        return BROVMEM_FAILED;
    }
    if (g_views.capacity - g_views.count < 2) {
        return BROVMEM_FULL;
    }
    /* A compile marks its page before it reads the bytes, so a mark made after this lock lands on the new memory. */
    *held_code = brovmem_range_code(guest, size);
    brovmem_charge();
    if (mmap(g_window.base + guest, (size_t)size, prot, MAP_SHARED | MAP_FIXED, g_views.sources[source].fd, (off_t)offset) == MAP_FAILED) {
        return brovmem_restore_views(guest, size, prot) ? BROVMEM_FAILED : BROVMEM_STUCK;
    }
    brovmem_views_cut(guest, size);
    brovmem_views_add(guest, size, source, offset);
    brovmem_code_map_follow(guest, size, source, offset);
    brovmem_set_bits(g_views.asks_write, guest / BROVMEM_PAGE, size / BROVMEM_PAGE, false);
    brovmem_count();
    return g_window.over_budget ? BROVMEM_OVER_BUDGET : BROVMEM_OK;
}

BROVMEM_EXPORT int brovmem_lock_replace_view(uint64_t guest, uint64_t size, const void *host, int prot, bool *held_code)
{
    int status;

    *held_code = false;
    brovmem_lock();
    status = brovmem_replace_view(guest, size, host, prot, held_code);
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

static void brovmem_views_free(void)
{
    uint32_t i;

    for (i = 0; i < g_views.source_count; i++) {
        brovmem_source *src = &g_views.sources[i];

        if (src->code) {
            munmap(src->code, (size_t)src->code_bytes);
        }
        if (i != 0 && src->fd >= 0) {
            close(src->fd);
        }
    }
    if (g_views.slots) {
        munmap(g_views.slots, (size_t)g_views.capacity * sizeof(brovmem_view));
    }
    if (g_views.by_guest) {
        munmap(g_views.by_guest, (size_t)g_views.capacity * sizeof(uint32_t));
    }
    if (g_views.by_backing) {
        munmap(g_views.by_backing, (size_t)g_views.capacity * sizeof(uint32_t));
    }
    if (g_views.reach) {
        munmap(g_views.reach, (size_t)g_views.capacity * sizeof(uint64_t));
    }
    if (g_views.asks_write) {
        munmap(g_views.asks_write, BROVMEM_WINDOW_PAGES / 8);
    }
    if (g_code_map) {
        madvise(g_code_map, BROVMEM_WINDOW_PAGES / 8, MADV_DONTNEED);
    }
    free(g_views.sources);
    free(g_views.adoptions);
    __atomic_store_n(&g_views.on, false, __ATOMIC_RELEASE);
    memset(&g_views, 0, sizeof(g_views));
}

static uint64_t brovmem_bitmap_bytes(uint64_t file_bytes)
{
    return brovmem_round((file_bytes / BROVMEM_PAGE + 7) / 8);
}

static bool brovmem_views_start(void)
{
    if (!g_code_map) {
        g_code_map = brovmem_zeroed(BROVMEM_WINDOW_PAGES / 8);
        if (!g_code_map) {
            return false;
        }
    }
    g_views.capacity = g_window.host_limit != 0 ? g_window.host_limit : 65536;
    g_views.free_slot = BROVMEM_NO_SLOT;
    g_views.slots = brovmem_zeroed((uint64_t)g_views.capacity * sizeof(brovmem_view));
    g_views.by_guest = brovmem_zeroed((uint64_t)g_views.capacity * sizeof(uint32_t));
    g_views.by_backing = brovmem_zeroed((uint64_t)g_views.capacity * sizeof(uint32_t));
    g_views.reach = brovmem_zeroed((uint64_t)g_views.capacity * sizeof(uint64_t));
    g_views.asks_write = brovmem_zeroed(BROVMEM_WINDOW_PAGES / 8);
    g_views.sources = calloc(1, sizeof(brovmem_source));
    if (!g_views.slots || !g_views.by_guest || !g_views.by_backing || !g_views.reach || !g_views.asks_write || !g_views.sources) {
        brovmem_views_free();
        return false;
    }
    g_views.source_count = 1;
    g_views.sources[0].fd = g_file.fd;
    g_views.sources[0].refs = 1;
    g_views.sources[0].file_size = g_file.size;
    g_views.sources[0].code_bytes = brovmem_bitmap_bytes(g_file.size);
    g_views.sources[0].code = brovmem_zeroed(g_views.sources[0].code_bytes);
    if (!g_views.sources[0].code) {
        brovmem_views_free();
        return false;
    }
    __atomic_store_n(&g_views.on, true, __ATOMIC_RELEASE);
    return true;
}

BROVMEM_EXPORT bool brovmem_track_views(bool on)
{
    bool done = true;

    brovmem_lock();
    if (on && !g_views.on) {
        done = g_file.home && brovmem_views_start();
    } else if (!on && g_views.on) {
        done = g_views.count == 0 && g_views.adoption_count == 0;
        if (done) {
            brovmem_views_free();
        }
    }
    brovmem_unlock();
    return done;
}

static bool brovmem_adopted_range_free(const uint8_t *host, uint64_t size)
{
    uint32_t i;

    if (brovmem_owns(host, 1) || brovmem_owns(host + size - 1, 1)) {
        return false;
    }
    for (i = 0; i < g_views.adoption_count; i++) {
        brovmem_adoption *a = &g_views.adoptions[i];

        if (host < a->host + a->size && a->host < host + size) {
            return false;
        }
    }
    return true;
}

/* A mapping shows whole pages, so the last page of a file counts whole. The file can have grown since its first adoption. */
static bool brovmem_source_covers(brovmem_source *src, uint64_t end)
{
    struct stat st;
    uint64_t bytes;
    uint64_t *grown;

    if (end <= src->file_size) {
        return true;
    }
    if (fstat(src->fd, &st) != 0 || st.st_size < 0 || end > brovmem_round((uint64_t)st.st_size)) {
        return false;
    }
    bytes = brovmem_bitmap_bytes(brovmem_round((uint64_t)st.st_size));
    if (bytes > src->code_bytes) {
        grown = brovmem_zeroed(bytes);
        if (!grown) {
            return false;
        }
        memcpy(grown, src->code, (size_t)src->code_bytes);
        munmap(src->code, (size_t)src->code_bytes);
        src->code = grown;
        src->code_bytes = bytes;
    }
    src->file_size = brovmem_round((uint64_t)st.st_size);
    return true;
}

static uint32_t brovmem_source_for(int fd)
{
    struct stat st;
    brovmem_source *grown;
    brovmem_source *src;
    uint32_t i;

    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        return BROVMEM_NO_SLOT;
    }
    for (i = 1; i < g_views.source_count; i++) {
        src = &g_views.sources[i];
        if (src->fd >= 0 && src->dev == st.st_dev && src->ino == st.st_ino) {
            return i;
        }
    }
    for (i = 1; i < g_views.source_count && g_views.sources[i].fd >= 0; i++) {
    }
    if (i == g_views.source_count) {
        grown = realloc(g_views.sources, (size_t)(i + 1) * sizeof(brovmem_source));
        if (!grown) {
            return BROVMEM_NO_SLOT;
        }
        g_views.sources = grown;
        g_views.source_count = i + 1;
    }
    src = &g_views.sources[i];
    memset(src, 0, sizeof(*src));
    src->fd = -1;
    src->file_size = brovmem_round((uint64_t)st.st_size);
    src->code_bytes = brovmem_bitmap_bytes(src->file_size);
    src->code = brovmem_zeroed(src->code_bytes);
    if (!src->code) {
        return BROVMEM_NO_SLOT;
    }
    /* Keep the file identity alive while its views exist. */
    src->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (src->fd < 0) {
        munmap(src->code, (size_t)src->code_bytes);
        src->code = NULL;
        return BROVMEM_NO_SLOT;
    }
    src->dev = st.st_dev;
    src->ino = st.st_ino;
    return i;
}

static bool brovmem_source_viewed(uint32_t source)
{
    brovmem_view key = { 0, 0, 0, source, 0 };
    uint32_t pos = brovmem_backing_pos(&key);

    return pos < g_views.count && g_views.slots[g_views.by_backing[pos]].source == source;
}

/* A view holds its source and code bitmap even after the last adoption ends. */
static void brovmem_source_release(uint32_t source)
{
    brovmem_source *src = &g_views.sources[source];

    if (source == 0 || src->fd < 0 || src->refs != 0 || brovmem_source_viewed(source)) {
        return;
    }
    close(src->fd);
    munmap(src->code, (size_t)src->code_bytes);
    memset(src, 0, sizeof(*src));
    src->fd = -1;
}

static bool brovmem_adoption_room(void)
{
    if (g_views.adoption_count == g_views.adoption_cap) {
        uint32_t cap = g_views.adoption_cap ? g_views.adoption_cap * 2 : 16;
        brovmem_adoption *grown = realloc(g_views.adoptions, (size_t)cap * sizeof(brovmem_adoption));

        if (!grown) {
            return false;
        }
        g_views.adoptions = grown;
        g_views.adoption_cap = cap;
    }
    return true;
}

BROVMEM_EXPORT int brovmem_adopt(int fd, uint64_t offset, uint64_t size, const void *host)
{
    const uint8_t *p = (const uint8_t *)host;
    uint32_t source = BROVMEM_NO_SLOT;
    int status = BROVMEM_FAILED;

    brovmem_lock();
    if (g_views.on && size != 0 && ((offset | size | (uintptr_t)p) & (BROVMEM_PAGE - 1)) == 0 &&
        brovmem_adopted_range_free(p, size) && brovmem_adoption_room()) {
        source = brovmem_source_for(fd);
    }
    if (source != BROVMEM_NO_SLOT) {
        brovmem_source *src = &g_views.sources[source];

        if (size <= UINT64_MAX - offset && brovmem_source_covers(src, offset + size)) {
            src->refs++;
            g_views.adoptions[g_views.adoption_count++] = (brovmem_adoption){ p, size, offset, source };
            status = BROVMEM_OK;
        } else {
            brovmem_source_release(source);
        }
    }
    brovmem_unlock();
    return status;
}

BROVMEM_EXPORT bool brovmem_release_adopted(const void *host, uint64_t size)
{
    uint32_t i;
    bool found = false;

    brovmem_lock();
    for (i = 0; g_views.on && i < g_views.adoption_count; i++) {
        brovmem_adoption a = g_views.adoptions[i];

        if (a.host == host && a.size == size) {
            g_views.adoptions[i] = g_views.adoptions[--g_views.adoption_count];
            g_views.sources[a.source].refs--;
            brovmem_source_release(a.source);
            found = true;
            break;
        }
    }
    brovmem_unlock();
    return found;
}

typedef struct {
    uint64_t offset;
    bool failed;
} brovmem_write_change;

static void brovmem_take_write(brovmem_view *v, void *context)
{
    brovmem_write_change *change = context;
    uint64_t guest = v->guest + (change->offset - v->offset);

    brovmem_code_map_change(guest / BROVMEM_PAGE, 1, true);
    if (brovmem_bit(g_views.asks_write, guest / BROVMEM_PAGE) &&
        brovmem_mprotect(guest, BROVMEM_PAGE, PROT_READ) != 0) {
        change->failed = true;
    }
}

static void brovmem_give_write(brovmem_view *v, void *context)
{
    brovmem_write_change *change = context;
    uint64_t guest = v->guest + (change->offset - v->offset);

    brovmem_code_map_change(guest / BROVMEM_PAGE, 1, false);
    if (brovmem_bit(g_views.asks_write, guest / BROVMEM_PAGE) &&
        brovmem_mprotect(guest, BROVMEM_PAGE, PROT_READ | PROT_WRITE) != 0) {
        change->failed = true;
    }
}

BROVMEM_EXPORT int brovmem_mark_code(uint64_t guest, uint64_t size)
{
    brovmem_view *v = NULL;
    uint64_t page;

    if (!g_views.on || !brovmem_in_window(guest, size)) {
        return BROVMEM_FAILED;
    }
    for (page = guest & ~(BROVMEM_PAGE - 1); page < guest + size; page += BROVMEM_PAGE) {
        brovmem_write_change change;
        uint64_t index;

        if (!v || page >= v->guest + v->size) {
            v = brovmem_view_at(page);
        }
        if (!v || brovmem_page_code(v, page)) {
            continue;
        }
        change.offset = v->offset + (page - v->guest);
        change.failed = false;
        index = change.offset / BROVMEM_PAGE;
        brovmem_set_bits(g_views.sources[v->source].code, index, 1, true);
        brovmem_backing_views(v->source, change.offset, brovmem_take_write, &change);
        if (change.failed) {
            return BROVMEM_FAILED;
        }
    }
    return BROVMEM_OK;
}

typedef struct {
    uint64_t offset;
    void (*each)(void *context, uint64_t guest);
    void *context;
} brovmem_alias_walk;

static void brovmem_report_alias(brovmem_view *v, void *context)
{
    brovmem_alias_walk *walk = context;

    walk->each(walk->context, v->guest + (walk->offset - v->offset));
}

BROVMEM_EXPORT int brovmem_code_views(uint64_t guest, bool guest_write, void (*each)(void *context, uint64_t guest), void *context)
{
    uint64_t page = guest & ~(BROVMEM_PAGE - 1);
    brovmem_view *v;
    brovmem_alias_walk walk;

    if (!g_views.on || page >= BROVMEM_WINDOW_SIZE || (guest_write && !brovmem_bit(g_views.asks_write, page / BROVMEM_PAGE))) {
        return BROVMEM_CODE_NONE;
    }
    v = brovmem_view_at(page);
    if (!v) {
        return BROVMEM_CODE_NONE;
    }
    if (!brovmem_page_code(v, page)) {
        return BROVMEM_CODE_CLEAR;
    }
    if (each) {
        walk.offset = v->offset + (page - v->guest);
        walk.each = each;
        walk.context = context;
        brovmem_backing_views(v->source, walk.offset, brovmem_report_alias, &walk);
    }
    return BROVMEM_CODE_MARKED;
}

BROVMEM_EXPORT int brovmem_clear_code(uint64_t guest)
{
    uint64_t page = guest & ~(BROVMEM_PAGE - 1);
    brovmem_view *v;
    brovmem_write_change change;

    if (!g_views.on || page >= BROVMEM_WINDOW_SIZE) {
        return BROVMEM_FAILED;
    }
    v = brovmem_view_at(page);
    if (!v || !brovmem_page_code(v, page)) {
        return BROVMEM_OK;
    }
    change.offset = v->offset + (page - v->guest);
    change.failed = false;
    brovmem_set_bits(g_views.sources[v->source].code, change.offset / BROVMEM_PAGE, 1, false);
    brovmem_backing_views(v->source, change.offset, brovmem_give_write, &change);
    return change.failed ? BROVMEM_FAILED : BROVMEM_OK;
}

BROVMEM_EXPORT bool brovmem_holds_code(uint64_t guest, uint64_t size)
{
    bool code;

    if (!__atomic_load_n(&g_views.on, __ATOMIC_ACQUIRE)) {
        return false;
    }
    brovmem_lock();
    code = g_views.on && brovmem_in_window(guest, size) &&
           brovmem_range_code(guest & ~(BROVMEM_PAGE - 1), brovmem_round(size + (guest & (BROVMEM_PAGE - 1))));
    brovmem_unlock();
    return code;
}

BROVMEM_EXPORT const uint64_t *brovmem_code_map(void)
{
    return g_code_map;
}

/* Take the window lock before the file lock. */
static void brovmem_forget_code(uint64_t offset, uint64_t size)
{
    if (!__atomic_load_n(&g_views.on, __ATOMIC_ACQUIRE)) {
        return;
    }
    brovmem_lock();
    if (g_views.on) {
        brovmem_set_bits(g_views.sources[0].code, offset / BROVMEM_PAGE, size / BROVMEM_PAGE, false);
    }
    brovmem_unlock();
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
