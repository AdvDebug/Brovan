/* The guest memory of one process, shared by every CPU backend that maps it into the direct window: one memfd holds
 * the host memory of guest blocks, and the window is a host reservation where window base + A is a view of the file
 * page that backs guest address A. The library maps and protects; the backend decides what a failure means. */

#ifndef BROVMEM_H
#define BROVMEM_H

#include <stdbool.h>
#include <stdint.h>

/* Translated code masks guest addresses with the window size and reaches at most half a guard past either end, so a
 * change here changes the code format of every backend that emits direct accesses (BROV_ABI_VERSION in libunicorn). */
#define BROVMEM_PAGE 0x1000ull
#define BROVMEM_WINDOW_BITS 37
#define BROVMEM_WINDOW_SIZE (1ull << BROVMEM_WINDOW_BITS)
#define BROVMEM_WINDOW_GUARD 0x10000ull

enum {
    BROVMEM_OK = 0,
    BROVMEM_FAILED = 1,
    /* The call did its work, and the process now holds more host mappings than the budget allows. */
    BROVMEM_OVER_BUDGET = 2,
    /* The view was not made, and the range could not be returned to no access, so it may still show a view. */
    BROVMEM_STUCK = 3
};

#ifdef __cplusplus
extern "C" {
#endif

/* Reserves the window and creates the file. Only the first call does the work; later calls return its result. 0 or
 * an errno value. */
int brovmem_open(uint64_t file_bytes, uint32_t mapping_budget);

void *brovmem_alloc(uint64_t size);
bool brovmem_free(void *ptr, uint64_t size);
bool brovmem_discard(void *ptr, uint64_t size);
bool brovmem_owns(const void *ptr, uint64_t size);

/* A spin lock that the mapping calls below need. The fault handler may only try it. */
void brovmem_lock(void);
bool brovmem_trylock(void);
void brovmem_unlock(void);

/* Need no lock, and are safe in a signal handler. The window base is aligned to BROVMEM_WINDOW_GUARD. */
uint8_t *brovmem_window_base(void);
bool brovmem_window_open(void);
const char *brovmem_close_reason(void);

/* The caller holds the lock. On a closed window, or for a range outside it or outside the file, a mapping call changes
 * nothing and returns BROVMEM_FAILED. */
bool brovmem_backs(uint64_t guest, uint64_t size, const void *host);
int brovmem_map_view(uint64_t guest, uint64_t size, const void *host, int prot);
int brovmem_unmap_view(uint64_t guest, uint64_t size);
int brovmem_protect(uint64_t guest, uint64_t size, int prot);
void brovmem_close_window(const char *why);

/* As above, for a caller that does not hold the lock: they take it themselves. A view that cannot be made, or that
 * goes over the budget, leaves the range with no access, or returns BROVMEM_STUCK. */
int brovmem_lock_map_view(uint64_t guest, uint64_t size, const void *host, int prot);
int brovmem_lock_unmap_view(uint64_t guest, uint64_t size);
int brovmem_lock_protect(uint64_t guest, uint64_t size, int prot);

#ifdef __cplusplus
}
#endif

#endif
