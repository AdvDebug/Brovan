/* One memfd backs guest blocks. The window aliases each page at its base plus the guest address. */

#ifndef BROVMEM_H
#define BROVMEM_H

#include <stdbool.h>
#include <stdint.h>

/* The window mask and half-guard reach are part of the translated code ABI (BROV_ABI_VERSION). */
#define BROVMEM_PAGE 0x1000ull
#define BROVMEM_WINDOW_BITS 37
#define BROVMEM_WINDOW_SIZE (1ull << BROVMEM_WINDOW_BITS)
#define BROVMEM_WINDOW_GUARD 0x10000ull

enum {
    BROVMEM_OK = 0,
    BROVMEM_FAILED = 1,
    /* The mapping succeeded and exceeded the host mapping budget. */
    BROVMEM_OVER_BUDGET = 2,
    /* The range could not be made inaccessible and may still show a view. */
    BROVMEM_STUCK = 3,
    /* The view table is full. brovmem_map_view leaves the range intact; brovmem_lock_map_view revokes access. */
    BROVMEM_FULL = 4
};

enum {
    /* The page does not ask for write, so the fault is the guest's. */
    BROVMEM_CODE_NONE = 0,
    /* The page asks for write and its backing holds no code: another thread cleared the mark first. */
    BROVMEM_CODE_CLEAR = 1,
    /* The page asks for write and its backing holds code. */
    BROVMEM_CODE_MARKED = 2
};

#ifdef __cplusplus
extern "C" {
#endif

/* The first open's result (zero or errno) is reused for the life of the process. */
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

/* Caller holds the lock. Mapping calls reject a closed window or invalid range with BROVMEM_FAILED. */
bool brovmem_backs(uint64_t guest, uint64_t size, const void *host);
int brovmem_map_view(uint64_t guest, uint64_t size, const void *host, int prot);
int brovmem_unmap_view(uint64_t guest, uint64_t size);
int brovmem_protect(uint64_t guest, uint64_t size, int prot);
void brovmem_close_window(const char *why);

/* These take the window lock. A failed or over-budget map revokes access or returns BROVMEM_STUCK. */
int brovmem_lock_map_view(uint64_t guest, uint64_t size, const void *host, int prot);
/* Shows other memory with the same bytes in place of views that have the protection prot, which has no write access. Every
   processor sees the old or the new memory. OK and OVER_BUDGET show the new memory, FAILED and FULL keep the old. Here
   OVER_BUDGET stays until a recount finds the mappings below the budget. */
int brovmem_lock_replace_view(uint64_t guest, uint64_t size, const void *host, int prot, bool *held_code);
int brovmem_lock_unmap_view(uint64_t guest, uint64_t size);
int brovmem_lock_protect(uint64_t guest, uint64_t size, int prot);

/* Takes the window lock. Disable tracking only after all views and adoptions are gone. */
/* Window views have no execute access, and pages holding code have no write access. */
bool brovmem_track_views(bool on);
/* An adopted file range can back a window view. Adoptions of the same file share code marks. */
int brovmem_adopt(int fd, uint64_t offset, uint64_t size, const void *host);
/* After the adoption's last view is gone. */
bool brovmem_release_adopted(const void *host, uint64_t size);

/* Code mark operations need tracking and the window lock. */
/* mark_code fails if write access cannot be revoked from a view. */
/* code_views classifies guest and host writes. For MARKED it calls the optional callback for every alias. */
/* clear_code restores write access to views that requested it. */
int brovmem_mark_code(uint64_t guest, uint64_t size);
int brovmem_code_views(uint64_t guest, bool guest_write, void (*each)(void *context, uint64_t guest), void *context);
int brovmem_clear_code(uint64_t guest);

/* Takes the window lock. */
bool brovmem_holds_code(uint64_t guest, uint64_t size);

/* Lock-free bitmap with one bit per window page. Bits are published with release before code can run. */
/* NULL until tracking first starts. The bitmap stays mapped for the process and reads as zero with tracking off. */
const uint64_t *brovmem_code_map(void);

#ifdef __cplusplus
}
#endif

#endif
