/* Brovan extensions to Unicorn. Applied to the upstream tree at build time by
 * Brovan.Unicorn.targets; see patches.manifest for the anchor list.
 *
 * This header is pulled into uc_priv.h and tcg.h, so it must not depend on any
 * Unicorn or QEMU type.
 */
#ifndef BROVAN_UC_H
#define BROVAN_UC_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

#define BROV_ABI_VERSION 10u
#define BROV_BLOB_MAGIC 0x4356524Bu /* "KRVC" */

/* The guest backing file exists only on a host whose TCG backend emits direct guest memory accesses. */
#ifndef BROV_HOST_HAS_DIRECT_EMITTER
#if defined(__aarch64__) && defined(__linux__)
#define BROV_HOST_HAS_DIRECT_EMITTER 1
#else
#define BROV_HOST_HAS_DIRECT_EMITTER 0
#endif
#endif

struct uc_struct;
void brov_window_view(struct uc_struct *uc, uint64_t guest, uint64_t size, void *host, uint32_t perms);
void brov_window_unview(struct uc_struct *uc, uint64_t guest, uint64_t size, void *host);
void brov_window_protect(struct uc_struct *uc, uint64_t guest, uint64_t size, void *host, uint32_t perms);
void brov_window_narrow(struct uc_struct *uc, uint64_t guest, void *host);
void brov_window_widen(struct uc_struct *uc, uint64_t guest, void *host, uint32_t perms);
void brov_window_drop_write(struct uc_struct *uc, uint64_t guest, uint64_t size, uintptr_t host);
uint64_t brov_window_emit_mask(void);
void brov_window_note_reuse(uint32_t groups, uint32_t sites, uint32_t refused);
void brov_window_bind(struct uc_struct *uc);
void brov_window_note_site(void);
bool brov_window_code_has_sites(void);
bool brov_window_reserved(void);
void brov_window_forget_sites(void);
bool brov_window_checking(void);
void brov_window_check_store(struct uc_struct *uc, uint64_t guest, void *host, uint32_t perms);

/* Blocks translated in budget mode carry a decrement the others do not, so a
 * blob is only interchangeable with a run in the same mode. */
#define BROV_BLOB_FLAG_BUDGET 0x1u

/* Blocks translated with the direct memory window hold its mask and need the window to run. */
#define BROV_BLOB_FLAG_DIRECT 0x2u

/* Blocks translated with CF_PARALLEL. No lookup of an engine in the other mode finds one. */
#define BROV_BLOB_FLAG_PARALLEL 0x4u

/* One flag from this bit up for each brov_switch, so a blob loads only into a run with the same switches. */
#define BROV_BLOB_SWITCH_SHIFT 8
#define BROV_BLOB_SWITCH_MASK (0xffffffu << BROV_BLOB_SWITCH_SHIFT)

/* The kill switches that change translated code. BROVAN_NO_FAR_CHAIN changes it too, but it is a block flag. */
#define BROV_SWITCHES(X)                                                       \
    X(NO_FPVEC)                                                                \
    X(NO_SSEVEC)                                                               \
    X(NO_VECMEM)                                                               \
    X(NO_REP_FAST)                                                             \
    X(NO_LDST_KEEP)                                                            \
    X(NO_JMP_INLINE)                                                           \
    X(NO_JMP_STUB)                                                             \
    X(NO_JMP_FAST)                                                             \
    X(NO_XMM_GLOBALS)                                                          \
    X(NO_LRCPC)                                                                \
    X(NO_COLD_PROBE)                                                           \
    X(NO_LD_NEWREG)                                                            \
    X(NO_WIN_REUSE)                                                            \
    X(DIRECT_MEM_CHECK)                                                        \
    X(NO_SHORT_EXIT_CHECK)                                                     \
    X(NO_REUSE_ADDR_FOLD)                                                      \
    X(NO_REUSE_STORE_GUARD)

#define BROV_SWITCH_ID(name) BROV_SWITCH_##name,
#define BROV_SWITCH_ENV(name) "BROVAN_" #name,

typedef enum brov_switch {
    BROV_SWITCHES(BROV_SWITCH_ID)
    BROV_SWITCH_COUNT
} brov_switch;

static inline bool brov_switch_set(brov_switch id)
{
    static const char *const names[BROV_SWITCH_COUNT] = { BROV_SWITCHES(BROV_SWITCH_ENV) };
    static signed char state[BROV_SWITCH_COUNT];

    if (state[id] == 0) {
        state[id] = getenv(names[id]) != NULL ? 2 : 1;
    }
    return state[id] == 2;
}

/* A guest spinning on pause makes no progress until another thread runs, so a
 * pause is charged against the slice budget, like PAUSE-loop exiting on a
 * hypervisor. The cost leaves room for the spin ntdll runs before every wait,
 * which is about a hundred pauses. */
#define BROV_PAUSE_BUDGET_COST 512

/* A 16 byte access for the TLB probe. MO_SIZE stops at 8 bytes, so no MemOp value uses this bit. */
#define BROV_MO_V128 0x100

/* The reservation is laid out [slot table][arena][code gen buffer]. Replaying a
 * single base address therefore pins every object whose address gets baked into
 * generated code. */
#define BROV_SLOT_AREA_SIZE (64u * 1024u)
/* Holds uc, tcg_ctx and the jump table. Changing it moves the code buffer, and
 * the blob header records that base, so an older jit cache is rejected. */
#define BROV_ARENA_SIZE (512u * 1024u)
#define BROV_RESERVE_HEADER_SIZE (BROV_SLOT_AREA_SIZE + BROV_ARENA_SIZE)
#define BROV_MAX_SLOTS (BROV_SLOT_AREA_SIZE / sizeof(void *))
#define BROV_DEFAULT_SLOTS 4096u

/* Fraction of restored blocks that may fail guest-source verification before the
 * whole blob is discarded: a mostly-invalidated cache is slower than none. */
#define BROV_MAX_STALE_PERCENT 25u

typedef enum brov_reason {
    BROV_OK = 0,
    BROV_REASON_NO_RESERVATION,
    BROV_REASON_UNSUPPORTED_TARGET,
    BROV_REASON_TRUNCATED,
    BROV_REASON_MAGIC,
    BROV_REASON_ABI,
    BROV_REASON_LAYOUT,
    BROV_REASON_HOST,
    BROV_REASON_TARGET,
    BROV_REASON_BASE_MISMATCH,
    BROV_REASON_PROLOGUE,
    BROV_REASON_ARENA_MISMATCH,
    BROV_REASON_CODE_HASH,
    BROV_REASON_SLOT_OVERFLOW,
    BROV_REASON_AUDIT,
    BROV_REASON_TOO_MANY_STALE,
    BROV_REASON_EMPTY,
    BROV_REASON_BLOATED,
    BROV_REASON_SLOT_UNRESOLVED,
    BROV_REASON_BUDGET,
    BROV_REASON_DIRECT,
    BROV_REASON_SWITCHES,
    BROV_REASON_PARALLEL,
    BROV_REASON_MAX
} brov_reason;

/* Slot contents are not all the same kind of thing. Helpers live in unicorn's
 * image and are stored relative to it; a hook callback is a host callback the
 * embedder registered - for Brovan a .NET thunk, which lands somewhere new every
 * run - so it is stored as the identity of the hook that owns it and looked up
 * again on load. */
#define BROV_SLOT_IMAGE 0u
#define BROV_SLOT_HOOK 1u

typedef struct brov_slot_record_t {
    uint32_t kind;
    uint32_t hook_idx;  /* BROV_SLOT_HOOK: which uc->hook[] list */
    uint64_t detail;    /* BROV_SLOT_IMAGE: offset from the image anchor */
    uint64_t tag;       /* BROV_SLOT_HOOK: identity of the owning hook */
} brov_slot_record_t;

/* Restored blocks that later turn out to be unusable leave their code behind:
 * nothing can move it, because other blocks branch to it by absolute address.
 * Once the buffer is mostly dead weight the blob is dropped so the next save
 * starts compact again. */
#define BROV_MIN_LIVE_PERCENT 50u

/* brov_configure() flags. */
#define BROV_CFG_ENABLE_CACHE 0x1u
#define BROV_CFG_STRICT_AUDIT 0x2u /* also flag pointers into the interior of a tracked object */

typedef struct brov_config_t {
    uint32_t struct_size;
    uint32_t flags;
    uint64_t reserve_base; /* 0: let the OS choose and report it back */
    uint64_t reserve_size; /* 0: default */
    uint32_t slot_count;   /* 0: BROV_DEFAULT_SLOTS */
    uint32_t reserved;
    uint64_t retire_limit; /* 0: none. Bytes the retire list holds before it ends the runs it waits for. */
} brov_config_t;

typedef struct brov_cc_info_t {
    uint32_t struct_size;
    uint32_t last_reason;

    uint64_t reservation_base;
    uint64_t reservation_size;
    uint64_t code_gen_buffer;
    uint64_t code_gen_buffer_size;
    uint64_t code_gen_used;

    uint64_t tb_count;
    uint64_t flush_count;

    uint32_t slot_count;
    uint32_t slots_used;
    uint32_t slots_overflowed;

    uint64_t load_count;
    uint64_t loaded_tbs;
    uint64_t stale_tbs;
    uint64_t save_count;
} brov_cc_info_t;

/* Populated by a failed audit so the offending site can be reported rather than
 * silently dropped. */
typedef struct brov_audit_result_t {
    uint32_t struct_size;
    uint32_t hit_count;
    uint64_t first_offset;
    uint64_t first_value;
    char first_object[32];
    uint32_t first_context_before;
    uint32_t first_context_bytes;
    uint8_t first_context[48];
} brov_audit_result_t;

typedef struct brov_blob_header_t {
    uint32_t magic;
    uint32_t abi;
    uint32_t header_bytes;
    uint32_t flags;

    uint64_t layout_fingerprint;
    uint64_t host_fingerprint;
    uint32_t target_arch;
    uint32_t target_mode;

    uint64_t reservation_base;
    uint64_t reservation_size;
    uint64_t code_gen_buffer_off;
    uint64_t code_gen_buffer_size;
    uint64_t code_gen_used;

    uint64_t prologue_hash;
    uint64_t prologue_bytes;

    uint64_t uc_off;
    uint64_t tcg_ctx_off;
    uint64_t arena_used;

    uint64_t region_current;
    uint64_t region_agg_size_full;

    uint32_t slot_count;
    uint32_t slots_used;
    uint64_t tb_count;

    uint64_t code_hash;
} brov_blob_header_t;

typedef struct brov_tb_record_t {
    uint64_t offset; /* from code_gen_buffer */
    uint64_t src_hash;
} brov_tb_record_t;

struct uc_struct;

/* rdtsc answered in helper_rdtsc from the embedder's clock, as counts since
 * host_start at qpc_freq, plus the skew, times the TSC ticks per count. */
typedef struct brov_tsc_t {
    uint32_t armed;
    uint32_t reserved;
    int64_t host_start;
    int64_t host_freq;
    int64_t qpc_freq;
    int64_t skew_counts;
    uint64_t tsc_per_qpc;
} brov_tsc_t;

/* brov_reg_ptr flags. A register is only writable through its pointer when
 * uc_reg_write() would have done nothing but store to it: the program counter is
 * excluded because writing it also raises quit_request and flushes translated
 * blocks. */
#define BROV_REG_READABLE 0x1u
#define BROV_REG_WRITABLE 0x2u

struct CPUState;

/* Installed from inside the per-target translation unit, which is the only place
 * TCGContext and TranslationBlock are complete types. Mirrors how Unicorn wires
 * up uc->tb_flush / uc->uc_gen_tb. */
struct brov_ops {
    int (*info)(struct uc_struct *uc, brov_cc_info_t *out);
    int (*audit)(struct uc_struct *uc, brov_audit_result_t *out);
    int (*save)(struct uc_struct *uc, void **blob, size_t *len);
    int (*load)(struct uc_struct *uc, const void *blob, size_t len);
    int (*resolve)(struct uc_struct *uc, uint32_t *resolved, uint32_t *remaining);
    int (*reg_ptr)(struct CPUState *cpu, int regid, void **ptr, size_t *size, uint32_t *flags);
    void (*set_budget)(struct CPUState *cpu, int32_t budget);
    int32_t *(*budget_ptr)(struct CPUState *cpu);
    bool (*page_has_tbs)(struct uc_struct *uc, uint64_t ram_addr);
    void (*set_window_base)(struct CPUState *cpu, uint64_t base);
    void (*release)(struct uc_struct *uc);
    struct CPUState *(*create_cpu)(struct uc_struct *uc, uint32_t block_entries);
    void (*release_cpu)(struct CPUState *cpu);
    void (*flush_cpu)(struct CPUState *cpu);
    void (*sync_cpu)(struct CPUState *cpu);
    void (*reset_write)(struct uc_struct *uc, uint64_t guest, uint64_t size);
    void (*commit_hold)(struct uc_struct *uc);
    void (*commit_release)(struct uc_struct *uc);
};

/* One jump cache entry. See brovan_tcg_budget.inc.h.
 *
 * tc_ptr comes first so a probe loading both fields gets the branch target
 * before the key it compares. The key is the guest pc with a small id for the
 * flag set above bit 48, which a guest pc never reaches, so one 64 bit compare
 * covers pc, flags and cflags together.
 *
 * Each processor has its own table, in the tail after its CPU object, so a block
 * reaches it at a fixed offset from env.
 *
 * Two ways per set, side by side in one cache line, so two hot targets with the
 * same hash do not evict each other. A probe tries way 0, then way 1. */
#define BROV_JMP_SET_BITS 14
#define BROV_JMP_WAYS 2u
#define BROV_JMP_SIZE ((1u << BROV_JMP_SET_BITS) * BROV_JMP_WAYS)
#define BROV_JMP_SET_MASK ((1u << BROV_JMP_SET_BITS) - 1u)
#define BROV_JMP_ENTRY_SHIFT 4
#define BROV_JMP_SET_SHIFT (BROV_JMP_ENTRY_SHIFT + 1)
#define BROV_JMP_HASH_SHIFT 16
#define BROV_JMP_ID_SHIFT 48
#define BROV_JMP_FLAGSETS 64

typedef struct brov_jmp_entry {
    const void *tc_ptr;
    uint64_t key;
} brov_jmp_entry;

typedef struct brov_flagset {
    uint32_t flags;
    uint32_t cf_mask;
} brov_flagset;

/* The last flag set that the lookup helper keyed, and its shifted id. The lookup stub loads
 * these fields by offset. */
typedef struct brov_lookup_state {
    uint64_t flags;
    uint64_t key;
    struct brov_jmp_entry *table;
} brov_lookup_state;

#define BROV_LOOKUP_NO_FLAGS UINT64_MAX

/* Demand-zero memory after each CPU object, at BROV_TAIL_OFFSET of the object size, so its table becomes resident
 * only as it fills. */
typedef struct brov_proc_tail {
    brov_lookup_state lookup;
    unsigned jmp_flush;
    unsigned char jmp_dirty;
    brov_jmp_entry jmp[BROV_JMP_SIZE];
    /* One bit per set, set when way 1 was filled last. Only the owner reads or writes it. */
    unsigned char jmp_last[BROV_JMP_SIZE / BROV_JMP_WAYS / 8];
} brov_proc_tail;

#define BROV_TAIL_ALIGN 4096u
#define BROV_TAIL_OFFSET(size) (((size_t)(size) + BROV_TAIL_ALIGN - 1) & ~(size_t)(BROV_TAIL_ALIGN - 1))
#define BROV_TAIL_ENV_OFF ((intptr_t)BROV_TAIL_OFFSET(sizeof(ArchCPU)) - (intptr_t)offsetof(ArchCPU, env))

#define BROV_MAX_PROCESSORS 64u
#define BROV_MAX_NESTED 64

/* The run state of one processor, in its CPUState. Upstream Unicorn keeps these fields on uc under the same names. A
 * generation names one run of the processor, so a stop for a run that has ended does not end a later one. */
#define BROVAN_RUN_FIELDS                                                      \
    sigjmp_buf jmp_bufs[BROV_MAX_NESTED];                                      \
    uint64_t exits[BROV_MAX_NESTED];                                           \
    uint64_t invalid_addr;                                                     \
    struct TranslationBlock *last_tb;                                          \
    struct brov_proc_tail *tail;                                               \
    uint64_t start_gen;                                                        \
    uint64_t run_gen;                                                          \
    uint64_t stop_gen;                                                         \
    uint64_t counts[BROV_PROC_COUNTS];                                         \
    uint64_t fetch_addr;                                                       \
    uint64_t fetch_pass[2];                                                    \
    uint64_t run_seq;                                                          \
    uint64_t code_store_ram;                                                   \
    uintptr_t code_store_host;                                                 \
    uint32_t code_store_size;                                                  \
    bool code_store;                                                           \
    size_t emu_count;                                                          \
    size_t emu_counter;                                                        \
    int invalid_error;                                                         \
    int nested_level;                                                          \
    int size_recur_mem;                                                        \
    int tlb_lock;                                                              \
    uint32_t id;                                                               \
    uint32_t fetch_size;                                                       \
    uint64_t map_seen;                                                         \
    bool exclusive_held;                                                       \
    int exclusive_waiting;                                                     \
    bool fetch_retry;                                                          \
    bool emulation_done;                                                       \
    bool stop_request;                                                         \
    bool stop_local;                                                           \
    bool quit_request;                                                         \
    bool skip_sync_pc_on_exit;

/* The processor whose run the calling thread is inside. A thread outside every run gets processor 0. An engine
 * with one processor reads no thread-local, because per instruction and per access helpers ask on the hook path. */
typedef struct brov_running_t {
    struct uc_struct *uc;
    struct CPUState *cpu;
} brov_running_t;

#ifdef _MSC_VER
extern __declspec(thread) brov_running_t brov_running;
#else
extern __thread brov_running_t brov_running;
#endif

#define brov_cpu(u) ((u)->brov_cpu_count <= 1 || brov_running.uc != (u) ? (u)->cpu : brov_running.cpu)
#define BROV_RUN(u) (&brov_cpu(u)->brov_run)
/* The processor whose run the calling thread is inside, NULL on a thread outside every run. */
#define brov_cpu_in_run(u) (brov_running.uc == (u) ? brov_running.cpu : NULL)

/* See brovan_notdirty.inc.h. */
typedef struct brov_alias_range {
    uint64_t guest;
    uint64_t size;
    uintptr_t host;
} brov_alias_range;

/* Processors walk the set without a lock, so a change publishes a new set and retires the old one. */
typedef struct brov_alias_set {
    uint32_t count;
    brov_alias_range ranges[];
} brov_alias_set;

/* The mappings of [host, host + size): each call gives the part of the next range from *next on that covers it. The
 * caller reads the set once (atomic_rcu_read) and walks that one. */
static inline bool brov_alias_next(const brov_alias_set *set, uintptr_t host, uint64_t size, uint32_t *next,
                                   brov_alias_range *part)
{
    while (set && *next < set->count) {
        const brov_alias_range *alias = &set->ranges[(*next)++];
        uintptr_t lo = host > alias->host ? host : alias->host;
        uintptr_t hi = host + size < alias->host + alias->size ? host + size : alias->host + alias->size;

        if (lo < hi) {
            part->guest = alias->guest + (lo - alias->host);
            part->size = hi - lo;
            part->host = lo;
            return true;
        }
    }
    return false;
}

/* The index of way 0 of the set. brovan_tcg_lookup.inc.h and the lookup stub emit the
 * same hash and key. They must agree or a block is taken for the wrong guest address. */
static inline unsigned brov_jmp_set(uint64_t pc)
{
    return (unsigned)((pc ^ (pc >> BROV_JMP_HASH_SHIFT)) & BROV_JMP_SET_MASK) * BROV_JMP_WAYS;
}

static inline uint64_t brov_jmp_key(uint64_t pc, unsigned id)
{
    return pc | ((uint64_t)id << BROV_JMP_ID_SHIFT);
}

/* One processor's counts, in the order brov_processor_counts gives them: why an exclusive step ran, then the events
 * with several processors, then the RCPC accesses translated and those that took the slow path unaligned
 * (brovan_order.inc.h), then the lookup helper's answers from the jump table, its block lookups and its fills that
 * replaced a live entry (brovan_tcg_budget.inc.h). */
enum {
    BROV_ATOMIC_UNALIGNED,
    BROV_ATOMIC_PAGE,
    BROV_ATOMIC_HOOK,
    BROV_ATOMIC_NO_HOST64,
    BROV_ATOMIC_NO_HOST128,
    BROV_SMP_MAP_SYNCS,
    BROV_SMP_SECTIONS,
    BROV_SMP_SECTIONS_REFUSED,
    BROV_SMP_PENDING_EXITS,
    BROV_SMP_CODE_ALIAS_STORES,
    BROV_SMP_RCPC_ACCESSES,
    BROV_SMP_RCPC_UNALIGNED,
    BROV_JMP_HELPER_HITS,
    BROV_JMP_LOOKUPS,
    BROV_JMP_EVICTS,
    BROV_PROC_COUNTS
};
#define BROV_ATOMIC_REASONS BROV_SMP_MAP_SYNCS

/* On the processor's own thread. */
#define brov_proc_count(cpu, what) ((cpu)->brov_run.counts[(what)]++)

/* Counts of the retire list (brovan_retire.inc.c) and of the view copies that feed it (brovan_flatview.inc.c). The
 * binding reads them without the lock. */
typedef struct brov_retire_state {
    int64_t entries;
    int64_t bytes;
    uint64_t freed_at_once;
    uint64_t deferred;
    uint64_t freed_later;
    uint64_t over_limit;
    uint64_t view_copies;
    uint64_t view_copy_refused;
} brov_retire_state;

typedef void (*brov_retire_fn)(void *p, void *arg);

/* A processor inside a run, with its run sequence (brovan_retire.inc.c). */
typedef struct brov_run_seen {
    uint32_t id;
    uint64_t seq;
} brov_run_seen;

/* The binding's exclusive section (brov_set_exclusive). take returns false to refuse. Neither may throw. */
typedef bool (*brov_exclusive_take_fn)(void *user, uint32_t id);
typedef void (*brov_exclusive_give_fn)(void *user, uint32_t id);

#define BROVAN_UC_FIELDS                                                       \
    uint32_t brov_last_reason;                                                 \
    uint32_t brov_budget_mode;                                                 \
    void *brov_ram_starts;                                                     \
    unsigned brov_ram_starts_cap;                                              \
    uint32_t brov_mem_hook_sig;                                                \
    brov_tsc_t brov_tsc;                                                       \
    brov_flagset brov_flagsets[BROV_JMP_FLAGSETS];                             \
    unsigned brov_flagset_n;                                                   \
    unsigned char brov_jmp_off;                                                \
    brov_alias_set *brov_alias_set;                                            \
    bool brov_protect_batch;                                                   \
    bool brov_parallel;                                                        \
    struct CPUState *brov_cpus[BROV_MAX_PROCESSORS];                           \
    uint32_t brov_cpu_count;                                                   \
    size_t brov_cpu_bytes;                                                     \
    uint64_t brov_tb_mutex[8];                                                 \
    uintptr_t brov_tb_owner;                                                   \
    uint32_t brov_tb_depth;                                                    \
    int brov_flush_pending;                                                    \
    bool brov_flush_taken;                                                     \
    uint32_t brov_flush_waits;                                                 \
    brov_run_seen brov_flush_wait[BROV_MAX_PROCESSORS];                        \
    struct brov_retired *brov_retired;                                         \
    int brov_retire_lock;                                                      \
    brov_retire_state brov_retire_counts;                                      \
    struct FlatView *brov_view_copy;                                           \
    uint32_t brov_commit_hold;                                                 \
    GArray *brov_held_regions;                                                 \
    uint64_t brov_map_version;                                                 \
    brov_exclusive_take_fn brov_excl_take;                                     \
    brov_exclusive_give_fn brov_excl_give;                                     \
    void *brov_excl_user;                                                      \
    struct brov_ops brov;

#define BROV_PIN_MAX 32
#define BROV_XMM_MAX 16

#define BROV_BUDGET_OFF \
    ((intptr_t)offsetof(ArchCPU, neg.brov_insn_budget) - (intptr_t)offsetof(ArchCPU, env))

#define BROVAN_TCG_FIELDS                                                      \
    uint8_t brov_host_order;                                                   \
    uint8_t brov_order_after;                                                  \
    void **brov_slots;                                                         \
    uint32_t *brov_slot_map;                                                   \
    uint32_t brov_slot_count;                                                  \
    uint32_t brov_slot_map_mask;                                               \
    uint32_t brov_slots_used;                                                  \
    uint32_t brov_slots_overflowed;                                            \
    uint64_t brov_prologue_hash;                                               \
    uint64_t brov_prologue_bytes;                                              \
    uint64_t brov_load_count;                                                  \
    uint64_t brov_loaded_tbs;                                                  \
    uint64_t brov_stale_tbs;                                                   \
    uint64_t brov_save_count;                                                  \
    void *brov_pending;                                                        \
    uint64_t brov_pending_count;                                               \
    uint64_t brov_pending_flush;                                               \
    struct TCGLabel *brov_exitreq_label;                                       \
    bool brov_exitreq_wide;                                                    \
    bool brov_exitreq_folded;                                                  \
    struct TCGOp *brov_budget_insns;                                           \
    void *brov_lookup_stub;                                                    \
    void *brov_pin_stub[2];                                                    \
    void *brov_pin_home[2];                                                    \
    unsigned brov_pin_flushes;                                                 \
    int32_t brov_pin_ofs[BROV_PIN_MAX];                                        \
    uint8_t brov_pin_reg[BROV_PIN_MAX];                                        \
    uint8_t brov_pin_type[BROV_PIN_MAX];                                       \
    uint32_t brov_pin_reg_mask[TCG_TARGET_NB_REGS];                            \
    uint32_t brov_pin_all;                                                     \
    uint32_t brov_pin_caller;                                                  \
    uint32_t brov_pin_lazy_ok;                                                 \
    uint32_t brov_pin_env_held;                                                \
    uint32_t brov_pin_env_span;                                                \
    uint8_t brov_pin_count;                                                    \
    uint16_t brov_pin_sync;                                                    \
    TCGv_i32 brov_budget;                                                      \
    TCGRegSet brov_ldst_kept;                                                  \
    TCGRegSet brov_ldst_live;                                                  \
    uint64_t brov_win_mask;                                                    \
    TCGv_vec brov_xmm[BROV_XMM_MAX];                                           \
    uint16_t brov_xmm_first;                                                   \
    uint8_t brov_xmm_count;                                                    \
    bool brov_xmm_on;

/* The slot table is interned during code generation (inside the tcg.c
 * translation unit) and rebuilt after a load (inside translate-all.c). Both
 * need the identical probe sequence, so it lives here. */
static inline uint32_t brov_slot_hash(const void *fn)
{
    uint64_t v = (uint64_t)(uintptr_t)fn >> 4;
    v *= 0x9e3779b97f4a7c15ULL;
    return (uint32_t)(v >> 32);
}

/* Returns the index of an existing slot, or the map bucket to fill (via
 * *bucket) when the pointer is not interned yet. */
static inline uint32_t brov_slot_find(void *const *slots, const uint32_t *map,
                                      uint32_t mask, const void *fn,
                                      uint32_t *bucket)
{
    uint32_t i = brov_slot_hash(fn) & mask;

    for (;;) {
        uint32_t entry = map[i];
        if (entry == 0) {
            *bucket = i;
            return (uint32_t)-1;
        }
        if (slots[entry - 1] == fn) {
            return entry - 1;
        }
        i = (i + 1) & mask;
    }
}

static inline uint32_t brov_slot_intern(void **slots, uint32_t *map, uint32_t mask,
                                        uint32_t *used, uint32_t count, const void *fn)
{
    uint32_t bucket = 0;
    uint32_t idx = brov_slot_find(slots, map, mask, fn, &bucket);

    if (idx != (uint32_t)-1) {
        return idx;
    }
    if (*used >= count) {
        return (uint32_t)-1;
    }
    idx = (*used)++;
    slots[idx] = (void *)(uintptr_t)fn;
    map[bucket] = idx + 1;
    return idx;
}

/* Defined in brovan_uc_api.inc.c (appended to uc.c) and therefore global to the
 * whole library; the per-target implementations are all static. */
void *brov_alloc_uc(size_t size);
void brov_free_uc(void *p);
void brov_release_uc(struct uc_struct *uc);
void *brov_alloc_arena(size_t size);
void brov_free_arena(void *p);
bool brov_reservation(uint64_t *base, uint64_t *size, uint32_t *slot_count);
uint64_t brov_arena_offset(const void *p);
uint64_t brov_arena_used(void);
uintptr_t brov_image_base(void);
bool brov_image_range(uint64_t *lo, uint64_t *hi);
void brov_jmp_clear_pc(struct uc_struct *uc, uint64_t pc);
void brov_jmp_clear_cpu(struct CPUState *cpu);
void brov_tb_lock(struct uc_struct *uc);
void brov_tb_unlock(struct uc_struct *uc);
bool brov_tb_held(struct uc_struct *uc);
void brov_tb_release(struct uc_struct *uc);
void brov_tb_landing(struct CPUState *cpu);
void brov_tb_check(bool held);
bool brov_tb_flush_deferred(struct uc_struct *uc);
void brov_retire(struct uc_struct *uc, brov_retire_fn fn, void *p, void *arg, size_t bytes, bool own_run);
void brov_retire_close(struct uc_struct *uc);
struct list;
void *brov_list_append(struct list *list, void *data);
void *brov_list_insert(struct list *list, void *data);
bool brov_list_retire(struct uc_struct *uc, struct list *list, void *data);
bool brov_alias_slow_stores(struct uc_struct *uc, uintptr_t host, uint64_t size);
void brov_alias_slow_now(struct uc_struct *uc, uintptr_t host, uint64_t size);

/* More than one processor: the only case in which another host thread translates, invalidates or touches a TLB of the
 * engine during a run. */
#define brov_engine_shared(u) ((u)->brov_cpu_count > 1)

/* page_collection_lock takes the translation lock, and its unlock has no uc. */
#define brov_pages_unlock(u, pages) do { page_collection_unlock(pages); brov_tb_unlock(u); } while (0)

/* BROVAN_LOCK_ORDER=1: the translation lock is held where blocks are linked, chained and invalidated, and never at a
 * hook call or a loop exit. */
extern signed char brov_lock_checks;
#define brov_tb_assert_held() do { if (brov_lock_checks != 0) { brov_tb_check(true); } } while (0)
#define brov_tb_assert_unheld() do { if (brov_lock_checks != 0) { brov_tb_check(false); } } while (0)
bool brov_jmp_enabled(struct uc_struct *uc);
void *brov_cpu_alloc(struct uc_struct *uc, size_t size);
void brov_cpu_free(struct uc_struct *uc, void *cpu);
void brov_cpu_register(struct uc_struct *uc, struct CPUState *cpu);
void brov_processors_release(struct uc_struct *uc);
void brov_run_begin(struct CPUState *cpu);
void brov_stop_cpu(struct CPUState *cpu);
unsigned brov_flagkey(struct uc_struct *uc, uint32_t flags, uint32_t cf_mask);
uint64_t brov_hash_bytes(const void *data, size_t len, uint64_t seed);
bool brov_cache_requested(void);
bool brov_strict_audit(void);
bool brov_commit_rwx(void *addr, uint64_t size);
void brov_arm_budget(struct uc_struct *uc, size_t count);
uint32_t brov_budget_mode_wanted(struct uc_struct *uc);
uint32_t brov_access_exit_check_elided(struct uc_struct *uc);
uint64_t brov_tsc_now(struct uc_struct *uc);
bool brov_mem_protect_unchanged(struct uc_struct *uc, uint64_t address, uint64_t size, uint32_t perms);
void brov_invalidate_code_range(struct uc_struct *uc, uint64_t address, uint64_t end);

#endif /* BROVAN_UC_H */
