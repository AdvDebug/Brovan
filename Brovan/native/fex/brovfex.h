#ifndef BROVFEX_H
#define BROVFEX_H

#include <stdint.h>

#define BROV_FEX_ABI_VERSION 2u

enum {
    BROV_FEX_OK = 0,
    BROV_FEX_FAILED = 1,
    BROV_FEX_INVALID = 2
};

/* Guest registers. The 16 general registers come in x86 encoding order. */
enum {
    BROV_FEX_REG_RAX = 0,
    BROV_FEX_REG_RCX,
    BROV_FEX_REG_RDX,
    BROV_FEX_REG_RBX,
    BROV_FEX_REG_RSP,
    BROV_FEX_REG_RBP,
    BROV_FEX_REG_RSI,
    BROV_FEX_REG_RDI,
    BROV_FEX_REG_R8,
    BROV_FEX_REG_R9,
    BROV_FEX_REG_R10,
    BROV_FEX_REG_R11,
    BROV_FEX_REG_R12,
    BROV_FEX_REG_R13,
    BROV_FEX_REG_R14,
    BROV_FEX_REG_R15,
    BROV_FEX_REG_RIP,
    BROV_FEX_REG_RFLAGS,
    BROV_FEX_REG_FS_BASE,
    BROV_FEX_REG_GS_BASE,
    BROV_FEX_REG_CS,
    BROV_FEX_REG_DS,
    BROV_FEX_REG_ES,
    BROV_FEX_REG_FS,
    BROV_FEX_REG_GS,
    BROV_FEX_REG_SS,
    BROV_FEX_REG_MXCSR,
    BROV_FEX_REG_FPCW,
    BROV_FEX_REG_FPSW,
    /* The full x87 tag word, two bits per physical register. */
    BROV_FEX_REG_FPTAG,
    BROV_FEX_REG_DR0,
    BROV_FEX_REG_DR1,
    BROV_FEX_REG_DR2,
    BROV_FEX_REG_DR3,
    BROV_FEX_REG_DR7,
    BROV_FEX_REG_COUNT
};

#define BROV_FEX_CONFIG_TSO 0x1u

struct brov_fex_config {
    uint32_t size;
    uint32_t flags;
    /* Host address of guest address 0. 64 KB aligned, with 64 KB of guard on both sides. */
    uint64_t window_base;
    /* Guest addresses at or above 2^address_bits fault. 0 leaves them unchecked. */
    uint32_t address_bits;
    /* The answer of RDTSCP and RDPID on every processor. */
    uint32_t processor_id;
    /* The guest cycle counter rate. 0 leaves the host counter untransformed. */
    uint64_t guest_tsc_hz;
};

struct brov_fex_cpuid_leaf {
    uint32_t leaf;
    uint32_t subleaf;
    uint32_t uses_subleaf;
    uint32_t eax, ebx, ecx, edx;
    uint32_t reserved;
};

enum {
    BROV_FEX_EXIT_NONE = 0,
    /* SYSCALL. rip is the instruction, next_rip the one after it. */
    BROV_FEX_EXIT_SYSCALL = 1,
    /* An exception FEX raised: vector and error_code. rip is the instruction, or the one after it for the traps
     * (#BP, INT1 and a TF single step) as x86 reports them. address is the fetch address for #PF and has no meaning
     * otherwise. */
    BROV_FEX_EXIT_EXCEPTION = 2,
    /* INT n through an open gate: vector n. next_rip is the instruction after it. */
    BROV_FEX_EXIT_INTERRUPT = 3,
    /* A guest data access that faulted: address and access. */
    BROV_FEX_EXIT_ACCESS = 4,
    BROV_FEX_EXIT_STOPPED = 5
};

enum {
    BROV_FEX_ACCESS_READ = 0,
    BROV_FEX_ACCESS_WRITE = 1
};

struct brov_fex_exit {
    uint32_t kind;
    uint32_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t next_rip;
    uint64_t address;
    uint32_t access;
    uint32_t reserved;
};

struct brov_fex_context;
struct brov_fex_processor;

#ifdef __cplusplus
extern "C" {
#endif

uint32_t brov_fex_abi_version(void);

/* One context per guest process. Writes a reason into error on failure. */
struct brov_fex_context *brov_fex_context_create(const struct brov_fex_config *config, char *error, uint32_t error_size);
/* No processor of the context may exist. */
void brov_fex_context_destroy(struct brov_fex_context *context);

/* Copies the table. Leaves not in it answer zeros. Call before the first run. */
int brov_fex_set_cpuid(struct brov_fex_context *context, const struct brov_fex_cpuid_leaf *leaves, uint32_t count);
/* gates is a 256-bit mask of the vectors INT n may raise from user mode. */
int brov_fex_set_interrupt_gates(struct brov_fex_context *context, const uint64_t gates[4]);
/* The guest cycle counter reads (host_now - host_start) at host_frequency, plus skew_counts, as counts at
 * qpc_frequency, times tsc_per_qpc. host_start is CLOCK_MONOTONIC in host_frequency units. */
int brov_fex_set_cycle_counter(struct brov_fex_context *context, int64_t host_start, int64_t host_frequency,
                               int64_t qpc_frequency, uint64_t tsc_per_qpc, int64_t skew_counts);

/* Marks a guest range as one the processors may fetch code from, or not. Removing it drops the translated code. */
int brov_fex_set_executable(struct brov_fex_context *context, uint64_t guest, uint64_t size, int executable);
/* Drops the translated code of a guest range. */
int brov_fex_invalidate(struct brov_fex_context *context, uint64_t guest, uint64_t size);

struct brov_fex_processor *brov_fex_processor_create(struct brov_fex_context *context);
/* The processor may not be in a run. */
void brov_fex_processor_destroy(struct brov_fex_processor *processor);

int brov_fex_read_registers(struct brov_fex_processor *processor, const uint32_t *ids, uint64_t *values, uint32_t count);
int brov_fex_write_registers(struct brov_fex_processor *processor, const uint32_t *ids, const uint64_t *values, uint32_t count);
/* The processor's 16 general registers, in register id order, and RIP. The pointers stay valid until the processor is
 * destroyed, and the values are read and written only while the processor is not in a run. */
int brov_fex_gp_state(struct brov_fex_processor *processor, uint64_t **gregs, uint64_t **rip);
/* 16 XMM registers, low quadword first. */
int brov_fex_read_xmm(struct brov_fex_processor *processor, uint64_t values[32]);
int brov_fex_write_xmm(struct brov_fex_processor *processor, const uint64_t values[32]);
/* 8 physical x87 registers as mantissa and exponent pairs. */
int brov_fex_read_x87(struct brov_fex_processor *processor, uint64_t values[16]);
int brov_fex_write_x87(struct brov_fex_processor *processor, const uint64_t values[16]);

/* Runs the processor on the calling thread until it exits, and describes the exit. */
int brov_fex_run(struct brov_fex_processor *processor, struct brov_fex_exit *exit);
/* Ends the processor's run at its next block. Any thread may call it. A stop between runs ends the next run. */
int brov_fex_stop(struct brov_fex_processor *processor);

#ifdef __cplusplus
}
#endif

#endif
