/* Included into qemu/include/exec/exec-all.h after brovan_mem_hooks.inc.h.
 *
 * Parallel blocks. While uc->brov_parallel is set, curr_cflags() gives CF_PARALLEL, so a lock op uses a host
 * atomic and a guest access gets the barriers the guest memory order asks for. A lock op that the host cannot do
 * atomically raises EXCP_ATOMIC, and the next block is that one instruction without CF_PARALLEL (the exclusive
 * step). With more than one processor such a block runs only inside an exclusive section.
 */
#ifndef BROVAN_PARALLEL_H
#define BROVAN_PARALLEL_H

/* Every site that raises EXCP_ATOMIC counts its reason here. */
static inline void brov_atomic_count(CPUState *cpu, unsigned reason)
{
    cpu->brov_run.atomic_steps[reason]++;
}

static inline void brov_atomic_step_take(CPUState *cpu, int ret)
{
    if (ret == EXCP_ATOMIC) {
        cpu->cflags_next_tb = 1;
        cpu->exception_index = -1;
    }
}

/* A run that ends drops its pending step, because the next entry can run another thread. The parallel block
 * raises EXCP_ATOMIC again when its own thread runs next. The other users of cflags_next_tb keep CF_PARALLEL. */
static inline void brov_atomic_step_drop(CPUState *cpu)
{
    if (cpu->uc->brov_parallel && cpu->cflags_next_tb != (uint32_t)-1 && !(cpu->cflags_next_tb & CF_PARALLEL)) {
        cpu->cflags_next_tb = (uint32_t)-1;
    }
}

#endif
