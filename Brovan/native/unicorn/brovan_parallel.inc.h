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
    brov_proc_count(cpu, reason);
}

static inline void brov_atomic_step_take(CPUState *cpu, int ret)
{
    if (ret == EXCP_ATOMIC) {
        cpu->cflags_next_tb = 1;
        cpu->exception_index = -1;
    }
}

bool brov_map_sync(CPUState *cpu, bool force);

/* With more than one processor the exclusive step runs inside the binding's exclusive section, taken before the block
 * is looked up. A processor waiting for the section holds no block and reads no map, so it counts as out of its run
 * for a flush, a retire and another taker (exclusive_waiting). Once it has the section it drops the block it came
 * from and syncs its map, because a flush or a removal may have run while it waited. A flush that counted it as out
 * can still run when the take returns, so a take while a block flush is pending is given back. A refused take ends the
 * run, and the lock op raises EXCP_ATOMIC again when its thread next runs. */
static inline bool brov_exclusive_take(CPUState *cpu, uint32_t cflags, TranslationBlock **last_tb)
{
    struct uc_struct *uc = cpu->uc;
    bool taken;

    if ((cflags & CF_PARALLEL) || !uc->brov_parallel || !brov_engine_shared(uc) || cpu->brov_run.exclusive_held) {
        return true;
    }
    brov_tb_assert_unheld();
    atomic_set(&cpu->brov_run.exclusive_waiting, 1);
    smp_mb();
    taken = uc->brov_excl_take(uc->brov_excl_user, cpu->brov_run.id);
    smp_mb();
    atomic_set(&cpu->brov_run.exclusive_waiting, 0);
    if (taken) {
        smp_mb();
        if (atomic_rcu_read(&uc->brov_flush_pending) != 0) {
            uc->brov_excl_give(uc->brov_excl_user, cpu->brov_run.id);
            taken = false;
        }
    }
    if (!taken) {
        brov_proc_count(cpu, BROV_SMP_SECTIONS_REFUSED);
        brov_stop_cpu(cpu);
        return false;
    }
    brov_proc_count(cpu, BROV_SMP_SECTIONS);
    cpu->brov_run.exclusive_held = true;
    *last_tb = NULL;
    brov_map_sync(cpu, false);
    return true;
}

/* After the block, at the landing when the block exits early, and at run end. */
static inline void brov_exclusive_give(CPUState *cpu)
{
    if (cpu->brov_run.exclusive_held) {
        cpu->brov_run.exclusive_held = false;
        cpu->uc->brov_excl_give(cpu->uc->brov_excl_user, cpu->brov_run.id);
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
