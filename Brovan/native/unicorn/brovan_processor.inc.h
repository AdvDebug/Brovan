/* Included into qemu/include/exec/exec-all.h after brovan_parallel.inc.h.
 *
 * Per-target helpers for the processors of one engine (uc->brov_cpus).
 *
 * A map change bumps uc->brov_map_version and flushes only the caller's own processor. Every other processor
 * switches its dispatch and flushes its own TLB on its own thread when it sees the version move (brov_map_sync, in
 * brovan_dispatch.inc.c): at run entry, at a TLB fill, on the slow path and on the code fetch path. With one
 * processor nothing runs elsewhere, so the change flushes it from here, and it never sees the version move later.
 */
#ifndef BROVAN_PROCESSOR_H
#define BROVAN_PROCESSOR_H

tb_page_addr_t brov_view_ram_addr(struct uc_struct *uc, hwaddr addr);

/* After the change is published. */
static inline void brov_map_bump(struct uc_struct *uc)
{
    smp_wmb();
    atomic_inc(&uc->brov_map_version);
}

static inline void brov_map_changed(struct uc_struct *uc)
{
    CPUState *own;

    brov_map_bump(uc);
    own = brov_engine_shared(uc) ? brov_cpu_in_run(uc) : uc->cpu;
    if (own) {
        brov_map_sync(own, true);
    }
}

/* Every caller commits the change after this, and the commit bumps the version. */
static inline void brov_map_changed_page(struct uc_struct *uc, target_ulong addr)
{
    CPUState *own = brov_engine_shared(uc) ? brov_cpu_in_run(uc) : uc->cpu;

    if (own) {
        tlb_flush_page(own, addr);
    }
}

/* tcg_commit switches a processor only on its own thread, or before it first runs. */
static inline bool brov_commit_reaches(CPUState *cpu, const void *dispatch)
{
    return !brov_engine_shared(cpu->uc) || !dispatch || cpu == brov_cpu_in_run(cpu->uc);
}

static inline void brov_map_seen(CPUState *cpu)
{
    cpu->brov_run.map_seen = atomic_rcu_read(&cpu->uc->brov_map_version);
}

/* Held by the owner while it fills, swaps, promotes or flushes its TLB, and by another processor's reset of its write
 * entries, which reads the table and rewrites addr_write. With one processor nothing else touches the TLB. */
static inline void brov_tlb_lock(CPUState *cpu)
{
    if (!brov_engine_shared(cpu->uc)) {
        return;
    }
    while (atomic_xchg(&cpu->brov_run.tlb_lock, 1) != 0) {
        while (atomic_read(&cpu->brov_run.tlb_lock) != 0) {
            brov_cpu_relax();
        }
    }
}

static inline void brov_tlb_unlock(CPUState *cpu)
{
    if (!brov_engine_shared(cpu->uc)) {
        return;
    }
    smp_mb();
    atomic_set(&cpu->brov_run.tlb_lock, 0);
}

static inline void brov_tlb_reset_dirty_all(struct uc_struct *uc, target_ulong start, target_ulong length)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        brov_tlb_lock(uc->brov_cpus[i]);
        tlb_reset_dirty_by_vaddr(uc->brov_cpus[i], start, length);
        brov_tlb_unlock(uc->brov_cpus[i]);
    }
}

static inline void brov_tb_jmp_cache_clear_all(struct uc_struct *uc)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        cpu_tb_jmp_cache_clear(uc->brov_cpus[i]);
    }
}

static inline void brov_tb_jmp_cache_drop_all(struct uc_struct *uc, uint32_t h, TranslationBlock *tb)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        if (atomic_read(&uc->brov_cpus[i]->tb_jmp_cache[h]) == tb) {
            atomic_set(&uc->brov_cpus[i]->tb_jmp_cache[h], NULL);
        }
    }
}

#endif
