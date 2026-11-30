/* Included into qemu/include/exec/exec-all.h after brovan_parallel.inc.h.
 *
 * Per-target helpers for the processors of one engine (uc->brov_cpus). A map, protect or flush change flushes
 * every processor from the thread that makes it. That is safe while one host thread runs the processors.
 */
#ifndef BROVAN_PROCESSOR_H
#define BROVAN_PROCESSOR_H

static inline void brov_tlb_flush_all(struct uc_struct *uc)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        tlb_flush(uc->brov_cpus[i]);
    }
}

static inline void brov_tlb_flush_page_all(struct uc_struct *uc, target_ulong addr)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        tlb_flush_page(uc->brov_cpus[i], addr);
    }
}

static inline void brov_tlb_reset_dirty_all(struct uc_struct *uc, target_ulong start, target_ulong length)
{
    uint32_t i;

    for (i = 0; i < uc->brov_cpu_count; i++) {
        tlb_reset_dirty_by_vaddr(uc->brov_cpus[i], start, length);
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
        if (uc->brov_cpus[i]->tb_jmp_cache[h] == tb) {
            uc->brov_cpus[i]->tb_jmp_cache[h] = NULL;
        }
    }
}

#endif
