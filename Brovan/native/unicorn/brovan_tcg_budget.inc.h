/* Included into qemu/accel/tcg/{cpu-exec,tcg-runtime}.c and
 * qemu/target/i386/misc_helper.c. Carries what Brovan adds to the block
 * dispatch path: the scheduling quantum, the jump cache below, and the
 * translation lock around translation and chaining.
 *
 * Unicorn enforces the uc_emu_start() instruction limit with a UC_HOOK_CODE
 * hook. A code hook makes target/i386/translate.c wrap *every* guest
 * instruction in a PC store, an eflags flush, a callback and a second exit
 * poll, and it forces the lazy CC_OP state to be materialised at each
 * instruction boundary - so asking for a limit at all costs several times the
 * throughput of asking for none. Brovan only ever wants a scheduling quantum,
 * which does not have to be exact, so the limit is carried as a per-block
 * decrement instead (brovan_tcg_exitcheck.inc.h) and this is where an exhausted
 * one is noticed.
 *
 * static inline: the per-target translation units are linked into one library
 * and nothing Brovan adds goes through Unicorn's per-target symbol renaming. */
#ifndef BROVAN_TCG_BUDGET_H
#define BROVAN_TCG_BUDGET_H

/* The exit poll after a guest access restarts the instruction, which may already have stored, so a read-modify-write
 * would run twice. With several processors only a stop from the processor's own thread exits there. A stop from another
 * processor waits for the entry check of the next block, at an instruction boundary. */
static inline bool brov_access_exit_now(CPUState *cpu)
{
    return !brov_engine_shared(cpu->uc) || cpu->brov_run.stop_local;
}

/* A block that exits at its entry check ran none of its instructions, but a code hook synced the PC only to the last
 * instruction of the block before, which already ran. Unicorn keeps that PC, so the instruction would run again. With
 * other processors, whose stops reach the entry check, the PC goes back to the block's start. */
static inline bool brov_tb_exit_keeps_pc(struct uc_struct *uc)
{
    return HOOK_EXISTS(uc, UC_HOOK_CODE) && !brov_engine_shared(uc);
}

static inline void brov_budget_expired(CPUState *cpu)
{
    CPUNegativeOffsetState *neg;

    if (!cpu->uc->brov_budget_mode) {
        return;
    }

    neg = cpu_neg(cpu);
    if (neg->brov_insn_budget >= 0) {
        return;
    }

    /* No limit was asked for; the counter only ran because the block decrement
     * is unconditional once the mode is on. */
    if (cpu->brov_run.emu_count == 0) {
        neg->brov_insn_budget = INT32_MAX;
        return;
    }

    neg->brov_insn_budget = 0;
    brov_stop_cpu(cpu);
}

/* Only blocks translated outside budget mode reach this. Budget mode charges the
 * pause inline in brov_gen_pause_charge. */
static inline void brov_charge_pause(CPUState *cs)
{
    if (cs->uc->brov_budget_mode) {
        cpu_neg(cs)->brov_insn_budget -= BROV_PAUSE_BUDGET_COST;
    }
}

/* The jump cache needs tb_lookup__cpu_state, so it is built only where
 * exec/tb-lookup.h has already been included. misc_helper.c takes this header
 * for the budget alone and does not include it.
 *
 * The entry carries the whole key, so it answers without reading
 * cpu->tb_jmp_cache. Every site that retires a jump cache slot has to retire
 * this one too: cpu_tb_jmp_cache_clear, the single slot clear in
 * tb_phys_invalidate and tb_jmp_cache_clear_page. An insert needs no hook,
 * because it only means another pc took that slot. The flush count closes the
 * rest, because a flush frees every block and a later block can land on the
 * freed address with the same key.
 *
 * BROVAN_NO_JMP_FAST=1 is the kill switch. */
#ifdef EXEC_TB_LOOKUP_H

static inline bool brov_lookup_tb_ptr(CPUArchState *env, void **out)
{
    CPUState *cpu = env_cpu(env);
    struct uc_struct *uc = cpu->uc;
    brov_proc_tail *tail = cpu->brov_run.tail;
    brov_jmp_entry *e;
    TranslationBlock *tb;
    target_ulong cs_base, pc;
    uint32_t flags, cf_mask;
    unsigned id, set;

    if (unlikely(uc->brov_jmp_off)) {
        return false;
    }

    if (unlikely(tail->jmp_flush != uc->tcg_ctx->tb_ctx.tb_flush_count)) {
        brov_jmp_clear_cpu(cpu);
        tail->jmp_flush = uc->tcg_ctx->tb_ctx.tb_flush_count;
    }

    cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);
    set = brov_jmp_set((uint64_t)pc);
    e = &tail->jmp[set];

    cf_mask = curr_cflags(uc) & ~CF_CLUSTER_MASK;
    cf_mask |= ((uint32_t)cpu->cluster_index) << CF_CLUSTER_SHIFT;
    id = brov_flagkey(uc, flags, cf_mask);

#if defined(__aarch64__)
    /* The lookup stub answers for this flag set until another one is keyed. */
    tail->lookup.flags = id != 0 ? flags : BROV_LOOKUP_NO_FLAGS;
    tail->lookup.key = (uint64_t)id << BROV_JMP_ID_SHIFT;
#endif

    /* cs_base and the trace state are not in the key, so anything but a flat
     * code segment with tracing off takes the ordinary path. */
    if (likely(id != 0 && cs_base == 0 && *cpu->trace_dstate == 0)) {
        uint64_t key = brov_jmp_key((uint64_t)pc, id);
        unsigned w;

        for (w = 0; w < BROV_JMP_WAYS; w++) {
            if (e[w].tc_ptr != NULL && e[w].key == key) {
                brov_proc_count(cpu, BROV_JMP_HELPER_HITS);
                *out = (void *)e[w].tc_ptr;
                return true;
            }
        }
    }

    brov_proc_count(cpu, BROV_JMP_LOOKUPS);
    tb = tb_lookup__cpu_state(cpu, &pc, &cs_base, &flags, cf_mask);
    if (tb == NULL) {
        *out = uc->tcg_ctx->code_gen_epilogue;
        return true;
    }

    if (cs_base == 0 && *cpu->trace_dstate == 0 && id != 0) {
        unsigned n = set / BROV_JMP_WAYS;
        unsigned char *last = &tail->jmp_last[n >> 3];
        unsigned char bit = (unsigned char)(1u << (n & 7));
        unsigned way;

        /* A full set loses the way that was not filled last, so two targets that share it both stay. An entry is
         * only ever written in place, never moved, so the recheck below covers it. */
        if (e[0].key == 0) {
            way = 0;
        } else if (e[1].key == 0) {
            way = 1;
        } else {
            way = (*last & bit) ? 0 : 1;
            brov_proc_count(cpu, BROV_JMP_EVICTS);
        }
        if (way) {
            *last |= bit;
        } else {
            *last &= (unsigned char)~bit;
        }
        e += way;
        e->tc_ptr = tb->tc.ptr;
        atomic_set(&e->key, brov_jmp_key((uint64_t)pc, id));
        tail->jmp_dirty = 1;
        /* A lookup without the lock can return a block whose invalidation already cleared this slot. */
        smp_mb();
        if (atomic_read(&tb->cflags) & CF_INVALID) {
            atomic_set(&e->key, 0);
        }
    }

    *out = tb->tc.ptr;
    return true;
}

/* A fetch that a translation abandoned (brov_tb_fetch_abandon) runs here first, outside the translation lock, so its
 * hooks and its fault run as they would inside translation. When the hooks allow a fetch from a page without EXEC,
 * the translations until one completes take that page as allowed. */
static inline void brov_tb_translate_begin(CPUState *cpu)
{
    CPUArchState *env = cpu->env_ptr;
    struct uc_struct *uc = cpu->uc;
    target_ulong addr;

    if (unlikely(cpu->brov_run.fetch_retry)) {
        addr = (target_ulong)cpu->brov_run.fetch_addr;
        cpu->brov_run.fetch_retry = false;
        switch (cpu->brov_run.fetch_size) {
        case 1:
            cpu_ldub_code(env, addr);
            break;
        case 2:
            cpu_lduw_code(env, addr);
            break;
        case 4:
            cpu_ldl_code(env, addr);
            break;
        default:
            cpu_ldq_code(env, addr);
            break;
        }
        cpu->brov_run.fetch_pass[(addr >> TARGET_PAGE_BITS) & 1] = (addr & TARGET_PAGE_MASK) | 1;
    }
    brov_tb_lock(uc);
}

static inline void brov_tb_translate_end(CPUState *cpu)
{
    cpu->brov_run.fetch_pass[0] = 0;
    cpu->brov_run.fetch_pass[1] = 0;
    brov_tb_unlock(cpu->uc);
}

/* Takes the translation lock to chain a jump. A jump already chained, or one whose block was invalidated, keeps a
 * nonzero destination. On an aarch64 host the patch is one B or an ADRP and ADD pair, and another processor can fetch
 * half of a changing pair, so with several processors only a B is patched. */
static inline bool brov_tb_chain_begin(CPUState *cpu, TranslationBlock *tb, int n, TranslationBlock *next)
{
    if (atomic_read(&tb->jmp_dest[n]) != 0) {
        return false;
    }
#if defined(__aarch64__)
    if (brov_engine_shared(cpu->uc)) {
        uintptr_t jmp_addr = (uintptr_t)tb->tc.ptr + tb->jmp_target_arg[n];
        ptrdiff_t offset = (ptrdiff_t)((uintptr_t)next->tc.ptr - jmp_addr) >> 2;

        if (offset != sextract64(offset, 0, 26)) {
            return false;
        }
    }
#else
    (void)next;
#endif
    brov_tb_lock(cpu->uc);
    return true;
}

static inline void brov_tb_remove(struct uc_struct *uc, TranslationBlock *tb)
{
    brov_tb_lock(uc);
    tcg_tb_remove(uc->tcg_ctx, tb);
    brov_tb_unlock(uc);
}

#endif /* EXEC_TB_LOOKUP_H */

#endif
