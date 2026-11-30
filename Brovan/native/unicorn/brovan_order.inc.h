/* The guest memory order of parallel blocks. Included by qemu/include/tcg/tcg-op.h after the tcg_gen_mb declaration,
 * and by accel/tcg/cputlb.c with BROV_ORDER_SLOW_PATH.
 *
 * x86 keeps loads after loads, stores after loads and stores after stores. On a host that orders less, a parallel
 * block gets that order one of two ways. With barriers, every guest load has a dmb ishld before it and every store a
 * dmb ish before it. With RCPC (aarch64 LRCPC, the backend sets the level), a plain load is an LDAPR and a plain store
 * an STLR, which give the same three orders with no barrier. An access that stays a plain instruction in an RCPC block
 * (v128, a byte swap) gets a dmb ishld after it if it loads, because a later LDAPR does not order an earlier plain
 * load, and a dmb ish before it if it stores.
 *
 * Every guest memory op asks for its order here, before and after the op, and every before has its after. */

#ifndef BROVAN_ORDER_H
#define BROVAN_ORDER_H

/* TCGContext.brov_host_order. */
enum {
    BROV_ORDER_BARRIERS,
    BROV_ORDER_RCPC,
};

/* In a memop: the backend emits the access as LDAPR or STLR and requires natural alignment, so an unaligned one takes
 * the slow path. */
#define BROV_MO_RCPC 0x200

static inline bool brov_order_rcpc(TCGContext *s, bool parallel)
{
    return parallel && s->brov_host_order >= BROV_ORDER_RCPC && !brov_switch_set(BROV_SWITCH_NO_LRCPC);
}

#endif

/* Only the files that generate guest memory ops, which see exec/exec-all.h first. */
#if defined(TCG_TCG_OP_H) && defined(CF_PARALLEL) && !defined(BROVAN_ORDER_GEN_H)
#define BROVAN_ORDER_GEN_H

/* What the op needs after it, read by brov_gen_order_after. */
enum {
    BROV_ORDER_AFTER_NONE,
    BROV_ORDER_AFTER_LOAD,
    BROV_ORDER_AFTER_FULL,
};

/* In place of tcg_gen_req_mo before a guest memory op, with the order it asked for: LD_LD | ST_LD before a load,
 * LD_ST | ST_ST before a store, TCG_MO_ALL around an op that does both. A 1 to 8 byte access with no byte swap may
 * become RCPC. memop is NULL for an op that must stay plain. */
static inline void brov_gen_order_before(TCGContext *s, MemOp *memop, TCGBar type)
{
    TCGBar need = type;

    tcg_debug_assert(s->brov_order_after == BROV_ORDER_AFTER_NONE);
    if (type == TCG_MO_ALL) {
        tcg_gen_req_mo(s, TCG_MO_ALL);
        s->brov_order_after = BROV_ORDER_AFTER_FULL;
        return;
    }
#ifdef TCG_GUEST_DEFAULT_MO
    need &= TCG_GUEST_DEFAULT_MO;
#endif
    need &= ~TCG_TARGET_DEFAULT_MO;
    if (need == 0 || !brov_order_rcpc(s, (s->tb_cflags & CF_PARALLEL) != 0)) {
        tcg_gen_req_mo(s, type);
        return;
    }
    if (memop && (*memop & (MO_BSWAP | BROV_MO_V128)) == 0) {
        *memop |= BROV_MO_RCPC;
        brov_proc_count(brov_cpu(s->uc), BROV_SMP_RCPC_ACCESSES);
        return;
    }
    if ((type & TCG_MO_LD_LD) == 0) {
        tcg_gen_req_mo(s, type);
    } else {
        s->brov_order_after = BROV_ORDER_AFTER_LOAD;
    }
}

static inline void brov_gen_order_after(TCGContext *s)
{
    if (s->brov_order_after == BROV_ORDER_AFTER_LOAD) {
        tcg_gen_req_mo(s, TCG_MO_LD_LD | TCG_MO_LD_ST);
    } else if (s->brov_order_after == BROV_ORDER_AFTER_FULL) {
        tcg_gen_req_mo(s, TCG_MO_ALL);
    }
    s->brov_order_after = BROV_ORDER_AFTER_NONE;
}

#endif

#if defined(BROV_ORDER_SLOW_PATH) && !defined(BROVAN_ORDER_SLOW_H)
#define BROVAN_ORDER_SLOW_H

/* The slow path and the C helpers that use cpu_ld and cpu_st reach guest memory through load_helper and store_helper,
 * so in an RCPC engine they give each access the order of an LDAPR or an STLR with fences. A fetch for translation
 * needs none. */
static inline bool brov_order_slow(CPUArchState *env)
{
    struct uc_struct *uc = env->uc;

    return brov_order_rcpc(uc->tcg_ctx, uc->brov_parallel);
}

static inline void brov_order_note_unaligned(CPUArchState *env, target_ulong addr, TCGMemOpIdx oi, MemOp op)
{
    if ((get_memop(oi) & BROV_MO_RCPC) != 0 && (addr & (memop_size(op) - 1)) != 0) {
        brov_proc_count(env_cpu(env), BROV_SMP_RCPC_UNALIGNED);
    }
}

static inline void brov_order_slow_load(CPUArchState *env, target_ulong addr, TCGMemOpIdx oi, MemOp op, bool code_read)
{
    if (!code_read && brov_order_slow(env)) {
        brov_order_note_unaligned(env, addr, oi, op);
        smp_rmb();
    }
}

static inline void brov_order_slow_store(CPUArchState *env, target_ulong addr, TCGMemOpIdx oi, MemOp op)
{
    if (brov_order_slow(env)) {
        brov_order_note_unaligned(env, addr, oi, op);
        smp_wmb();
    }
}

#endif
