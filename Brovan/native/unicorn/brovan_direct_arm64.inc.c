/* Included into tcg/aarch64/tcg-target.inc.c. The direct guest memory access of an x86 guest, in the site shape of
 * brovan_direct_site_arm64.inc.h. The check is:
 *
 *   [store wider than a byte]  and x2, addr, #0xfff; cmp x2, #(4096 - size); b.hi probe
 *   and x3, addr, #(W - 1); cmp x3, addr; b.ne probe
 *
 * then the gap and the access, then the move of a load that went through x2, then the return point. With RCPC the
 * mask also clears the low bits, so only an aligned access reaches the site.
 * The probe (brov_probe_body) is the TLB access. It is at the block tail (tcg_out_ldst_finalize) and branches back to
 * the return point. With BROVAN_NO_COLD_PROBE it follows the site, behind a b over it. The slow path label also
 * returns to the return point.
 * The masked offset keeps even a mispredicted access inside the window.
 * A load that faults leaves its destination undefined, so a load into its own address register or into a fixed
 * register goes through x2, or through the vector scratch for a vector register.
 * A store that may cross a page takes the probe, because x86 writes neither page when the second one faults. */

typedef struct {
    tcg_insn_unit *cross;
    tcg_insn_unit *outside;
    tcg_insn_unit *site;
} brov_direct_points;

#if BROV_HOST_HAS_DIRECT_EMITTER && defined(TARGET_I386)

#include "brovan_direct_site_arm64.inc.h"

#define BROV_WINDOW_ENV_OFS ((int)offsetof(ArchCPU, neg.brov_window_base) - (int)offsetof(ArchCPU, env))

static void tcg_out_qemu_ld_direct(TCGContext *s, MemOp memop, TCGType ext, TCGReg data_r, TCGReg addr_r,
                                   TCGType otype, TCGReg off_r);
static void tcg_out_qemu_st_direct(TCGContext *s, MemOp memop, TCGReg data_r, TCGReg addr_r, TCGType otype,
                                   TCGReg off_r);
static void tcg_out_tlb_read(TCGContext *s, TCGReg addr_reg, MemOp opc, tcg_insn_unit **label_ptr, int mem_index,
                             bool is_read);
static TCGLabelQemuLdst *add_qemu_ldst_label(TCGContext *s, bool is_ld, TCGMemOpIdx oi, TCGType ext,
                                             TCGReg data_reg, TCGReg addr_reg, tcg_insn_unit *raddr,
                                             tcg_insn_unit *label_ptr);
static inline void brov_vecmem_probe_access(TCGContext *s, TCGLabelQemuLdst *lb);

static void brov_direct_reserve(TCGContext *s)
{
    tcg_regset_set_reg(s->reserved_regs, TCG_REG_X28);
}

static void brov_direct_prologue(TCGContext *s)
{
    tcg_out_ld(s, TCG_TYPE_PTR, TCG_REG_X28, TCG_AREG0, BROV_WINDOW_ENV_OFS);
}

/* A byte swap adds an instruction to the access, and an alignment check must fault. */
static bool brov_direct_may_emit(TCGContext *s, MemOp memop)
{
    return brov_window_emit_mask() != 0 && !tcg_uc_has_hookmem(s) && TARGET_LONG_BITS == 64 &&
           (memop & MO_BSWAP) == 0 && get_alignment_bits(memop) == 0;
}

static TCGReg brov_direct_load_reg(TCGContext *s, TCGType type, TCGReg data_reg, TCGReg addr_reg)
{
    if (data_reg != addr_reg && !tcg_regset_test_reg(s->reserved_regs, data_reg)) {
        return data_reg;
    }
    return type == TCG_TYPE_V128 ? TCG_VEC_TMP : TCG_REG_X2;
}

/* The output of a scalar load never shares its address register, so the site loads into it with no move. A pinned
 * output gets a new register and a move after the op. */
static const TCGTargetOpDef *brov_direct_op_def(TCGOpcode op)
{
    static const TCGTargetOpDef newreg_l = { .args_ct_str = { "&r", "l" } };

    if ((op == INDEX_op_qemu_ld_i32 || op == INDEX_op_qemu_ld_i64) && !brov_switch_set(BROV_SWITCH_NO_LD_NEWREG)) {
        return &newreg_l;
    }
    return NULL;
}

static void brov_direct_check(TCGContext *s, TCGReg addr_reg, unsigned size, bool is_ld, bool rcpc,
                              brov_direct_points *p)
{
    uint64_t mask = brov_window_emit_mask();

    p->cross = NULL;
    if (!is_ld && size > 1) {
        tcg_out_logicali(s, I3404_ANDI, 1, TCG_REG_X2, addr_reg, 0xfff);
        tcg_out_cmp(s, 1, TCG_REG_X2, 4096 - size, 1);
        p->cross = s->code_ptr;
        tcg_out_insn(s, 3202, B_C, TCG_COND_GTU, 0);
    }
    if (rcpc) {
        mask &= ~(uint64_t)(size - 1);
    }
    tcg_out_logicali(s, I3404_ANDI, 1, TCG_REG_X3, addr_reg, mask);
    tcg_out_cmp(s, 1, TCG_REG_X3, addr_reg, 0);
    p->outside = s->code_ptr;
    tcg_out_insn(s, 3202, B_C, TCG_COND_NE, 0);
    if (rcpc) {
        tcg_out_insn(s, 3502, ADD, 1, TCG_REG_X3, TCG_REG_X28, TCG_REG_X3);
    }
    if (s->uc->brov_parallel) {
        tcg_out32(s, NOP);
    }
    p->site = s->code_ptr;
    brov_window_note_site();
}

/* Ends the site of the scalar and the 128-bit emitter. The fault handler must find the check from the access (the
 * b.ne is not relocated yet, so it targets itself). A load that went through another register then moves to its
 * destination. */
static void brov_direct_site_end(TCGContext *s, const brov_direct_points *p, TCGType type, TCGReg data_reg,
                                 TCGReg site_reg)
{
    tcg_debug_assert(s->code_ptr == p->site + 1);
#ifdef CONFIG_DEBUG_TCG
    tcg_debug_assert(brov_direct_site_probe((uintptr_t)p->site, (uintptr_t)s->code_gen_buffer,
                                            (uintptr_t)s->code_ptr) == (uintptr_t)p->outside);
#endif
    if (site_reg != data_reg) {
        tcg_out_mov(s, type, data_reg, site_reg);
    }
}

/* The probe of a label with a window site: the check branches come here, and the TLB access follows. */
static bool brov_probe_body(TCGContext *s, TCGLabelQemuLdst *lb)
{
    MemOp memop;

    if ((lb->brov_branch[1] && !reloc_pc19(lb->brov_branch[1], s->code_ptr)) ||
        !reloc_pc19(lb->brov_branch[0], s->code_ptr)) {
        return false;
    }
    if (lb->type == TCG_TYPE_V128) {
        brov_vecmem_probe_access(s, lb);
        return true;
    }
    memop = get_memop(lb->oi);
    tcg_out_tlb_read(s, lb->addrlo_reg, memop, &lb->label_ptr[0], get_mmuidx(lb->oi), lb->is_ld);
    if (lb->is_ld) {
        brov_out_ld_access(s, memop, lb->type, lb->datalo_reg, TCG_REG_X1, TCG_TYPE_I64, lb->addrlo_reg);
    } else {
        brov_out_st_access(s, memop, lb->datalo_reg, TCG_REG_X1, TCG_TYPE_I64, lb->addrlo_reg);
    }
    return true;
}

/* The probe at the block tail, called from tcg_out_ldst_finalize. */
static bool brov_probe_out(TCGContext *s, TCGLabelQemuLdst *lb)
{
    if (!brov_probe_body(s, lb)) {
        return false;
    }
    tcg_out_goto(s, lb->raddr);
    return true;
}

/* The label takes the check branches of its window site, and the probe goes to the block tail. With
 * BROVAN_NO_COLD_PROBE the probe follows the site here, behind a b, its end is the return point, and the label keeps
 * no branches. */
static void brov_probe_attach(TCGContext *s, TCGLabelQemuLdst *lb, const brov_direct_points *p)
{
    tcg_insn_unit *over;
    bool placed;

    lb->brov_branch[0] = p->outside;
    lb->brov_branch[1] = p->cross;
    if (!brov_switch_set(BROV_SWITCH_NO_COLD_PROBE)) {
        return;
    }
    over = s->code_ptr;
    tcg_out_insn(s, 3206, B, 0);
    placed = brov_probe_body(s, lb);
    tcg_debug_assert(placed);
    (void)placed;
    lb->raddr = s->code_ptr;
    reloc_pc26(over, lb->raddr);
    lb->brov_branch[0] = NULL;
    lb->brov_branch[1] = NULL;
}

/* The window site of a scalar guest memory op, with its label. False when the op takes the TLB path only. */
static bool brov_direct_emit(TCGContext *s, TCGMemOpIdx oi, TCGType ext, TCGReg data_reg, TCGReg addr_reg,
                             bool is_ld)
{
    MemOp memop = get_memop(oi);
    brov_direct_points p;
    TCGReg site_reg;
    TCGType type;

    if (!brov_direct_may_emit(s, memop)) {
        return false;
    }
    site_reg = is_ld ? brov_direct_load_reg(s, ext, data_reg, addr_reg) : data_reg;
    brov_direct_check(s, addr_reg, 1u << (memop & MO_SIZE), is_ld, (memop & BROV_MO_RCPC) != 0, &p);
    if ((memop & BROV_MO_RCPC) != 0) {
        brov_out_rcpc(s, memop, is_ld, site_reg, TCG_REG_X3);
    } else if (is_ld) {
        tcg_out_qemu_ld_direct(s, memop, ext, site_reg, TCG_REG_X28, TCG_TYPE_I64, TCG_REG_X3);
    } else {
        tcg_out_qemu_st_direct(s, memop, data_reg, TCG_REG_X28, TCG_TYPE_I64, TCG_REG_X3);
    }
    brov_direct_site_end(s, &p, ext, data_reg, site_reg);
    type = is_ld ? ext : ((memop & MO_SIZE) == MO_64 ? TCG_TYPE_I64 : TCG_TYPE_I32);
    brov_probe_attach(s, add_qemu_ldst_label(s, is_ld, oi, type, data_reg, addr_reg, s->code_ptr, NULL), &p);
    return true;
}

#else

static void brov_direct_reserve(TCGContext *s)
{
    (void)s;
}

static const TCGTargetOpDef *brov_direct_op_def(TCGOpcode op)
{
    (void)op;
    return NULL;
}

static bool brov_direct_may_emit(TCGContext *s, MemOp memop)
{
    (void)s;
    (void)memop;
    return false;
}

static void brov_direct_check(TCGContext *s, TCGReg addr_reg, unsigned size, bool is_ld, bool rcpc,
                              brov_direct_points *p)
{
    (void)s;
    (void)addr_reg;
    (void)size;
    (void)is_ld;
    (void)rcpc;
    p->cross = p->outside = p->site = NULL;
}

static void brov_direct_site_end(TCGContext *s, const brov_direct_points *p, TCGType type, TCGReg data_reg,
                                 TCGReg site_reg)
{
    (void)s;
    (void)p;
    (void)type;
    (void)data_reg;
    (void)site_reg;
}

static void brov_direct_prologue(TCGContext *s)
{
    (void)s;
}

static bool brov_probe_out(TCGContext *s, TCGLabelQemuLdst *lb)
{
    (void)s;
    (void)lb;
    return true;
}

static void brov_probe_attach(TCGContext *s, TCGLabelQemuLdst *lb, const brov_direct_points *p)
{
    (void)s;
    (void)lb;
    (void)p;
}

static bool brov_direct_emit(TCGContext *s, TCGMemOpIdx oi, TCGType ext, TCGReg data_reg, TCGReg addr_reg,
                             bool is_ld)
{
    (void)s;
    (void)oi;
    (void)ext;
    (void)data_reg;
    (void)addr_reg;
    (void)is_ld;
    return false;
}

static TCGReg brov_direct_load_reg(TCGContext *s, TCGType type, TCGReg data_reg, TCGReg addr_reg)
{
    (void)s;
    (void)type;
    (void)addr_reg;
    return data_reg;
}

#endif
