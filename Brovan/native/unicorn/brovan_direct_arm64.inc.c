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

/* The ops of brovan_winreuse_opc.inc.h exist on every aarch64 build, so their definitions do too. */
static const TCGTargetOpDef brov_wr_ld_keep_def = { .args_ct_str = { "&l", "&l", "l" } };
static const TCGTargetOpDef brov_wr_st_keep_def = { .args_ct_str = { "&l", "lZ", "l" } };
static const TCGTargetOpDef brov_wr_ld_reuse_def = { .args_ct_str = { "&r", "l", "l" } };
static const TCGTargetOpDef brov_wr_ld_reuse_disp_def = { .args_ct_str = { "&l", "l", "l" } };
static const TCGTargetOpDef brov_wr_st_reuse_def = { .args_ct_str = { "lZ", "l", "l" } };

static const TCGTargetOpDef *brov_winreuse_op_def(TCGOpcode op)
{
    switch (op) {
    case INDEX_op_qemu_ld_keep_i32:
    case INDEX_op_qemu_ld_keep_i64:
        return &brov_wr_ld_keep_def;
    case INDEX_op_qemu_st_keep_i32:
    case INDEX_op_qemu_st_keep_i64:
        return &brov_wr_st_keep_def;
    case INDEX_op_qemu_ld_reuse_i32:
    case INDEX_op_qemu_ld_reuse_i64:
        return &brov_wr_ld_reuse_def;
    case INDEX_op_qemu_ld_reuse_disp_i32:
    case INDEX_op_qemu_ld_reuse_disp_i64:
        return &brov_wr_ld_reuse_disp_def;
    case INDEX_op_qemu_st_reuse_i32:
    case INDEX_op_qemu_st_reuse_i64:
        return &brov_wr_st_reuse_def;
    default:
        return NULL;
    }
}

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
    return s->brov_win_mask != 0 && !tcg_uc_has_hookmem(s) && TARGET_LONG_BITS == 64 &&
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
    uint64_t mask = s->brov_win_mask;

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
                                            (uintptr_t)s->code_ptr, NULL) == (uintptr_t)p->outside);
#endif
    if (site_reg != data_reg) {
        tcg_out_mov(s, type, data_reg, site_reg);
    }
}

/* The window state of one block, which every direct site and the reuse pass read. */
static void brov_direct_block_begin(TCGContext *s)
{
    s->brov_win_mask = brov_window_emit_mask();
}

/* rd = rn + v for |v| up to half a window guard. */
static void brov_wr_out_addi(TCGContext *s, TCGReg rd, TCGReg rn, int64_t v)
{
    int64_t high, low;

    if (v < -(int64_t)(BROVMEM_WINDOW_GUARD / 2) || v > (int64_t)(BROVMEM_WINDOW_GUARD / 2)) {
        tcg_abort();
    }
    high = v >= 0 ? (v & ~(int64_t)0xfff) : -((-v) & ~(int64_t)0xfff);
    low = v - high;
    if (high != 0) {
        tcg_out_addsubi(s, 1, rd, rn, high);
        rn = rd;
    }
    if (low != 0 || rn != rd) {
        tcg_out_addsubi(s, 1, rd, rn, low);
    }
}

/* The window pointer of a keeping access, with no branch: from the address when it is in the window's range, else
 * the poison, so that every access that reuses it faults into its own probe. Before the TLB access, which clobbers
 * only X0 to X3 and TMP. */
static void brov_wr_out_pointer(TCGContext *s, TCGLabelQemuLdst *lb)
{
    tcg_out_logicali(s, I3404_ANDI, 1, TCG_REG_X3, lb->addrlo_reg, s->brov_win_mask);
    tcg_out_cmp(s, 1, TCG_REG_X3, lb->addrlo_reg, 0);
    tcg_out_insn(s, 3502, ADD, 1, TCG_REG_X2, TCG_REG_X28, TCG_REG_X3);
    brov_wr_out_addi(s, TCG_REG_X2, TCG_REG_X2, lb->brov_win_adj);
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X3, BROV_WINDOW_POISON);
    tcg_out_insn(s, 3502, ADD, 1, TCG_REG_X3, TCG_REG_X28, TCG_REG_X3);
    tcg_out_insn(s, 3506, CSEL, 1, lb->brov_win_p, TCG_REG_X2, TCG_REG_X3, TCG_COND_EQ);
}

/* The probe of a label with a window site: the check branches come here, and the TLB access follows. */
static bool brov_probe_body(TCGContext *s, TCGLabelQemuLdst *lb)
{
    MemOp memop;

    if ((lb->brov_branch[1] && !reloc_pc19(lb->brov_branch[1], s->code_ptr)) ||
        !reloc_pc19(lb->brov_branch[0], s->code_ptr)) {
        return false;
    }
    if (lb->brov_win_p >= 0) {
        brov_wr_out_pointer(s, lb);
    }
    if (lb->type == TCG_TYPE_V128) {
        brov_vecmem_probe_access(s, lb);
        return true;
    }
    if (lb->brov_addr_disp) {
        tcg_out_addsubi(s, 1, lb->datalo_reg, lb->addrlo_reg, lb->brov_addr_disp);
        lb->addrlo_reg = lb->datalo_reg;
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

static void tcg_out_qemu_ld(TCGContext *s, TCGReg data_reg, TCGReg addr_reg, TCGMemOpIdx oi, TCGType ext);
static void tcg_out_qemu_st(TCGContext *s, TCGReg data_reg, TCGReg addr_reg, TCGMemOpIdx oi);

static AArch64Insn brov_wr_ld_insn(MemOp memop, TCGType ext)
{
    switch (memop & MO_SSIZE) {
    case MO_UB:
        return I3312_LDRB;
    case MO_SB:
        return ext ? I3312_LDRSBX : I3312_LDRSBW;
    case MO_UW:
        return I3312_LDRH;
    case MO_SW:
        return ext ? I3312_LDRSHX : I3312_LDRSHW;
    case MO_UL:
        return I3312_LDRW;
    case MO_SL:
        return I3312_LDRSWX;
    default:
        return I3312_LDRX;
    }
}

static AArch64Insn brov_wr_st_insn(MemOp memop)
{
    switch (memop & MO_SIZE) {
    case MO_8:
        return I3312_STRB;
    case MO_16:
        return I3312_STRH;
    case MO_32:
        return I3312_STRW;
    default:
        return I3312_STRX;
    }
}

static TCGType brov_wr_type(bool is_ld, TCGType ext, MemOp memop)
{
    return is_ld ? ext : ((memop & MO_SIZE) == MO_64 ? TCG_TYPE_I64 : TCG_TYPE_I32);
}

/* A keeping access: the site of brov_direct_emit, then the window pointer of the group's lowest offset. The probe sets
 * the pointer too, and the slow path keeps it across its call. */
static void brov_wr_keep(TCGContext *s, bool is_ld, TCGType ext, TCGReg data, TCGReg ptr, TCGReg addr,
                         TCGMemOpIdx oi, int64_t adj)
{
    MemOp memop = get_memop(oi);
    brov_direct_points p;
    TCGLabelQemuLdst *lb;

    if (!brov_direct_may_emit(s, memop)) {
        if (is_ld) {
            tcg_out_qemu_ld(s, data, addr, oi, ext);
        } else {
            tcg_out_qemu_st(s, data, addr, oi);
        }
        tcg_out_movi(s, TCG_TYPE_I64, ptr, BROV_WINDOW_POISON);
        tcg_out_insn(s, 3502, ADD, 1, ptr, TCG_REG_X28, ptr);
        return;
    }
    brov_direct_check(s, addr, 1u << (memop & MO_SIZE), is_ld, false, &p);
    if (is_ld) {
        tcg_out_qemu_ld_direct(s, memop, ext, data, TCG_REG_X28, TCG_TYPE_I64, TCG_REG_X3);
    } else {
        tcg_out_qemu_st_direct(s, memop, data, TCG_REG_X28, TCG_TYPE_I64, TCG_REG_X3);
    }
    brov_direct_site_end(s, &p, ext, data, data);
    tcg_out_insn(s, 3502, ADD, 1, ptr, TCG_REG_X28, TCG_REG_X3);
    brov_wr_out_addi(s, ptr, ptr, adj);
    lb = add_qemu_ldst_label(s, is_ld, oi, brov_wr_type(is_ld, ext, memop), data, addr, s->code_ptr, NULL);
    lb->brov_win_p = ptr;
    lb->brov_win_adj = (int32_t)adj;
    tcg_regset_set_reg(lb->brov_keep, ptr);
    brov_probe_attach(s, lb, &p);
}

/* Under BROVAN_DIRECT_MEM_CHECK: the reused address must be the window address of the guest address, unless the
 * pointer is the poison. */
static void brov_wr_out_check(TCGContext *s, TCGReg addr, TCGReg ptr, int64_t imm)
{
    tcg_insn_unit *same, *poison;

    brov_wr_out_addi(s, TCG_REG_X2, ptr, imm);
    tcg_out_insn(s, 3502, ADD, 1, TCG_REG_X3, TCG_REG_X28, addr);
    tcg_out_cmp(s, 1, TCG_REG_X2, TCG_REG_X3, 0);
    same = s->code_ptr;
    tcg_out_insn(s, 3202, B_C, TCG_COND_EQ, 0);
    tcg_out_movi(s, TCG_TYPE_I64, TCG_REG_X3, BROV_WINDOW_POISON);
    tcg_out_insn(s, 3502, ADD, 1, TCG_REG_X3, TCG_REG_X28, TCG_REG_X3);
    tcg_out_cmp(s, 1, ptr, TCG_REG_X3, 0);
    poison = s->code_ptr;
    tcg_out_insn(s, 3202, B_C, TCG_COND_EQ, 0);
    tcg_out32(s, BROV_A64_BRK_CHECK);
    reloc_pc19(same, s->code_ptr);
    reloc_pc19(poison, s->code_ptr);
}

/* The one instruction of a reused access: a scaled or an unscaled immediate, as brov_wr_encodable chose. The decoder
 * finds the marker only right before it. */
static void brov_wr_out_access(TCGContext *s, AArch64Insn insn, TCGReg rd, TCGReg ptr, int64_t imm, int lgsize)
{
    if (imm >= 0 && (imm & ((1 << lgsize) - 1)) == 0 && (imm >> lgsize) <= 0xfff) {
        tcg_out_insn_3313(s, insn, rd, ptr, imm >> lgsize);
    } else if (imm >= -256 && imm < 256) {
        tcg_out_insn_3312(s, insn, rd, ptr, imm);
    } else {
        tcg_abort();
    }
}

/* A reusing access: the marker that names its probe, then the access through the group's pointer. */
static void brov_wr_reuse(TCGContext *s, bool is_ld, TCGType ext, TCGReg data, TCGReg addr, TCGReg ptr,
                          TCGMemOpIdx oi, int64_t imm, int32_t disp)
{
    MemOp memop = get_memop(oi);
    unsigned size = 1u << (memop & MO_SIZE);
    brov_direct_points p;
    TCGLabelQemuLdst *lb;

    if (!brov_direct_may_emit(s, memop)) {
        if (is_ld) {
            if (disp) {
                tcg_out_addsubi(s, 1, data, addr, disp);
                addr = data;
            }
            tcg_out_qemu_ld(s, data, addr, oi, ext);
        } else {
            tcg_out_qemu_st(s, data, addr, oi);
        }
        return;
    }
    bool check = brov_switch_set(BROV_SWITCH_DIRECT_MEM_CHECK);
    bool guard_marker = !is_ld && size > 1 && !check && !brov_switch_set(BROV_SWITCH_NO_REUSE_STORE_GUARD);

    QEMU_BUILD_BUG_ON(TCG_REG_TMP != BROV_A64_REUSE_STORE_SCRATCH);
    p.cross = NULL;
    if (!is_ld && size > 1) {
        TCGReg scratch = guard_marker ? TCG_REG_TMP : TCG_REG_X2;

        tcg_out_logicali(s, I3404_ANDI, !guard_marker, scratch, addr, 0xfff);
        tcg_out_cmp(s, !guard_marker, scratch, 4096 - size, 1);
        p.cross = s->code_ptr;
        tcg_out_insn(s, 3202, B_C, TCG_COND_GTU, 0);
    }
    if (check) {
        brov_wr_out_check(s, addr, ptr, imm);
    }
    if (guard_marker) {
        p.outside = p.cross;
        p.cross = NULL;
    } else {
        p.outside = s->code_ptr;
        tcg_out32(s, BROV_A64_CBNZ_XZR);
    }
    p.site = s->code_ptr;
    brov_wr_out_access(s, is_ld ? brov_wr_ld_insn(memop, ext) : brov_wr_st_insn(memop), data, ptr, imm,
                       memop & MO_SIZE);
#ifdef CONFIG_DEBUG_TCG
    tcg_debug_assert(brov_direct_site_probe((uintptr_t)p.site, (uintptr_t)s->code_gen_buffer,
                                            (uintptr_t)s->code_ptr, NULL) == (uintptr_t)p.outside);
#endif
    lb = add_qemu_ldst_label(s, is_ld, oi, brov_wr_type(is_ld, ext, memop), data, addr, s->code_ptr, NULL);
    lb->brov_addr_disp = disp;
    brov_probe_attach(s, lb, &p);
}

static bool brov_winreuse_out(TCGContext *s, TCGOpcode opc, const TCGArg *args, const int *const_args)
{
    switch (opc) {
    case INDEX_op_qemu_ld_keep_i32:
    case INDEX_op_qemu_ld_keep_i64:
        brov_wr_keep(s, true, opc == INDEX_op_qemu_ld_keep_i64 ? TCG_TYPE_I64 : TCG_TYPE_I32, args[0], args[1],
                     args[2], args[3], (int64_t)args[4]);
        return true;
    case INDEX_op_qemu_st_keep_i32:
    case INDEX_op_qemu_st_keep_i64:
        brov_wr_keep(s, false, TCG_TYPE_I64, const_args[1] ? TCG_REG_XZR : args[1], args[0], args[2], args[3],
                     (int64_t)args[4]);
        return true;
    case INDEX_op_qemu_ld_reuse_i32:
    case INDEX_op_qemu_ld_reuse_i64:
        brov_wr_reuse(s, true, opc == INDEX_op_qemu_ld_reuse_i64 ? TCG_TYPE_I64 : TCG_TYPE_I32, args[0], args[1],
                      args[2], args[3], (int64_t)args[4], 0);
        return true;
    case INDEX_op_qemu_ld_reuse_disp_i32:
    case INDEX_op_qemu_ld_reuse_disp_i64:
        brov_wr_reuse(s, true, opc == INDEX_op_qemu_ld_reuse_disp_i64 ? TCG_TYPE_I64 : TCG_TYPE_I32,
                      args[0], args[1], args[2], args[3], (int64_t)args[4], (int32_t)args[5]);
        return true;
    case INDEX_op_qemu_st_reuse_i32:
    case INDEX_op_qemu_st_reuse_i64:
        brov_wr_reuse(s, false, TCG_TYPE_I64, const_args[0] ? TCG_REG_XZR : args[0], args[1], args[2], args[3],
                      (int64_t)args[4], 0);
        return true;
    default:
        return false;
    }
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

static void brov_direct_block_begin(TCGContext *s)
{
    s->brov_win_mask = 0;
}

static bool brov_winreuse_out(TCGContext *s, TCGOpcode opc, const TCGArg *args, const int *const_args)
{
    (void)s;
    (void)opc;
    (void)args;
    (void)const_args;
    return false;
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
