/* Included into tcg/aarch64/tcg-target.inc.c. The RCPC form of a guest access (brovan_order.inc.h): LDAPR and STLR take
 * a base register only, so the address is added first, and below LRCPC2 there is no signed LDAPR, so a signed load
 * is extended after the paths join. */

#ifndef HWCAP_LRCPC
#define HWCAP_LRCPC (1 << 15)
#endif

#define BROV_A64_LDAPR 0x38bfc000u
#define BROV_A64_STLR 0x089ffc00u

static void tcg_out_qemu_ld_direct(TCGContext *s, MemOp memop, TCGType ext, TCGReg data_r, TCGReg addr_r,
                                   TCGType otype, TCGReg off_r);
static void tcg_out_qemu_st_direct(TCGContext *s, MemOp memop, TCGReg data_r, TCGReg addr_r, TCGType otype,
                                   TCGReg off_r);

static uint8_t brov_order_probe(void)
{
#if defined(__linux__)
    return (qemu_getauxval(AT_HWCAP) & HWCAP_LRCPC) != 0 ? BROV_ORDER_RCPC : BROV_ORDER_BARRIERS;
#else
    return BROV_ORDER_BARRIERS;
#endif
}

/* One LDAPR or STLR of the memop's size, unsigned. */
static void brov_out_rcpc(TCGContext *s, MemOp memop, bool is_ld, TCGReg data_r, TCGReg base_r)
{
    tcg_out32(s, (is_ld ? BROV_A64_LDAPR : BROV_A64_STLR) | ((uint32_t)(memop & MO_SIZE) << 30) |
                     ((uint32_t)base_r << 5) | ((uint32_t)data_r & 31u));
}

/* The TLB path's access. base_r is the TLB scratch, so the RCPC form adds the offset into it. */
static void brov_out_ld_access(TCGContext *s, MemOp memop, TCGType ext, TCGReg data_r, TCGReg base_r, TCGType otype,
                               TCGReg off_r)
{
    if ((memop & BROV_MO_RCPC) == 0) {
        tcg_out_qemu_ld_direct(s, memop, ext, data_r, base_r, otype, off_r);
        return;
    }
    tcg_debug_assert(otype == TCG_TYPE_I64);
    tcg_out_insn(s, 3502, ADD, 1, base_r, base_r, off_r);
    brov_out_rcpc(s, memop, true, data_r, base_r);
}

static void brov_out_st_access(TCGContext *s, MemOp memop, TCGReg data_r, TCGReg base_r, TCGType otype, TCGReg off_r)
{
    if ((memop & BROV_MO_RCPC) == 0) {
        tcg_out_qemu_st_direct(s, memop, data_r, base_r, otype, off_r);
        return;
    }
    tcg_debug_assert(otype == TCG_TYPE_I64);
    tcg_out_insn(s, 3502, ADD, 1, base_r, base_r, off_r);
    brov_out_rcpc(s, memop, false, data_r, base_r);
}

/* After the window site, the TLB path and the slow path join. The slow path's value is already extended. */
static void brov_out_ld_extend(TCGContext *s, MemOp memop, TCGType ext, TCGReg data_r)
{
    if ((memop & BROV_MO_RCPC) != 0 && (memop & MO_SIGN) != 0) {
        tcg_out_sxt(s, ext, memop & MO_SIZE, data_r, data_r);
    }
}
