/* Guest memory ops that share one direct window check (brovan_tcg_winreuse.inc.h). A keeping op makes the window
 * pointer of its group; a reusing op takes it. The constants are the memop index and the offset: from the keeping
 * address to the group's lowest one, or from the lowest one to the reusing address. */
#ifndef TCG_TARGET_HAS_brov_winreuse
#define TCG_TARGET_HAS_brov_winreuse 0
#endif

#define BROV_WINREUSE_FLAGS (TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS | IMPL(TCG_TARGET_HAS_brov_winreuse))

/* value, pointer; address */
DEF(qemu_ld_keep_i32, 2, 1, 2, BROV_WINREUSE_FLAGS)
DEF(qemu_ld_keep_i64, 2, 1, 2, BROV_WINREUSE_FLAGS | TCG_OPF_64BIT)
/* pointer; value, address */
DEF(qemu_st_keep_i32, 1, 2, 2, BROV_WINREUSE_FLAGS)
DEF(qemu_st_keep_i64, 1, 2, 2, BROV_WINREUSE_FLAGS | TCG_OPF_64BIT)
/* value; address, pointer */
DEF(qemu_ld_reuse_i32, 1, 2, 2, BROV_WINREUSE_FLAGS)
DEF(qemu_ld_reuse_i64, 1, 2, 2, BROV_WINREUSE_FLAGS | TCG_OPF_64BIT)
DEF(qemu_ld_reuse_disp_i32, 1, 2, 3, BROV_WINREUSE_FLAGS)
DEF(qemu_ld_reuse_disp_i64, 1, 2, 3, BROV_WINREUSE_FLAGS | TCG_OPF_64BIT)
/* value, address, pointer */
DEF(qemu_st_reuse_i32, 0, 3, 2, BROV_WINREUSE_FLAGS)
DEF(qemu_st_reuse_i64, 0, 3, 2, BROV_WINREUSE_FLAGS | TCG_OPF_64BIT)

#undef BROV_WINREUSE_FLAGS
