/* The shape of a direct window site on an aarch64 host. brovan_direct_arm64.inc.c emits it, the fault handler in
 * brovan_direct_window.inc.c reads it, and brovan_order_arm64.inc.c takes the RCPC encodings from here.
 *
 * A site: the check (b.hi, then b.ne to the probe), at most BROV_SITE_GAP_MAX gap instructions (the RCPC
 * add x3, x28, x3, then the nop of parallel blocks, which a patch turns into a b), then the access. The probe is the
 * target of the b.ne, at the block tail or right after the site.
 * x28 is reserved for the window, so a load or store with base x28 and offset x3 is a site, and an LDAPR or STLR with
 * base x3 is one because the RCPC access of the TLB path uses base x1. */

#ifndef BROVAN_DIRECT_SITE_ARM64_H
#define BROVAN_DIRECT_SITE_ARM64_H

#define BROV_A64_NOP 0xd503201fu
#define BROV_A64_ADD_X3_X28_X3 0x8b030383u
#define BROV_A64_LDAPR 0x38bfc000u
#define BROV_A64_STLR 0x089ffc00u
#define BROV_SITE_GAP_MAX 2

static inline bool brov_direct_site_access(uint32_t insn)
{
    if ((insn & 0x3b200c00u) == 0x38200800u) {
        return ((insn >> 5) & 31u) == 28u && ((insn >> 16) & 31u) == 3u;
    }
    if ((insn & 0x3ffffc00u) == BROV_A64_LDAPR || (insn & 0x3ffffc00u) == BROV_A64_STLR) {
        return ((insn >> 5) & 31u) == 3u;
    }
    return false;
}

static inline bool brov_direct_site_gap(uint32_t insn)
{
    return insn == BROV_A64_NOP || insn == BROV_A64_ADD_X3_X28_X3 || (insn & 0xfc000000u) == 0x14000000u;
}

/* The probe of the site at pc, or 0 when pc is not a site. */
static inline uintptr_t brov_direct_site_probe(uintptr_t pc, uintptr_t code_lo, uintptr_t code_hi)
{
    uintptr_t at = pc;
    int gap;

    if ((pc & 3) != 0 || pc < code_lo || pc >= code_hi || !brov_direct_site_access(*(const uint32_t *)pc)) {
        return 0;
    }
    for (gap = 0; gap <= BROV_SITE_GAP_MAX && at - code_lo >= 4; gap++) {
        uint32_t prev = *(const uint32_t *)(at - 4);

        if ((prev & 0xff00001fu) == 0x54000001u) {
            return at - 4 + (uintptr_t)(((intptr_t)(int32_t)(prev << 8) >> 13) * 4);
        }
        if (!brov_direct_site_gap(prev)) {
            return 0;
        }
        at -= 4;
    }
    return 0;
}

/* Arm lets one core rewrite a nop into a b while another runs it, but not a load or a store (Arm ARM, concurrent
 * modification and execution of instructions). So with parallel blocks a nop comes before the access, and the patch
 * rewrites the nop. */
static inline void brov_direct_site_patch(uintptr_t pc, uintptr_t probe)
{
    uintptr_t at = *(const uint32_t *)(pc - 4) == BROV_A64_NOP ? pc - 4 : pc;

    *(volatile uint32_t *)at = 0x14000000u | ((uint32_t)((intptr_t)(probe - at) >> 2) & 0x3ffffffu);
    __builtin___clear_cache((char *)at, (char *)at + 4);
}

#endif
