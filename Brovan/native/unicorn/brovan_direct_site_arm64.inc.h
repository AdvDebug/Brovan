/* The shape of a direct window site on an aarch64 host. brovan_direct_arm64.inc.c emits it, the fault handler in
 * brovan_direct_window.inc.c reads it, and brovan_order_arm64.inc.c takes the RCPC encodings from here.
 *
 * A site: the check (b.hi, then b.ne to the probe), at most BROV_SITE_GAP_MAX gap instructions (the RCPC
 * add x3, x28, x3, then the nop of parallel blocks, which a patch turns into a b), then the access. The probe is the
 * target of the b.ne, at the block tail or right after the site.
 * x28 is reserved for the window, so a load or store with base x28 and offset x3 is a site, and an LDAPR or STLR with
 * base x3 is one because the RCPC access of the TLB path uses base x1.
 * A reused site (brovan_tcg_winreuse.inc.h) is a load or store with an immediate offset right after `cbnz xzr`, which
 * names its probe and is never taken. TCG never emits it: a brcond names an allocated register, and TCG's register
 * 31 is the stack pointer, which is reserved, so no brcond names it. A reused wide store can use its page-cross
 * branch instead, with W30 marking the guard as a window site. */

#ifndef BROVAN_DIRECT_SITE_ARM64_H
#define BROVAN_DIRECT_SITE_ARM64_H

/* A change here changes BROV_ABI_VERSION, because a blob with another mask or guard would run past the reservation.
 * A guard lies on each side of the window, and a reused access lands at most half a guard outside it. */
#define BROV_WINDOW_BITS 37
#define BROV_WINDOW_SIZE (1ull << BROV_WINDOW_BITS)
#define BROV_WINDOW_GUARD 0x10000ull
#define BROV_WINDOW_POISON (BROV_WINDOW_SIZE + BROV_WINDOW_GUARD / 2)

#define BROV_A64_NOP 0xd503201fu
#define BROV_A64_ADD_X3_X28_X3 0x8b030383u
#define BROV_A64_LDAPR 0x38bfc000u
#define BROV_A64_STLR 0x089ffc00u
#define BROV_A64_CBNZ_XZR 0xb500001fu
#define BROV_A64_REUSE_STORE_SCRATCH 30
/* brk #0xb0b, the trap of BROVAN_DIRECT_MEM_CHECK. */
#define BROV_A64_BRK_CHECK (0xd4200000u | (0xb0bu << 5))
#define BROV_SITE_GAP_MAX 2

static inline bool brov_direct_site_marker(uint32_t insn)
{
    return (insn & 0xff00001fu) == BROV_A64_CBNZ_XZR;
}

/* A load or store with an unsigned scaled or an unscaled immediate offset. */
static inline bool brov_direct_site_imm_access(uint32_t insn)
{
    return (insn & 0x3b000000u) == 0x39000000u || (insn & 0x3b200c00u) == 0x38000000u;
}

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

static inline bool brov_direct_site_store_guard(const uint32_t *site)
{
    uint32_t insn = site[0];
    unsigned size = 1u << (insn >> 30);
    unsigned base = (insn >> 5) & 31u;
    uint32_t cmp = 0x710003dfu | ((4096u - size) << 10);

    return size > 1 && base > 3 && base != 19 && base != 28 && base != 30 && base != 31 &&
           ((insn & 0x3fc00000u) == 0x39000000u || (insn & 0x3fe00c00u) == 0x38000000u) &&
           (site[-1] & 0xff00001fu) == 0x54000008u && site[-2] == cmp &&
           (site[-3] & 0xfffffc1fu) == 0x12002c1eu;
}

/* The probe of the site at pc, or 0 when pc is not a site. */
static inline uintptr_t brov_direct_site_probe(uintptr_t pc, uintptr_t code_lo, uintptr_t code_hi, bool *reused)
{
    uintptr_t at = pc;
    const uint32_t *site = (const uint32_t *)pc;
    int gap;

    if (reused) {
        *reused = false;
    }
    if ((pc & 3) != 0 || pc < code_lo || pc >= code_hi) {
        return 0;
    }
    if (pc - code_lo >= 4 &&
        ((brov_direct_site_marker(site[-1]) && brov_direct_site_imm_access(site[0])) ||
         (pc - code_lo >= 12 && brov_direct_site_store_guard(site)))) {
        if (reused) {
            *reused = true;
        }
        return pc - 4 + (uintptr_t)(((intptr_t)(int32_t)(site[-1] << 8) >> 13) * 4);
    }
    if (!brov_direct_site_access(*(const uint32_t *)pc)) {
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
