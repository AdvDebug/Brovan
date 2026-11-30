/* Included into brovan_direct_window.inc.c on an aarch64 Linux host. */

#include <ucontext.h>

static bool brov_direct_site_access(uint32_t insn)
{
    if ((insn & 0x3b200c00u) == 0x38200800u) {
        return ((insn >> 5) & 31u) == 28u && ((insn >> 16) & 31u) == 3u;
    }
    if ((insn & 0x3ffffc00u) == 0x38bfc000u || (insn & 0x3ffffc00u) == 0x089ffc00u) {
        return ((insn >> 5) & 31u) == 3u;
    }
    return false;
}

/* The only register-offset load or store with base x28 and offset x3, and the only LDAPR or STLR with base x3
 * (brovan_order.inc.h), each followed by a b. */
static bool brov_direct_site_at(uintptr_t pc, uintptr_t code_lo, uintptr_t code_hi)
{
    uint32_t next;

    if ((pc & 3) != 0 || pc < code_lo || code_hi - pc < 8) {
        return false;
    }
    next = *(const uint32_t *)(pc + 4);
    return brov_direct_site_access(*(const uint32_t *)pc) && (next & 0xfc000000u) == 0x14000000u;
}

static uintptr_t brov_direct_site_probe(uintptr_t pc)
{
    return pc + 8;
}

#define BROV_A64_NOP 0xd503201fu

/* Arm lets one core rewrite a nop into a b while another runs it, but not a load or a store (Arm ARM, concurrent
 * modification and execution of instructions). So with parallel blocks a nop comes before the access, and the patch
 * rewrites the nop. */
static void brov_direct_site_patch(uintptr_t pc, uintptr_t code_lo)
{
    uintptr_t at = pc;
    uint32_t insn = 0x14000002u; /* b #8 */

    if (pc - code_lo >= 4 && *(const uint32_t *)(pc - 4) == BROV_A64_NOP) {
        at = pc - 4;
        insn = 0x14000003u; /* b #12 */
    }
    *(volatile uint32_t *)at = insn;
    __builtin___clear_cache((char *)at, (char *)at + 4);
}

static uintptr_t brov_direct_fault_pc(void *ctx)
{
    return (uintptr_t)((ucontext_t *)ctx)->uc_mcontext.pc;
}

static void brov_direct_set_fault_pc(void *ctx, uintptr_t pc)
{
    ((ucontext_t *)ctx)->uc_mcontext.pc = pc;
}
