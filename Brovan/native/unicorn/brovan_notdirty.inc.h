/* Included into qemu/accel/tcg/cputlb.c, after its own includes.
 *
 * notdirty_write() decides whether a guest store may be promoted back onto the
 * inline TLB fast path. Until that happens every store to the page goes through
 * store_helper, which is a C call.
 *
 * See brovan_mem_hooks.inc.h for why the fault-only hook types must not count
 * towards "a hook needs to see this store".
 *
 * A promoted entry outlives the decision that produced it, so uc_mem_protect()
 * flushes the TLB. Only a change in writability reaches tcg_commit's flush (via
 * memory_region_set_readonly). Without that flush, a page that drops and
 * restores EXEC while it stays writable keeps its promoted entry, and the next
 * store of new instructions skips TB invalidation.
 */
#ifndef BROVAN_NOTDIRTY_H
#define BROVAN_NOTDIRTY_H

static inline MemoryRegion *brov_notdirty_region(CPUState *cpu, vaddr mem_vaddr,
                                                 CPUTLBEntry *tlbe)
{
#ifdef TARGET_ARM
    /* TARGET_PAGE_MASK reads uc->init_target_page on this target. */
    struct uc_struct *uc = cpu->uc;
#endif
    hwaddr pa = tlbe->paddr | (mem_vaddr & ~TARGET_PAGE_MASK);
    MemoryRegion *mr = cpu->uc->memory_mapping(cpu->uc, pa);

    if (!mr || tlbe->addr_write == (target_ulong)-1) {
        return NULL;
    }
    if (mr->priority < cpu->uc->snapshot_level) {
        return NULL;
    }
    /* notdirty_write() invalidates only in an executable region, so stores there keep the slow path. */
    if (!mr->ram_block || (mr->perms & UC_PROT_EXEC) != 0) {
        return NULL;
    }
    return brov_mem_hook_needs_slow_path(cpu->uc, pa) ? NULL : mr;
}

/* Paging is off, so the guest address is the TLB virtual address. */
static inline void brov_window_check_refused(CPUState *cpu, vaddr mem_vaddr, CPUTLBEntry *tlbe)
{
    MemoryRegion *mr;

    if (!brov_window_checking()) {
        return;
    }
    mr = cpu->uc->memory_mapping(cpu->uc, mem_vaddr);
    if (mr && mr->ram_block) {
        brov_window_check_store(cpu->uc, mem_vaddr, (void *)(uintptr_t)(mem_vaddr + tlbe->addend), mr->perms);
    }
}

static inline bool brov_notdirty_promote(CPUState *cpu, vaddr mem_vaddr,
                                         CPUTLBEntry *tlbe)
{
    static int disabled = -1;
    MemoryRegion *mr;

    if (disabled < 0) {
        /* Kill switch: this decides whether a guest store may skip
         * store_helper, so keep a way back to Unicorn's behaviour. */
        disabled = getenv("BROVAN_NO_STORE_FAST") != NULL;
    }
    if (disabled) {
        return false;
    }

    mr = brov_notdirty_region(cpu, mem_vaddr, tlbe);
    if (!mr) {
        brov_window_check_refused(cpu, mem_vaddr, tlbe);
        return false;
    }
    brov_window_widen(cpu->uc, mem_vaddr, (void *)(uintptr_t)(mem_vaddr + tlbe->addend), mr->perms);
    return true;
}

/* The inverse of tlb_set_dirty, which indexes the TLB. A block covers one or two
 * pages, so index those and scan only the victim entries, which have no index. */
static void tlb_reset_dirty_range_by_vaddr_locked(struct uc_struct *uc, CPUTLBEntry *tlb_entry,
                                                  target_ulong start, target_ulong length);

#define BROV_TLB_DIRTY_MAX_PAGES 4

static inline bool brov_tlb_reset_dirty_pages(CPUState *cpu, target_ulong start1,
                                              target_ulong length)
{
    struct uc_struct *uc = cpu->uc;
    CPUArchState *env = cpu->env_ptr;
    target_ulong page;
    int mmu_idx;
    unsigned i;
    static int disabled = -1;

    if (disabled < 0) {
        disabled = getenv("BROVAN_NO_TLBDIRTY_FAST") != NULL;
    }
    if (disabled || length > BROV_TLB_DIRTY_MAX_PAGES * TARGET_PAGE_SIZE) {
        return false;
    }

    for (page = start1; page - start1 < length; page += TARGET_PAGE_SIZE) {
        for (mmu_idx = 0; mmu_idx < NB_MMU_MODES; mmu_idx++) {
            tlb_reset_dirty_range_by_vaddr_locked(uc, tlb_entry(env, mmu_idx, page),
                                                  start1, length);
        }
    }

    for (mmu_idx = 0; mmu_idx < NB_MMU_MODES; mmu_idx++) {
        for (i = 0; i < CPU_VTLB_SIZE; i++) {
            tlb_reset_dirty_range_by_vaddr_locked(uc, &env_tlb(env)->d[mmu_idx].vtable[i],
                                                  start1, length);
        }
    }
    return true;
}

/* A jump cache fill reads its code page through the TLB first, so a TLB with no
 * dirty mmu index has empty jump caches too. */
static inline bool brov_tlb_flush_is_noop(CPUState *cpu)
{
    static int disabled = -1;

    if (disabled < 0) {
        disabled = getenv("BROVAN_NO_FLUSH_ELIDE") != NULL;
    }
    return !disabled && env_tlb((CPUArchState *)cpu->env_ptr)->c.dirty == 0;
}

/* Paging is off, so tlb_fill gives PAGE_READ even to a region without UC_PROT_READ.
 * An invalid read entry sends those reads to the perms check in load_helper. */
static inline target_ulong brov_tlb_read_address(MemoryRegion *mr, target_ulong address)
{
    return (mr->perms & UC_PROT_READ) != 0 ? address : address | TLB_INVALID_MASK;
}

/* A memory hook that declines an access leaves the loop from inside the helper,
 * with the PC back on the faulting instruction. A hook-free run emits no
 * check_exit_request after an access, so exit_request alone would not stop it.
 * skip_sync_pc_on_exit is ignored here. An earlier PC write in the slice can
 * leave it set, and honouring it would keep a stale lazy eip. */
static inline void brov_fault_exit(CPUState *cpu, uintptr_t retaddr)
{
    cpu_exit(cpu);
    if (cpu->brov_run.nested_level > 0 && !cpu->stopped) {
        cpu_loop_exit_restore(cpu, retaddr);
    }
}

/* A code fetch that would call a hook or fault cannot run under the translation lock. The block is abandoned and the
 * fetch runs again outside the lock, in brov_tb_translate_begin. */
static inline void brov_tb_fetch_abandon(CPUState *cpu, target_ulong addr, unsigned size)
{
    if (atomic_read(&cpu->uc->brov_tb_owner) == 0 || cpu->brov_run.nested_level == 0 || !brov_tb_held(cpu->uc)) {
        return;
    }
    cpu->brov_run.fetch_addr = addr;
    cpu->brov_run.fetch_size = size;
    cpu->brov_run.fetch_retry = true;
    brov_tb_release(cpu->uc);
    cpu->exception_index = -1;
    cpu_loop_exit(cpu);
}

/* True when the hooks already allowed a fetch from this page outside the lock. */
static inline bool brov_tb_fetch_passed(CPUState *cpu, target_ulong addr, unsigned size, bool *handled)
{
    struct uc_struct *uc = cpu->uc;

    (void)uc;
    if (cpu->brov_run.fetch_pass[(addr >> TARGET_PAGE_BITS) & 1] == ((addr & TARGET_PAGE_MASK) | 1)) {
        *handled = true;
        return true;
    }
    brov_tb_fetch_abandon(cpu, addr, size);
    return false;
}

/* notdirty_write invalidates before the store lands, so another processor can translate the old bytes in between and
 * keep a block that no later store invalidates. With several processors notdirty_write notes the range, and the
 * caller invalidates it again after its store (brov_code_store_done). The lock is taken first and the page checked
 * under it, so a translation in progress links before the second invalidation and one that starts after it reads
 * the new bytes. */
static inline void brov_code_store_note(CPUState *cpu, ram_addr_t ram_addr, unsigned size)
{
    if (brov_engine_shared(cpu->uc)) {
        cpu->brov_run.code_store_ram = ram_addr;
        cpu->brov_run.code_store_size = size;
        cpu->brov_run.code_store = true;
    }
}

static inline void brov_code_store_done(CPUState *cpu)
{
    struct uc_struct *uc = cpu->uc;
    ram_addr_t ram_addr;
    unsigned size;
    struct page_collection *pages;

    if (likely(!cpu->brov_run.code_store)) {
        return;
    }
    cpu->brov_run.code_store = false;
    ram_addr = cpu->brov_run.code_store_ram;
    size = cpu->brov_run.code_store_size;
    pages = page_collection_lock(uc, ram_addr, ram_addr + size);
    tb_invalidate_phys_page_fast(uc, pages, ram_addr, size, 0);
    brov_pages_unlock(uc, pages);
}

/* A page that gets its first block resets every processor's write entries for it under each TLB's lock
 * (brov_code_page_protect), so a promote checks the page under the same lock. */
static inline void brov_tlb_set_dirty_checked(CPUState *cpu, vaddr mem_vaddr, CPUIOTLBEntry *iotlbentry)
{
    struct uc_struct *uc = cpu->uc;

    brov_tlb_lock(cpu);
    if (!uc->brov.page_has_tbs || !uc->brov.page_has_tbs(uc, mem_vaddr + iotlbentry->addr)) {
        tlb_set_dirty(cpu, mem_vaddr);
    }
    brov_tlb_unlock(cpu);
}

/* Each uc_mem_map_ptr mapping is its own RAMBlock, and a block is filed under
 * the mapping it was fetched through. For ranges registered with
 * brov_mem_alias_add(), a store through one mapping must also invalidate the
 * blocks of every other mapping of the same host page. */

/* Paging is off, so the guest address is the TLB virtual address. */
static inline void brov_alias_protect_code(struct uc_struct *uc, ram_addr_t ram_addr)
{
    uintptr_t host;
    uint32_t i;

    if (uc->brov_alias_count == 0) {
        return;
    }

    host = (uintptr_t)qemu_map_ram_ptr(uc, NULL, ram_addr & TARGET_PAGE_MASK);
    for (i = 0; i < uc->brov_alias_count; i++) {
        const brov_alias_range *alias = &uc->brov_aliases[i];

        if (host - alias->host < alias->size) {
            uint64_t guest = alias->guest + (host - alias->host);

            brov_tlb_reset_dirty_all(uc, guest, TARGET_PAGE_SIZE);
            brov_window_narrow(uc, guest, (void *)host);
        }
    }
}

/* True while any mapping of the host page still holds blocks. */
static inline bool brov_alias_store(CPUState *cpu, vaddr mem_vaddr, unsigned size,
                                    uintptr_t retaddr, CPUTLBEntry *tlbe)
{
    struct uc_struct *uc = cpu->uc;
    bool code_left = false;
    uintptr_t host;
    uint32_t i;

    if (uc->brov_alias_count == 0) {
        return false;
    }

    host = (uintptr_t)mem_vaddr + tlbe->addend;
    for (i = 0; i < uc->brov_alias_count; i++) {
        const brov_alias_range *alias = &uc->brov_aliases[i];
        struct page_collection *pages;
        MemoryRegion *mr;
        ram_addr_t ram_addr;
        uint64_t guest;

        if (host - alias->host >= alias->size) {
            continue;
        }

        guest = alias->guest + (host - alias->host);
        mr = uc->memory_mapping(uc, guest);
        if (!mr || !mr->ram_block) {
            continue;
        }

        ram_addr = memory_region_get_ram_addr(mr) + (guest - mr->addr);
        if (uc->brov.page_has_tbs && !uc->brov.page_has_tbs(uc, ram_addr)) {
            continue;
        }

        pages = page_collection_lock(uc, ram_addr, ram_addr + size);
        tb_invalidate_phys_page_fast(uc, pages, ram_addr, size, retaddr);
        brov_pages_unlock(uc, pages);

        if (!uc->brov.page_has_tbs || uc->brov.page_has_tbs(uc, ram_addr)) {
            code_left = true;
        }
    }

    if (code_left) {
        brov_window_check_refused(cpu, mem_vaddr, tlbe);
    }
    return code_left;
}

#endif
