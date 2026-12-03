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
    if (!mr->ram_block || (mr->perms & UC_PROT_EXEC) != 0 ||
        brov_alias_slow_stores(cpu->uc, (uintptr_t)mem_vaddr + tlbe->addend, 1)) {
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
 * keep a block that no later store invalidates. With several processors the store is noted, and the caller invalidates
 * again after its store (brov_code_store_done): its own page when that is executable (ram_addr), and every mapping of
 * the host page when another one is (brov_alias_store passes RAM_ADDR_INVALID). The lock is taken first and the page
 * checked under it, so a translation in progress links before the second invalidation and one that starts after it
 * reads the new bytes. */
static inline void brov_code_store_note(CPUState *cpu, ram_addr_t ram_addr, uintptr_t host, unsigned size)
{
    if (brov_engine_shared(cpu->uc)) {
        if (!cpu->brov_run.code_store || ram_addr != RAM_ADDR_INVALID) {
            cpu->brov_run.code_store_ram = ram_addr;
        }
        cpu->brov_run.code_store_host = host;
        cpu->brov_run.code_store_size = size;
        cpu->brov_run.code_store = true;
    }
}

static uint32_t brov_alias_invalidate_after(struct uc_struct *uc, uintptr_t host, unsigned size);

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
    if (ram_addr != RAM_ADDR_INVALID) {
        pages = page_collection_lock(uc, ram_addr, ram_addr + size);
        tb_invalidate_phys_page_fast(uc, pages, ram_addr, size, 0);
        brov_pages_unlock(uc, pages);
    }
    if (brov_alias_invalidate_after(uc, cpu->brov_run.code_store_host, size) != 0) {
        brov_proc_count(cpu, BROV_SMP_CODE_ALIAS_STORES);
    }
}

/* A page that gets its first block, and a page that starts to take slow stores, resets every processor's write entries
 * for it under each TLB's lock (brov_code_page_protect, brov_alias_slow_now), so a promote checks the page under the
 * same lock. */
static inline void brov_tlb_set_dirty_checked(CPUState *cpu, vaddr mem_vaddr, CPUIOTLBEntry *iotlbentry,
                                              CPUTLBEntry *tlbe)
{
    struct uc_struct *uc = cpu->uc;

    brov_tlb_lock(cpu);
    if ((!uc->brov.page_has_tbs || !uc->brov.page_has_tbs(uc, mem_vaddr + iotlbentry->addr)) &&
        !brov_alias_slow_stores(uc, (uintptr_t)mem_vaddr + tlbe->addend, 1)) {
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
    const brov_alias_set *set = atomic_rcu_read(&uc->brov_alias_set);
    brov_alias_range part;
    uint32_t next = 0;
    uintptr_t host;

    if (!set || set->count == 0) {
        return;
    }

    host = (uintptr_t)qemu_map_ram_ptr(uc, NULL, ram_addr & TARGET_PAGE_MASK);
    while (brov_alias_next(set, host, TARGET_PAGE_SIZE, &next, &part)) {
        brov_tlb_reset_dirty_all(uc, part.guest, TARGET_PAGE_SIZE);
        brov_window_narrow(uc, part.guest, (void *)part.host);
    }
}

/* The RAM address of one mapping's part of a host range, or RAM_ADDR_INVALID. */
static inline ram_addr_t brov_alias_part_ram(struct uc_struct *uc, const brov_alias_range *part, MemoryRegion **mr_out)
{
    MemoryRegion *mr = uc->memory_mapping(uc, part->guest);

    *mr_out = mr;
    if (!mr || !mr->ram_block) {
        return RAM_ADDR_INVALID;
    }
    return memory_region_get_ram_addr(mr) + (part->guest - mr->addr);
}

/* True while any mapping of the host page still holds blocks. */
static inline bool brov_alias_store(CPUState *cpu, vaddr mem_vaddr, unsigned size,
                                    uintptr_t retaddr, CPUTLBEntry *tlbe)
{
    struct uc_struct *uc = cpu->uc;
    const brov_alias_set *set = atomic_rcu_read(&uc->brov_alias_set);
    bool code_left = false;
    brov_alias_range part;
    uint32_t next = 0;
    uintptr_t host;

    if (!set || set->count == 0) {
        return false;
    }

    host = (uintptr_t)mem_vaddr + tlbe->addend;
    while (brov_alias_next(set, host, size, &next, &part)) {
        struct page_collection *pages;
        MemoryRegion *mr;
        ram_addr_t ram_addr = brov_alias_part_ram(uc, &part, &mr);

        if (ram_addr == RAM_ADDR_INVALID) {
            continue;
        }
        if ((mr->perms & UC_PROT_EXEC) != 0) {
            brov_code_store_note(cpu, RAM_ADDR_INVALID, host, size);
        }
        if (uc->brov.page_has_tbs && !uc->brov.page_has_tbs(uc, ram_addr)) {
            continue;
        }

        pages = page_collection_lock(uc, ram_addr, ram_addr + part.size);
        tb_invalidate_phys_page_fast(uc, pages, ram_addr, part.size, retaddr);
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

/* The second invalidation of a store into a page mapped twice (brov_code_store_note), over every mapping. The number
 * of mappings it reached. */
static uint32_t brov_alias_invalidate_after(struct uc_struct *uc, uintptr_t host, unsigned size)
{
    const brov_alias_set *set = atomic_rcu_read(&uc->brov_alias_set);
    brov_alias_range part;
    uint32_t next = 0, reached = 0;

    while (brov_alias_next(set, host, size, &next, &part)) {
        struct page_collection *pages;
        MemoryRegion *mr;
        ram_addr_t ram_addr = brov_alias_part_ram(uc, &part, &mr);

        if (ram_addr == RAM_ADDR_INVALID) {
            continue;
        }
        pages = page_collection_lock(uc, ram_addr, ram_addr + part.size);
        tb_invalidate_phys_page_fast(uc, pages, ram_addr, part.size, 0);
        brov_pages_unlock(uc, pages);
        reached++;
    }
    return reached;
}

static inline bool tlb_entry_is_empty(const CPUTLBEntry *te);
static void tlb_fill(CPUState *cpu, target_ulong addr, int size, MMUAccessType access_type, int mmu_idx,
                     uintptr_t retaddr);

/* The slow path's hit checks. A processor that has not seen the latest map change syncs first, which empties its
 * TLB, so the access misses and refills from the current dispatch. An entry that another thread's map change made
 * stale, such as one filled for a page that was not mapped yet, still hits, so no fill would see the change. */
static inline bool brov_tlb_misses(CPUArchState *env, target_ulong tlb_addr, target_ulong addr)
{
    return brov_map_sync(env_cpu(env), false) || !tlb_hit(env->uc, tlb_addr, addr);
}

static inline bool brov_tlb_entry_gone(CPUArchState *env, CPUTLBEntry *entry)
{
    return brov_map_sync(env_cpu(env), false) || tlb_entry_is_empty(entry);
}

/* The region is RAM but the entry sends the access to the I/O path, as an entry filled for a page that was not mapped
 * yet does when another thread maps it: memory_mapping reads the view the commit published before it moved the map
 * version. The processor syncs to the current view and refills. */
static inline void brov_tlb_agree(CPUArchState *env, MemoryRegion *mr, target_ulong addr, int size,
                                  MMUAccessType access_type, uintptr_t mmu_idx, uintptr_t retaddr, uintptr_t *index,
                                  CPUTLBEntry **entry, target_ulong *tlb_addr)
{
    if (!mr || !mr->ram || (*tlb_addr & TLB_MMIO) == 0) {
        return;
    }
    brov_map_sync(env_cpu(env), true);
    tlb_fill(env_cpu(env), addr, size, access_type, mmu_idx, retaddr);
    *index = tlb_index(env, mmu_idx, addr);
    *entry = tlb_entry(env, mmu_idx, addr);
    if (access_type == MMU_DATA_STORE) {
        *tlb_addr = tlb_addr_write(*entry);
    } else {
        *tlb_addr = access_type == MMU_INST_FETCH ? (*entry)->addr_code : (*entry)->addr_read;
    }
    *tlb_addr &= ~TLB_INVALID_MASK;
}

/* A write that its entry would discard, to a region whose permissions allow it. The protection hooks already went by
 * those permissions, so the entry is from before a protect that added write on another thread, which sets the
 * permissions before it flips the section. The write goes on through the entry's host address, as a write to a page
 * that may hold code. */
static inline bool brov_store_discards(const MemoryRegion *mr, target_ulong *tlb_addr)
{
    if (mr && mr->ram && (mr->perms & UC_PROT_WRITE) != 0) {
        *tlb_addr = (*tlb_addr & ~(target_ulong)TLB_DISCARD_WRITE) | TLB_NOTDIRTY;
        return false;
    }
    return true;
}

static inline void store_helper(CPUArchState *env, target_ulong addr, uint64_t val,
                                TCGMemOpIdx oi, uintptr_t retaddr, MemOp op,
                                bool check_only, bool notify);

static inline bool brov_store_crosses_page(struct uc_struct *uc, target_ulong addr, size_t size)
{
    return ((addr ^ (addr + size - 1)) & TARGET_PAGE_MASK) != 0;
}

static inline bool brov_check_store_tail(CPUArchState *env, target_ulong addr, target_ulong page2, size_t size,
                                         size_t size2, uint64_t val, TCGMemOpIdx oi, uintptr_t retaddr, MemOp op)
{
#ifdef TARGET_I386
    if (brov_store_crosses_page(env->uc, addr, size)) {
        unsigned byte = memop_big_endian(op) ? size2 - 1 : size - size2;
        store_helper(env, page2, (uint8_t)(val >> (byte * 8)), oi, retaddr, MO_UB, true, false);
        return env_cpu(env)->brov_run.invalid_error == UC_ERR_OK;
    }
#endif
    return true;
}

#ifdef TARGET_I386
void brov_store128(CPUArchState *env, target_ulong addr, uint64_t low, uint64_t high,
                   TCGMemOpIdx oi, uintptr_t retaddr)
{
    CPUState *cpu = env_cpu(env);
    bool split = brov_store_crosses_page(cpu->uc, addr, 16);

    if (split) {
        store_helper(env, addr, low, oi, retaddr, MO_LEQ, true, true);
        if (cpu->brov_run.invalid_error != UC_ERR_OK) {
            return;
        }
        store_helper(env, addr + 8, high, oi, retaddr, MO_LEQ, true, true);
        if (cpu->brov_run.invalid_error != UC_ERR_OK) {
            return;
        }
    }
    store_helper(env, addr, low, oi, retaddr, MO_LEQ, false, !split);
    if (cpu->brov_run.invalid_error == UC_ERR_OK) {
        store_helper(env, addr + 8, high, oi, retaddr, MO_LEQ, false, !split);
    }
}

void helper_brov_st128(CPUArchState *env, target_ulong addr, uint64_t low, uint64_t high, uint32_t mem_index)
{
    brov_store128(env, addr, low, high, make_memop_idx(MO_LEQ, mem_index), GETPC());
}
#endif

#endif
