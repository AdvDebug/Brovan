/* Appended to qemu/exec.c, which owns the dispatch layout. */

/* On the processor's own thread only (brovan_processor.inc.h). A TLB entry holds a section index into its
 * processor's dispatch, so the switch and the flush go together. */
bool brov_map_sync(CPUState *cpu, bool force)
{
    uint64_t version = atomic_rcu_read(&cpu->uc->brov_map_version);
    int i;

    if (!force && cpu->brov_run.map_seen == version) {
        return false;
    }
    for (i = 0; i < cpu->num_ases && cpu->cpu_ases; i++) {
        CPUAddressSpace *cpuas = &cpu->cpu_ases[i];

        atomic_rcu_set(&cpuas->memory_dispatch, address_space_to_dispatch(cpuas->as));
    }
    tlb_flush(cpu);
    cpu->brov_run.map_seen = version;
    brov_proc_count(cpu, BROV_SMP_MAP_SYNCS);
    return true;
}

MemoryRegionSection *brov_dispatch_section(AddressSpaceDispatch *d, hwaddr addr)
{
    return phys_page_find(d, addr);
}

/* The ram offset of a guest address through the current view, for a caller outside every run that holds the map
 * lock. The guest runs without paging, so its address is the physical one. -1 when no RAM backs it. */
tb_page_addr_t brov_view_ram_addr(struct uc_struct *uc, hwaddr addr)
{
    MemoryRegionSection *section = phys_page_find(address_space_to_dispatch(&uc->address_space_memory), addr);

    if (!section->mr || !memory_region_is_ram(section->mr)) {
        return -1;
    }
    return memory_region_get_ram_addr(section->mr) + section->offset_within_region +
           (addr - section->offset_within_address_space);
}

size_t brov_dispatch_bytes(const AddressSpaceDispatch *d)
{
    return sizeof(*d) + d->map.nodes_nb_alloc * sizeof(Node) + d->map.sections_nb_alloc * sizeof(MemoryRegionSection);
}

/* A copy that takes inserts while other processors read the original. A subpage belongs to one dispatch, so a map
 * that holds one is not copied. */
AddressSpaceDispatch *brov_dispatch_copy(const AddressSpaceDispatch *d, FlatView *fv)
{
    AddressSpaceDispatch *c;
    unsigned i;

    for (i = 0; i < d->map.sections_nb; i++) {
        if (d->map.sections[i].mr->subpage) {
            return NULL;
        }
    }

    c = g_new0(AddressSpaceDispatch, 1);
    c->phys_map = d->phys_map;
    c->uc = d->uc;
    c->map.sections_nb = d->map.sections_nb;
    c->map.sections_nb_alloc = d->map.sections_nb_alloc;
    c->map.sections = g_new(MemoryRegionSection, c->map.sections_nb_alloc);
    memcpy(c->map.sections, d->map.sections, d->map.sections_nb * sizeof(MemoryRegionSection));
    for (i = 0; i < c->map.sections_nb; i++) {
        c->map.sections[i].fv = fv;
    }
    c->map.nodes_nb = d->map.nodes_nb;
    c->map.nodes_nb_alloc = d->map.nodes_nb_alloc;
    if (c->map.nodes_nb_alloc != 0) {
        c->map.nodes = g_new(Node, c->map.nodes_nb_alloc);
        memcpy(c->map.nodes, d->map.nodes, d->map.nodes_nb * sizeof(Node));
    }
    return c;
}
