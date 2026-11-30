/* Appended to qemu/exec.c, which owns the dispatch layout. */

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
