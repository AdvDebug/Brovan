/* Appended to uc.c, after brovan_uc_api.inc.c.
 *
 * Frees an engine object that a processor inside its run may still reach: a removed memory region, its RAM block, a
 * replaced flat view with its dispatch tree, an unlinked hook list item. A run keeps such pointers across its hooks,
 * so the object waits for every run that was in progress when it was retired (the run sequences, brov_run_seq_ptr),
 * and goes at once when none was.
 *
 * Each client says whether the caller's own run counts. A region and a RAM block count it: load_helper keeps the
 * region across the read hooks and reads its permissions after them, and the store path keeps a TLB entry across the
 * write hooks. A view does not, because the change has already moved the caller's TLB and dispatch off it. A hook
 * item does not, because the sweep runs outside every hook walk.
 *
 * The writer unlinks or replaces the object before it retires it, a run's start is a full fence, and the retire
 * starts with one, so a run either misses the object or is counted inside.
 *
 * A free function only frees: it takes no lock, edits no engine list and calls no hook, because it runs at once in
 * the retiring context, which can hold the translation lock, or later in brov_retire_drain. The binding serializes
 * the drains under its map lock, because a hook item's free drops a plain reference count. Past
 * brov_config_t.retire_limit a retire ends the runs it waits for, and the next drain frees the objects. */

typedef struct brov_retired {
    struct brov_retired *next;
    brov_retire_fn fn;
    void *p;
    void *arg;
    size_t bytes;
    uint32_t waits;
    brov_run_seen wait[BROV_MAX_PROCESSORS];
} brov_retired;

/* The processors inside a run, with their run sequences. */
static uint32_t brov_runs_take(struct uc_struct *uc, brov_run_seen *seen, bool own_run)
{
    CPUState *self = !own_run && brov_running.uc == uc ? brov_running.cpu : NULL;
    uint32_t count = uc->brov_cpu_count;
    uint32_t n = 0;
    uint32_t i;

    smp_mb();
    for (i = 0; i < count; i++) {
        uint64_t seq;

        if (uc->brov_cpus[i] == self || brov_run_out(uc->brov_cpus[i])) {
            continue;
        }
        seq = atomic_read(&uc->brov_cpus[i]->brov_run.run_seq);
        if ((seq & 1) != 0) {
            seen[n].id = i;
            seen[n].seq = seq;
            n++;
        }
    }
    return n;
}

static bool brov_runs_passed(struct uc_struct *uc, const brov_run_seen *seen, uint32_t n)
{
    uint32_t i;

    for (i = 0; i < n; i++) {
        if (seen[i].id < uc->brov_cpu_count &&
            atomic_read(&uc->brov_cpus[seen[i].id]->brov_run.run_seq) == seen[i].seq &&
            !brov_run_out(uc->brov_cpus[seen[i].id])) {
            return false;
        }
    }
    return true;
}

/* A pending block flush (brov_tb_flush_deferred) frees every block, so it waits for the runs in progress at its first
 * try, which that try ends, and a run that starts meanwhile stops at its start (brov_run_begin). Never waits. *pending
 * is 1 while the flush waits. Outside every run of this engine, and the binding serializes the calls, as it does the
 * drains. */
UNICORN_EXPORT
uc_err brov_flush_try(uc_engine *uc, int *pending)
{
    uint32_t i;

    if (!uc || !pending || brov_running.uc == uc) {
        return UC_ERR_ARG;
    }
    *pending = 0;
    if (atomic_read(&uc->brov_flush_pending) == 0) {
        return UC_ERR_OK;
    }
    if (!uc->brov_flush_taken) {
        uc->brov_flush_waits = brov_runs_take(uc, uc->brov_flush_wait, true);
        uc->brov_flush_taken = true;
        for (i = 0; i < uc->brov_flush_waits; i++) {
            brov_processor_stop(uc, uc->brov_flush_wait[i].id, uc->brov_flush_wait[i].seq);
        }
    }
    if (!brov_runs_passed(uc, uc->brov_flush_wait, uc->brov_flush_waits)) {
        *pending = 1;
        return UC_ERR_OK;
    }
    uc->tb_flush(uc);
    uc->brov_flush_taken = false;
    atomic_rcu_set(&uc->brov_flush_pending, 0);
    return UC_ERR_OK;
}

/* A block flush asked for outside every run of this engine. brov_flush_try completes it like one a run asked for. */
UNICORN_EXPORT
uc_err brov_flush_request(uc_engine *uc)
{
    if (!uc || brov_running.uc == uc) {
        return UC_ERR_ARG;
    }
    atomic_set(&uc->brov_flush_pending, 1);
    return UC_ERR_OK;
}

static void brov_retire_list_lock(struct uc_struct *uc)
{
    while (atomic_xchg(&uc->brov_retire_lock, 1) != 0) {
        while (atomic_read(&uc->brov_retire_lock) != 0) {
            brov_cpu_relax();
        }
    }
}

static void brov_retire_list_unlock(struct uc_struct *uc)
{
    smp_mb();
    atomic_set(&uc->brov_retire_lock, 0);
}

void brov_retire(struct uc_struct *uc, brov_retire_fn fn, void *p, void *arg, size_t bytes, bool own_run)
{
    brov_run_seen wait[BROV_MAX_PROCESSORS];
    uint32_t waits = brov_runs_take(uc, wait, own_run);
    int64_t waiting;
    uint32_t i;
    brov_retired *e;

    if (waits == 0) {
        fn(p, arg);
        atomic_inc(&uc->brov_retire_counts.freed_at_once);
        return;
    }

    e = g_malloc(offsetof(brov_retired, wait) + waits * sizeof(brov_run_seen));
    e->fn = fn;
    e->p = p;
    e->arg = arg;
    e->bytes = bytes;
    e->waits = waits;
    memcpy(e->wait, wait, waits * sizeof(brov_run_seen));

    brov_retire_list_lock(uc);
    e->next = uc->brov_retired;
    uc->brov_retired = e;
    waiting = uc->brov_retire_counts.bytes + (int64_t)bytes;
    atomic_set(&uc->brov_retire_counts.entries, uc->brov_retire_counts.entries + 1);
    atomic_set(&uc->brov_retire_counts.bytes, waiting);
    uc->brov_retire_counts.deferred++;
    brov_retire_list_unlock(uc);

    if (g_brov.retire_limit != 0 && (uint64_t)waiting > g_brov.retire_limit) {
        for (i = 0; i < waits; i++) {
            brov_processor_stop(uc, wait[i].id, wait[i].seq);
        }
        atomic_inc(&uc->brov_retire_counts.over_limit);
    }
}

static void brov_retire_free(struct uc_struct *uc, bool all)
{
    brov_retired *e, *next, *keep = NULL, *done = NULL;
    int64_t entries = 0, bytes = 0;

    brov_retire_list_lock(uc);
    e = uc->brov_retired;
    uc->brov_retired = NULL;
    brov_retire_list_unlock(uc);

    for (; e != NULL; e = next) {
        next = e->next;
        if (all || brov_runs_passed(uc, e->wait, e->waits)) {
            e->next = done;
            done = e;
            entries++;
            bytes += (int64_t)e->bytes;
        } else {
            e->next = keep;
            keep = e;
        }
    }

    brov_retire_list_lock(uc);
    while (keep != NULL) {
        next = keep->next;
        keep->next = uc->brov_retired;
        uc->brov_retired = keep;
        keep = next;
    }
    atomic_set(&uc->brov_retire_counts.entries, uc->brov_retire_counts.entries - entries);
    atomic_set(&uc->brov_retire_counts.bytes, uc->brov_retire_counts.bytes - bytes);
    uc->brov_retire_counts.freed_later += (uint64_t)entries;
    brov_retire_list_unlock(uc);

    for (e = done; e != NULL; e = next) {
        next = e->next;
        e->fn(e->p, e->arg);
        g_free(e);
    }
}

/* The caller serializes the drains. */
UNICORN_EXPORT
uc_err brov_retire_drain(uc_engine *uc)
{
    if (!uc) {
        return UC_ERR_ARG;
    }
    if (atomic_read(&uc->brov_retire_counts.entries) != 0) {
        brov_retire_free(uc, false);
    }
    return UC_ERR_OK;
}

/* Valid until uc_close. */
UNICORN_EXPORT
uc_err brov_retire_state_ptr(uc_engine *uc, brov_retire_state **ptr)
{
    if (!uc || !ptr) {
        return UC_ERR_ARG;
    }
    *ptr = &uc->brov_retire_counts;
    return UC_ERR_OK;
}

static void brov_free_list_item(void *p, void *arg)
{
    struct list_item *item = p;
    struct list *list = arg;

    if (list->delete_fn) {
        list->delete_fn(item->data);
    }
    free(item);
}

/* list_append and list_insert for a hook list that other processors walk inside their runs: the item is whole before a
 * release store links it. */
void *brov_list_append(struct list *list, void *data)
{
    struct list_item *item = malloc(sizeof(struct list_item));

    if (item == NULL) {
        return NULL;
    }
    item->next = NULL;
    item->data = data;
    if (list->head == NULL) {
        atomic_rcu_set(&list->head, item);
    } else {
        atomic_rcu_set(&list->tail->next, item);
    }
    list->tail = item;
    return item;
}

void *brov_list_insert(struct list *list, void *data)
{
    struct list_item *item = malloc(sizeof(struct list_item));

    if (item == NULL) {
        return NULL;
    }
    item->data = data;
    item->next = list->head;
    if (list->tail == NULL) {
        list->tail = item;
    }
    atomic_rcu_set(&list->head, item);
    return item;
}

/* list_remove for a hook list that other processors walk inside their runs: a walker on the removed item still
 * reaches the rest of the list, and the item and its reference on the hook go when those runs have ended. */
bool brov_list_retire(struct uc_struct *uc, struct list *list, void *data)
{
    struct list_item *cur, *prev = NULL;

    for (cur = list->head; cur != NULL; prev = cur, cur = cur->next) {
        if (cur->data == data) {
            if (prev == NULL) {
                atomic_set(&list->head, cur->next);
            } else {
                atomic_set(&prev->next, cur->next);
            }
            if (list->tail == cur) {
                list->tail = prev;
            }
            brov_retire(uc, brov_free_list_item, cur, list, sizeof(*cur), false);
            return true;
        }
    }
    return false;
}

/* uc_close runs with no processor inside a run. */
void brov_retire_close(struct uc_struct *uc)
{
    brov_retire_free(uc, true);
}
