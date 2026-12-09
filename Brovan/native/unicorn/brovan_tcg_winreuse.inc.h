/* Included into tcg/tcg.c before reachable_code_pass, and run after it (tcg_gen_code).
 *
 * Direct window accesses whose addresses differ by a constant share one window check. Each i64 temp and global holds
 * a root and a constant offset. A call that may write globals gives every global a new root, and the end of a basic
 * block gives every global and local temp one. Accesses on one root within half a window guard of each other form a
 * group. The first one checks its address and makes the window pointer of the group's lowest address, and the others
 * reuse that pointer with their own immediate. The window check holds no state, so a reused access is right whenever
 * its address is the keeping address plus the constant. Offsets wrap, so a member is refused beyond half a guard
 * before any other arithmetic. */

#if BROV_HOST_HAS_DIRECT_EMITTER && defined(TARGET_I386)

#define BROV_WR_OPEN 4
#define BROV_WR_GROUPS 32
#define BROV_WR_MEMBERS 256
#define BROV_WR_REACH ((int64_t)(BROVMEM_WINDOW_GUARD / 2))
#define BROV_WR_CONST 1u
#define BROV_WR_LOOKAHEAD 32

typedef struct {
    uint32_t root;
    uint64_t off;
} brov_wr_val;

typedef struct {
    TCGOp *op;
    TCGOp *addr_add;
    int64_t delta;
    int32_t disp;
    uint16_t group;
    uint8_t size;
} brov_wr_member;

typedef struct {
    uint32_t root;
    uint64_t anchor;
    int64_t low;
    int64_t high;
    uint32_t epoch;
    uint32_t first;
    uint32_t last;
    uint32_t count;
    bool open;
} brov_wr_group;

typedef struct {
    TCGTemp *temp;
    uint32_t busy_until;
} brov_wr_ptr;

static bool brov_wr_scalar(TCGOpcode opc, bool *is_ld)
{
    switch (opc) {
    case INDEX_op_qemu_ld_i32:
    case INDEX_op_qemu_ld_i64:
        *is_ld = true;
        return true;
    case INDEX_op_qemu_st_i32:
    case INDEX_op_qemu_st_i64:
        *is_ld = false;
        return true;
    default:
        return false;
    }
}

/* The immediate of a reusing access: an unsigned scaled offset or an unscaled one below 256 (brov_wr_out_access). */
static bool brov_wr_encodable(int64_t imm, unsigned size)
{
    return imm >= 0 && ((imm % size == 0 && imm / size <= 0xfff) || imm < 256);
}

static bool brov_wr_fold_address(const TCGContext *s, const TCGOp *load, const TCGOp *add)
{
    TCGArg addr = load->args[1], base = add->args[1];
    const TCGTemp *addr_temp = arg_temp(addr);
    const TCGOp *op = load;
    bool addr_dead = false, base_live = false;
    int n, i;

    if (add->args[0] != addr || addr == base || addr_temp->temp_global || addr_temp->temp_local ||
        load->args[0] == addr || load->args[0] == base) {
        return false;
    }
    for (n = 0; n < BROV_WR_LOOKAHEAD; n++) {
        const TCGOpDef *def;

        op = QTAILQ_NEXT(op, link);
        if (op == NULL) {
            return base_live;
        }
        if (op->opc == INDEX_op_call) {
            return false;
        }
        def = &s->tcg_op_defs[op->opc];
        for (i = def->nb_oargs; i < def->nb_oargs + def->nb_iargs; i++) {
            if (!addr_dead && op->args[i] == addr) {
                return false;
            }
            if (op->args[i] == base) {
                base_live = true;
            }
        }
        if (def->flags & TCG_OPF_BB_END) {
            return base_live;
        }
        for (i = 0; i < def->nb_oargs; i++) {
            if (!base_live && op->args[i] == base) {
                return false;
            }
            if (op->args[i] == addr) {
                addr_dead = true;
            }
        }
        if (addr_dead && base_live) {
            return true;
        }
    }
    return false;
}

static void brov_wr_rewrite(const brov_wr_group *g, uint16_t id, brov_wr_member *members, uint32_t nmembers,
                            TCGTemp *ptr)
{
    TCGArg data, addr, oi;
    bool kept = false, is_ld;
    uint32_t i;

    for (i = 0; i < nmembers; i++) {
        brov_wr_member *m = &members[i];
        TCGOp *op = m->op;
        int64_t imm = m->delta - g->low;

        if (m->group != id) {
            continue;
        }
        brov_wr_scalar(op->opc, &is_ld);
        data = op->args[0];
        addr = op->args[1];
        oi = op->args[2];
        if (!kept) {
            if (is_ld) {
                op->opc = op->opc == INDEX_op_qemu_ld_i64 ? INDEX_op_qemu_ld_keep_i64 : INDEX_op_qemu_ld_keep_i32;
                op->args[0] = data;
                op->args[1] = temp_arg(ptr);
                op->args[2] = addr;
            } else {
                op->opc = op->opc == INDEX_op_qemu_st_i64 ? INDEX_op_qemu_st_keep_i64 : INDEX_op_qemu_st_keep_i32;
                op->args[0] = temp_arg(ptr);
                op->args[1] = data;
                op->args[2] = addr;
            }
            op->args[3] = oi;
            op->args[4] = (TCGArg)(g->low - m->delta);
            kept = true;
            continue;
        }
        if (!brov_wr_encodable(imm, m->size) || imm + m->size > BROV_WR_REACH) {
            continue;
        }
        if (is_ld) {
            bool wide = op->opc == INDEX_op_qemu_ld_i64;

            if (m->addr_add != NULL) {
                op->opc = wide ? INDEX_op_qemu_ld_reuse_disp_i64 : INDEX_op_qemu_ld_reuse_disp_i32;
                op->args[1] = m->addr_add->args[1];
                op->args[5] = (TCGArg)m->disp;
            } else {
                op->opc = wide ? INDEX_op_qemu_ld_reuse_i64 : INDEX_op_qemu_ld_reuse_i32;
            }
        } else {
            op->opc = op->opc == INDEX_op_qemu_st_i64 ? INDEX_op_qemu_st_reuse_i64 : INDEX_op_qemu_st_reuse_i32;
        }
        op->args[2] = temp_arg(ptr);
        op->args[3] = oi;
        op->args[4] = (TCGArg)imm;
    }
}

/* Members after the first that the rewrite would reuse. */
static uint32_t brov_wr_reusable(const brov_wr_group *g, uint16_t id, const brov_wr_member *members,
                                 uint32_t nmembers)
{
    uint32_t i, n = 0;
    bool first = true;

    for (i = 0; i < nmembers; i++) {
        int64_t imm = members[i].delta - g->low;

        if (members[i].group != id) {
            continue;
        }
        if (first) {
            first = false;
            continue;
        }
        if (brov_wr_encodable(imm, members[i].size) && imm + members[i].size <= BROV_WR_REACH) {
            n++;
        }
    }
    return n;
}

static void brov_wr_new_root(brov_wr_val *v, uint32_t *next)
{
    v->root = (*next)++;
    v->off = 0;
}

static void brov_wr_reset_block(TCGContext *s, brov_wr_val *vals, uint32_t *next)
{
    int i;

    for (i = 0; i < s->nb_temps; i++) {
        if (s->temps[i].temp_global || s->temps[i].temp_local) {
            brov_wr_new_root(&vals[i], next);
        }
    }
}

static void brov_wr_walk(TCGContext *s)
{
    brov_wr_val *vals;
    brov_wr_group *groups;
    brov_wr_member *members;
    brov_wr_ptr pool[BROV_WR_OPEN];
    uint32_t next = BROV_WR_CONST + 1, ngroups = 0, nmembers = 0, npool = 0, epoch = 0, tick = 0, i, j;
    uint32_t kept = 0, reused = 0, refused = 0;
    int nb_temps = s->nb_temps;
    const bool fold_addr = !brov_switch_set(BROV_SWITCH_NO_REUSE_ADDR_FOLD) &&
                           !brov_switch_set(BROV_SWITCH_NO_COLD_PROBE) &&
                           !brov_switch_set(BROV_SWITCH_DIRECT_MEM_CHECK);
    TCGOp *addr_add = NULL;
    int32_t addr_disp = 0;
    TCGOp *op;

    vals = tcg_malloc(s, sizeof(*vals) * nb_temps);
    groups = tcg_malloc(s, sizeof(*groups) * BROV_WR_GROUPS);
    members = tcg_malloc(s, sizeof(*members) * BROV_WR_MEMBERS);
    for (i = 0; i < (uint32_t)nb_temps; i++) {
        brov_wr_new_root(&vals[i], &next);
    }

    QTAILQ_FOREACH(op, &s->ops, link) {
        TCGOpcode opc = op->opc;
        const TCGOpDef *def = &s->tcg_op_defs[opc];
        int nb_oargs = def->nb_oargs;
        int nb_iargs = def->nb_iargs;
        TCGOp *prev_add;
        bool is_ld;
        int k;

        tick++;
        if (opc == INDEX_op_insn_start) {
            continue;
        }
        prev_add = addr_add;
        addr_add = NULL;
        if (opc == INDEX_op_call) {
            int flags;

            nb_oargs = TCGOP_CALLO(op);
            nb_iargs = TCGOP_CALLI(op);
            flags = (int)op->args[nb_oargs + nb_iargs + 1];
            for (k = 0; k < nb_oargs; k++) {
                brov_wr_new_root(&vals[temp_idx(s, arg_temp(op->args[k]))], &next);
            }
            if (!(flags & (TCG_CALL_NO_WRITE_GLOBALS | TCG_CALL_NO_READ_GLOBALS))) {
                for (k = 0; k < s->nb_globals; k++) {
                    brov_wr_new_root(&vals[k], &next);
                }
            }
            continue;
        }

        if (brov_wr_scalar(opc, &is_ld)) {
            TCGTemp *addr = arg_temp(op->args[1]);
            MemOp memop = get_memop(op->args[2]);
            brov_wr_val v = vals[temp_idx(s, addr)];
            unsigned size = 1u << (memop & MO_SIZE);
            brov_wr_group *g = NULL;
            int64_t delta = 0;

            if (is_ld) {
                brov_wr_new_root(&vals[temp_idx(s, arg_temp(op->args[0]))], &next);
            }
            if (addr->base_type != TCG_TYPE_I64 || (memop & MO_BSWAP) != 0 || get_alignment_bits(memop) > 0) {
                continue;
            }
            if (nmembers == BROV_WR_MEMBERS) {
                refused++;
                continue;
            }
            for (j = 0; j < ngroups; j++) {
                brov_wr_group *c = &groups[j];
                int64_t d, low, high;

                if (!c->open || c->epoch != epoch || c->root != v.root) {
                    continue;
                }
                d = (int64_t)(v.off - c->anchor);
                if (d < -BROV_WR_REACH || d > BROV_WR_REACH) {
                    continue;
                }
                low = d < c->low ? d : c->low;
                high = d + (int64_t)size > c->high ? d + (int64_t)size : c->high;
                if (high - low <= BROV_WR_REACH) {
                    g = c;
                    g->low = low;
                    g->high = high;
                    delta = d;
                    break;
                }
            }
            if (g == NULL) {
                uint32_t open = 0, oldest = UINT32_MAX;

                for (j = 0; j < ngroups; j++) {
                    if (groups[j].open && groups[j].epoch == epoch) {
                        open++;
                        if (oldest == UINT32_MAX || groups[j].last < groups[oldest].last) {
                            oldest = j;
                        }
                    }
                }
                if (open >= BROV_WR_OPEN && oldest != UINT32_MAX) {
                    groups[oldest].open = false;
                }
                if (ngroups == BROV_WR_GROUPS) {
                    refused++;
                    continue;
                }
                g = &groups[ngroups++];
                g->root = v.root;
                g->anchor = v.off;
                g->low = 0;
                g->high = (int64_t)size;
                g->epoch = epoch;
                g->first = tick;
                g->count = 0;
                g->open = true;
            }
            members[nmembers].op = op;
            members[nmembers].addr_add = NULL;
            if (g->count != 0 && is_ld && prev_add != NULL && brov_wr_fold_address(s, op, prev_add)) {
                members[nmembers].addr_add = prev_add;
                members[nmembers].disp = addr_disp;
            }
            members[nmembers].delta = delta;
            members[nmembers].group = (uint16_t)(g - groups);
            members[nmembers].size = (uint8_t)size;
            nmembers++;
            g->count++;
            g->last = tick;
            continue;
        }

        switch (opc) {
        case INDEX_op_movi_i64:
            vals[temp_idx(s, arg_temp(op->args[0]))].root = BROV_WR_CONST;
            vals[temp_idx(s, arg_temp(op->args[0]))].off = (uint64_t)op->args[1];
            break;
        case INDEX_op_mov_i64:
            vals[temp_idx(s, arg_temp(op->args[0]))] = vals[temp_idx(s, arg_temp(op->args[1]))];
            break;
        case INDEX_op_add_i64:
        case INDEX_op_sub_i64: {
            brov_wr_val a = vals[temp_idx(s, arg_temp(op->args[1]))];
            brov_wr_val b = vals[temp_idx(s, arg_temp(op->args[2]))];
            brov_wr_val *out = &vals[temp_idx(s, arg_temp(op->args[0]))];

            if (b.root == BROV_WR_CONST) {
                uint64_t off = opc == INDEX_op_add_i64 ? b.off : 0 - b.off;

                out->root = a.root;
                out->off = a.off + off;
                if (fold_addr && off != 0 && (int64_t)off >= -4095 && (int64_t)off <= 4095) {
                    addr_add = op;
                    addr_disp = (int32_t)off;
                }
            } else if (a.root == BROV_WR_CONST && opc == INDEX_op_add_i64) {
                out->root = b.root;
                out->off = a.off + b.off;
            } else {
                brov_wr_new_root(out, &next);
            }
            break;
        }
        default:
            for (k = 0; k < nb_oargs; k++) {
                brov_wr_new_root(&vals[temp_idx(s, arg_temp(op->args[k]))], &next);
            }
            break;
        }
        if (def->flags & TCG_OPF_BB_END) {
            brov_wr_reset_block(s, vals, &next);
            epoch++;
        }
    }

    /* Groups are in the order of their first access, and at most BROV_WR_OPEN of them are live at once, so a pool of
     * that many pointer temps serves them by live range. */
    for (i = 0; i < ngroups; i++) {
        brov_wr_group *g = &groups[i];
        uint32_t n = g->count >= 2 ? brov_wr_reusable(g, (uint16_t)i, members, nmembers) : 0;
        brov_wr_ptr *slot = NULL;

        if (n == 0) {
            continue;
        }
        for (j = 0; j < npool; j++) {
            if (pool[j].busy_until < g->first) {
                slot = &pool[j];
                break;
            }
        }
        if (slot == NULL && npool < BROV_WR_OPEN && s->nb_temps < TCG_MAX_TEMPS - 1) {
            slot = &pool[npool++];
            slot->temp = tcg_temp_alloc(s);
            slot->temp->base_type = TCG_TYPE_I64;
            slot->temp->type = TCG_TYPE_I64;
            slot->temp->temp_allocated = 1;
        }
        if (slot == NULL) {
            refused += g->count;
            continue;
        }
        slot->busy_until = g->last;
        brov_wr_rewrite(g, (uint16_t)i, members, nmembers, slot->temp);
        kept++;
        reused += n;
        refused += g->count - 1 - n;
    }
    brov_window_note_reuse(kept, reused, refused);
}

#endif

static void brov_winreuse_pass(TCGContext *s)
{
#if BROV_HOST_HAS_DIRECT_EMITTER && defined(TARGET_I386)
    if (TCG_TARGET_HAS_brov_winreuse && s->brov_win_mask != 0 && !tcg_uc_has_hookmem(s) && !s->uc->brov_parallel &&
        !brov_switch_set(BROV_SWITCH_NO_WIN_REUSE)) {
        brov_wr_walk(s);
    }
#else
    (void)s;
#endif
}
