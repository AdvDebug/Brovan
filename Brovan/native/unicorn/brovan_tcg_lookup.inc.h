/* Inline probe of the same block lookup table the helper uses. A hit branches
 * to the block with no call, a miss falls through to the helper.
 *
 * gen_helper_lookup_tb_ptr is TCG_CALL_NO_WG, so tcg_reg_alloc_call syncs every
 * dirty guest register to env before the branch. That runs on every return and
 * every indirect call and costs more than the lookup.
 *
 * The probe compares the flags of the block being translated, and the helper
 * fills an entry with the flags that were live when it ran. Differing flags
 * give differing keys, so the probe misses rather than taking a block
 * translated under other flags.
 *
 * TCG_TARGET_HAS_brov_inlinejmp marks a host where dropping the call is worth
 * the probe. TCG_TARGET_HAS_brov_jmpstub marks a host with the probe in one
 * shared stub. A backend that answers neither keeps the helper.
 *
 * A block that ends in an indirect jump still runs under the flags it was
 * translated for, because every instruction that changes them ends its block.
 *
 * BROVAN_NO_JMP_INLINE=1 is the kill switch. */
#ifndef TCG_TARGET_HAS_brov_inlinejmp
#define TCG_TARGET_HAS_brov_inlinejmp 0
#endif
#ifndef BROVAN_TCG_LOOKUP_INC_H
#define BROVAN_TCG_LOOKUP_INC_H

static void brov_gen_lookup_inline(DisasContext *s)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;
    struct uc_struct *uc = s->uc;
    TCGv_i64 pc, tmp, want;
    TCGv_ptr ent, target;
    TCGLabel *miss, *way1;
    uint32_t cf_mask;
    unsigned id;

    if (TCG_TARGET_HAS_brov_jmpstub && tcg_ctx->brov_lookup_stub) {
        TCGv_ptr target = tcg_temp_new_ptr(tcg_ctx);

        tcg_gen_op2(tcg_ctx, INDEX_op_lookup_tb_stub, tcgv_ptr_arg(tcg_ctx, target),
                    s->base.tb->flags);
        tcg_gen_op1i(tcg_ctx, INDEX_op_goto_ptr, tcgv_ptr_arg(tcg_ctx, target));
        tcg_temp_free_ptr(tcg_ctx, target);
        return;
    }

    if (!TCG_TARGET_HAS_brov_inlinejmp || brov_switch_set(BROV_SWITCH_NO_JMP_INLINE)) {
        tcg_gen_lookup_and_goto_ptr(tcg_ctx);
        return;
    }

    if (!brov_jmp_enabled(uc)) {
        tcg_gen_lookup_and_goto_ptr(tcg_ctx);
        return;
    }

    cf_mask = curr_cflags(uc) & ~CF_CLUSTER_MASK;
    cf_mask |= ((uint32_t)uc->cpu->cluster_index) << CF_CLUSTER_SHIFT;
    id = brov_flagkey(uc, s->base.tb->flags, cf_mask);
    if (id == 0) {
        tcg_gen_lookup_and_goto_ptr(tcg_ctx);
        return;
    }

    miss = gen_new_label(tcg_ctx);
    way1 = gen_new_label(tcg_ctx);
    /* brcond is TCG_OPF_BB_END, so an ordinary temp is dead after a branch. Only the key and the
     * entry address cross one. */
    want = tcg_temp_local_new_i64(tcg_ctx);
    ent = tcg_temp_local_new_ptr(tcg_ctx);
    pc = tcg_temp_new_i64(tcg_ctx);
    tmp = tcg_temp_new_i64(tcg_ctx);
    target = tcg_temp_new_ptr(tcg_ctx);

    /* A non-flat code segment means eip is not the guest pc. */
    tcg_gen_ld_i64(tcg_ctx, tmp, tcg_ctx->cpu_env,
                   offsetof(CPUX86State, segs[R_CS].base));
    tcg_gen_brcondi_i64(tcg_ctx, TCG_COND_NE, tmp, 0, miss);

    tcg_gen_ld_i64(tcg_ctx, pc, tcg_ctx->cpu_env, offsetof(CPUX86State, eip));

    tcg_gen_shri_i64(tcg_ctx, tmp, pc, BROV_JMP_HASH_SHIFT);
    tcg_gen_xor_i64(tcg_ctx, tmp, tmp, pc);
    tcg_gen_andi_i64(tcg_ctx, tmp, tmp, BROV_JMP_SET_MASK);
    tcg_gen_shli_i64(tcg_ctx, tmp, tmp, BROV_JMP_SET_SHIFT);
    tcg_gen_addi_i64(tcg_ctx, tmp, tmp, BROV_TAIL_ENV_OFF + (intptr_t)offsetof(brov_proc_tail, jmp));
    tcg_gen_trunc_i64_ptr(tcg_ctx, ent, tmp);
    tcg_gen_add_ptr(tcg_ctx, ent, ent, tcg_ctx->cpu_env);
    tcg_gen_ori_i64(tcg_ctx, want, pc, (uint64_t)id << BROV_JMP_ID_SHIFT);

    tcg_gen_ld_i64(tcg_ctx, tmp, ent, offsetof(brov_jmp_entry, key));
    tcg_gen_brcond_i64(tcg_ctx, TCG_COND_NE, tmp, want, way1);
    tcg_gen_ld_ptr(tcg_ctx, target, ent, offsetof(brov_jmp_entry, tc_ptr));
    tcg_gen_op1i(tcg_ctx, INDEX_op_goto_ptr, tcgv_ptr_arg(tcg_ctx, target));

    gen_set_label(tcg_ctx, way1);
    tcg_gen_ld_i64(tcg_ctx, tmp, ent, sizeof(brov_jmp_entry) + offsetof(brov_jmp_entry, key));
    tcg_gen_brcond_i64(tcg_ctx, TCG_COND_NE, tmp, want, miss);
    tcg_gen_ld_ptr(tcg_ctx, target, ent, sizeof(brov_jmp_entry) + offsetof(brov_jmp_entry, tc_ptr));
    tcg_gen_op1i(tcg_ctx, INDEX_op_goto_ptr, tcgv_ptr_arg(tcg_ctx, target));

    gen_set_label(tcg_ctx, miss);
    tcg_temp_free_ptr(tcg_ctx, target);
    tcg_temp_free_i64(tcg_ctx, tmp);
    tcg_temp_free_i64(tcg_ctx, pc);
    tcg_temp_free_ptr(tcg_ctx, ent);
    tcg_temp_free_i64(tcg_ctx, want);

    tcg_gen_lookup_and_goto_ptr(tcg_ctx);
}

#endif
