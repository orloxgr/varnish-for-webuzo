/* SPDX-License-Identifier: GPL-3.0-or-later
 * Initial-source prepare integration under its separately registered policy.
 * No global capability, JavaScript rewrite, private-cache admission or Basic ESI.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
/* Runs on the original selected-parent frontend, after a genuine reuse miss
 * and before the original private prepare. No renderer/URL-derived identity. */
static int source_composition_prepare(VRT_CTX, struct continuation *d) {
    const struct public_declaration *p;
    char policy[65] = "";
    size_t i;
    if (!d || d->source_frame || d->public_inventory || d->failed || d->phase != D_FAILED) return 0;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(d->site,d->host,d->url);
    if (p && p->parent_enabled && p->public_source && p->source_retention && public_policy(p->javascript_policy))
        memcpy(policy,p->javascript_policy,65);
    pthread_mutex_unlock(&lock);
    if (!*policy || !delivery_inventory_native_begin(ctx,d,"initial-document",policy) ||
        !delivery_inventory_capture_selected(ctx,d,0) || !delivery_inventory_manifest_capture(ctx,d) ||
        d->inventory_manifest->authority_kind != INVENTORY_SOURCE_RECEIPT) return 0;
    for (i = 1; i < d->public_inventory->count; ++i) {
        struct inventory_fetch_result *result;
        if (delivery_inventory_manifest_boundary(d,i)) continue;
        result = delivery_inventory_fetch_child(ctx,d,i);
        /* Once acquisition has executed an occurrence it must never fall back
         * to ordinary ESI and fetch it again. Incomplete/foreign source refuses
         * before prepare/output; a complete current tree gets owned COPY below. */
        if (!result || !result->complete || !result->approved || !result->source) return -1;
    }
    return delivery_source_frame_freeze(ctx,d) ? 1 : -1;
}
/* Reproduce the actual native output/event order. Excluded ESI extents never
 * become output spans. Private units are the exact accepted terminal rows. */
static int source_composition_original_tree(VRT_CTX, struct continuation *d, size_t index) {
    const struct delivery_inventory_occurrence *o;
    const struct delivery_fragment *fragment = NULL;
    const struct delivery_copy_unit *unit;
    const struct delivery_public_view *view;
    size_t binding, extent = 0, event = 0;
    char sha256[65];
    if (!d->public_inventory || index >= d->public_inventory->count) return 0;
    o = &d->public_inventory->nodes[index];
    if (o->kind == INVENTORY_PRIVATE_BOUNDARY)
        for (fragment = d->fragments; fragment && strcmp(fragment->url,o->url); fragment = fragment->next) {}
    if (!delivery_copy_bind(ctx,d,index,fragment,&binding)) return 0;
    unit = &d->copy_state->program->units[binding]; view = d->copy_state->bindings[binding].view;
    if (!view) return delivery_selection_digest(unit->body,unit->length,sha256) &&
        delivery_copy_span(d,binding,0,unit->length,sha256);
    while (extent < view->extent_count || event < view->event_count) {
        if (event < view->event_count && (extent == view->extent_count ||
            view->events[event].vector_offset < view->extents[extent].vector_offset)) {
            size_t child = view->events[event++].occurrence;
            if (child >= d->public_inventory->count || d->public_inventory->nodes[child].parent != index ||
                !source_composition_original_tree(ctx,d,child)) return 0;
        } else {
            const struct delivery_view_extent *e = &view->extents[extent++];
            if (e->output && (!delivery_selection_digest(view->body+e->offset,e->length,sha256) ||
                !delivery_copy_span(d,binding,e->offset,e->length,sha256))) return 0;
        }
    }
    return 1;
}
/* This is the original-order fallback for an acquired source, including no JS
 * plan yet. It never schedules a second origin/ESI parse or shares the expanded
 * private document. A later plan must bind these same units and current frame. */
static int source_composition_seal(VRT_CTX, struct continuation *d) {
    const struct delivery_source_frame *frame = d ? d->source_frame : NULL;
    int current;
    char policy[65];
    if (!frame) return 0;
    if (d->copy_state) return delivery_copy_current(ctx,d) ? 1 : -1;
    pthread_mutex_lock(&lock);
    current = frame->phase == SOURCE_FRAME_CAPTURED && source_frame_registry_current_locked(d);
    memcpy(policy,frame->javascript_policy,65);
    pthread_mutex_unlock(&lock);
    if (!current || d->phase != D_DELIVERED || !delivery_copy_begin(ctx,d,policy) ||
        !source_composition_original_tree(ctx,d,0) || !delivery_copy_seal(d->copy_state->program)) return -1;
    if (d->script_projection_pending) {
        struct delivery_script_projection *pending = d->script_projection_pending;
        int bound = delivery_script_projection_try_bind(ctx,d,pending);
        if (!bound) delivery_script_projection_free(pending);
        d->script_projection_pending = NULL;
        VSLb(ctx->vsl,SLT_Debug,"uc-script projection=%s",bound ? "accepted" : "declined");
        if (!bound && d->script_source_complete) return -1;
    } else if (d->script_projection_present) VSLb(ctx->vsl,SLT_Debug,"uc-script projection=declined");
    return 1;
}
static int source_composition_finish(VRT_CTX, struct continuation *d, struct vmod_priv *vcl_priv) {
    const struct delivery_snapshot_vcl *module = vcl_priv ? vcl_priv->priv : NULL;
    int sealed = source_composition_seal(ctx,d), installed;
    if (sealed <= 0) return sealed;
    installed = delivery_copy_install_negotiated(ctx,d,module ? module->backend : NULL);
    return installed == 1 ? 1 : installed == -406 ? -406 : -1;
}
#else
static int source_composition_prepare(VRT_CTX, struct continuation *d) { (void)ctx; (void)d; return 0; }
static inline int source_composition_seal(VRT_CTX, struct continuation *d) { (void)ctx; (void)d; return 0; }
static int source_composition_finish(VRT_CTX, struct continuation *d, struct vmod_priv *p) { (void)ctx; (void)d; (void)p; return 0; }
#endif
