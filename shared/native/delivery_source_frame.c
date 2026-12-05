/* SPDX-License-Identifier: GPL-3.0-or-later
 * Immutable source-analysis lease on the original authenticated prepare.
 * No public VCC entry or global capability. This is not a private reuse grant.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
enum source_frame_phase { SOURCE_FRAME_FROZEN, SOURCE_FRAME_ACTIVE, SOURCE_FRAME_CAPTURED, SOURCE_FRAME_REVOKED };
struct delivery_source_frame_unit {
    size_t occurrence, parent, ordinal;
    unsigned private_unit;
    char unit_ref[65], occurrence_ref[65], boundary_lease[65];
    char generation[65], descriptor[65];
    uint64_t row_occurrences;
    char *url, *application_scope;
    struct delivery_public_view *view;
};
struct delivery_source_frame {
    char id[65], context[65], manifest[65];
    char execution_id[65], challenge[65];
    char *site, *host, *url, *application_scope, *entry_mode, *javascript_policy;
    char delivery_id[32];
    struct delivery_source_frame_unit *units;
    size_t count;
    double deadline;
    enum source_frame_phase phase;
    const struct task *backend_task; /* actor-lock protected; never in a reply copy */
    const struct mutation_execution *execution;
};
static void delivery_source_frame_free(struct delivery_source_frame *f) {
    size_t i;
    if (!f) return;
    if (f->units) for (i = 0; i < f->count; ++i) {
        free(f->units[i].url); free(f->units[i].application_scope);
        delivery_public_view_free(f->units[i].view);
    }
    free(f->units); free(f->site); free(f->host); free(f->url); free(f->application_scope);
    free(f->entry_mode); free(f->javascript_policy); free(f);
}
static void source_frame_reference(const struct delivery_source_frame *f, size_t index,
    const char *purpose, char result[65]) {
    struct VSHA256Context hash; char number[32]; int n;
    VSHA256_Init(&hash); reuse_hash_lp(&hash,purpose,strlen(purpose));
    reuse_hash_lp(&hash,f->id,64); reuse_hash_lp(&hash,f->context,64);
    n = snprintf(number,sizeof(number),"%zu",index); reuse_hash_lp(&hash,number,(size_t)n);
    inventory_native_hex(&hash,result);
}
/* Called only on the owning frontend after canonical acquisition. Current
 * native selection checks cannot be delegated to a control request's worker. */
static inline int delivery_source_frame_freeze(VRT_CTX, struct continuation *d) {
    struct delivery_source_frame *f;
    size_t i; char current[65];
    /* The real selected-parent constructor is provisionally D_FAILED until
     * acquisition/reuse lookup completes and queues its first prepare. This
     * is distinct from d->failed; never freeze an already executing prepare. */
    if (!d || d->source_frame || d->failed || d->phase != D_FAILED || d->sent || d->complete ||
        ctx->method != VCL_MET_DELIVER || ctx->req->esi_level || d->parent != ctx->req->objcore ||
        d->restart != ctx->req->restarts || !d->association.owner || d->association.owner->delivery != d ||
        !d->manifest || !d->public_inventory || !d->inventory_manifest ||
        strcmp(d->public_inventory->entry_mode,"initial-document") ||
        !public_policy(d->public_inventory->javascript_policy) ||
        strcmp(d->public_inventory->javascript_policy,d->inventory_manifest->javascript_policy) ||
        !delivery_inventory_manifest_context(ctx,d,current) || !(f = calloc(1,sizeof(*f)))) return 0;
    f->count = d->public_inventory->count; f->deadline = d->inventory_manifest->deadline;
    memcpy(f->context,current,65); memcpy(f->delivery_id,d->request_id,sizeof(f->delivery_id));
    if (!reuse_random_id(f->id) || !delivery_selection_digest((const unsigned char *)d->manifest,strlen(d->manifest),f->manifest) ||
        !(f->site = strdup(d->site)) || !(f->host = strdup(d->host)) || !(f->url = strdup(d->url)) ||
        !(f->application_scope = strdup(d->inventory_manifest->scope)) ||
        !(f->entry_mode = strdup(d->public_inventory->entry_mode)) ||
        !(f->javascript_policy = strdup(d->public_inventory->javascript_policy)) ||
        f->count > SIZE_MAX/sizeof(*f->units) || !(f->units = calloc(f->count,sizeof(*f->units)))) goto fail;
    for (i = 0; i < f->count; ++i) {
        const struct delivery_inventory_occurrence *o = &d->public_inventory->nodes[i];
        struct delivery_source_frame_unit *u = &f->units[i];
        u->occurrence = i; u->parent = o->parent; u->ordinal = o->ordinal;
        source_frame_reference(f,i,"uc-source-unit-v1",u->unit_ref);
        source_frame_reference(f,i,"uc-source-occurrence-v1",u->occurrence_ref);
        if (!(u->url = strdup(o->url))) goto fail;
        if (o->kind == INVENTORY_PRIVATE_BOUNDARY) {
            const struct inventory_boundary_descriptor *descriptor;
            struct VSHA256Context hash; char number[32]; int n;
            u->private_unit = 1;
            if (!(u->application_scope = strdup(f->application_scope))) goto fail;
            source_frame_reference(f,i,"uc-terminal-boundary-lease-v1",u->boundary_lease);
            for (descriptor = d->inventory_manifest->boundaries; descriptor && strcmp(descriptor->url,o->url); descriptor = descriptor->next) {}
            if (!descriptor) goto fail;
            memcpy(u->descriptor,descriptor->descriptor,65); u->row_occurrences = descriptor->occurrences;
            /* Same preissued generation as the existing accepted-row COPY
             * binding. Actual private body hashes remain separate and local. */
            VSHA256_Init(&hash);
            reuse_hash_lp(&hash,"uc-private-copy-generation-internal-v1",sizeof("uc-private-copy-generation-internal-v1")-1);
            reuse_hash_lp(&hash,d->request_id,strlen(d->request_id)); reuse_hash_lp(&hash,o->boundary,64);
            n = snprintf(number,sizeof(number),"%zu",i); reuse_hash_lp(&hash,number,(size_t)n);
            inventory_native_hex(&hash,u->generation);
        } else {
            const struct inventory_native_pin *pin = o->source ? o->source->pin : NULL;
            if (!pin || !(u->application_scope = strdup(pin->scope)) ||
                !delivery_inventory_public_view(d->public_inventory,i,&u->view)) goto fail;
            memcpy(u->generation,u->view->generation,65);
            if (!i && d->inventory_manifest->source_manifest &&
                strcmp(u->view->body_sha256,d->inventory_manifest->source_manifest->source_generation)) goto fail;
            if (o->source->deadline < f->deadline) f->deadline = o->source->deadline;
        }
    }
    if (!delivery_inventory_manifest_context(ctx,d,current) || strcmp(current,f->context)) goto fail;
    d->source_frame = f; return 1;
fail:
    delivery_source_frame_free(f); return 0;
}
/* Same actor lock as task/continuation association. No lookup/HSH from here. */
static int source_frame_registry_current_locked(const struct continuation *d) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    size_t i; char manifest[65];
    if (!f || f->phase == SOURCE_FRAME_REVOKED || d->failed || f->deadline <= VTIM_real() ||
        !inventory_manifest_current_locked(d) || strcmp(f->delivery_id,d->request_id) ||
        strcmp(f->javascript_policy,d->inventory_manifest->javascript_policy) ||
        strcmp(f->site,d->site) || strcmp(f->host,d->host) || strcmp(f->url,d->url) ||
        f->count != d->public_inventory->count) return 0;
    if (!d->manifest || !delivery_selection_digest((const unsigned char *)d->manifest,strlen(d->manifest),manifest) ||
        strcmp(manifest,f->manifest)) return 0;
    for (i = 0; i < f->count; ++i) {
        const struct delivery_inventory_occurrence *o = &d->public_inventory->nodes[i];
        if (o->kind == INVENTORY_PUBLIC) {
            const struct inventory_native_pin *pin = o->source ? o->source->pin : NULL;
            const struct public_declaration *p = pin ? public_declaration_for_url(pin->site,pin->host,pin->url) : NULL;
            if (!pin || !p || o->source->deadline <= VTIM_real() || strcmp(pin->scope,p->scope) ||
                !inventory_native_authority(pin,p) || strcmp(f->units[i].generation,o->source->generation)) return 0;
        } else if (o->kind != INVENTORY_PRIVATE_BOUNDARY) return 0;
    }
    return 1;
}
static void source_frame_bind_locked(struct continuation *d, struct task *task, struct mutation_execution *execution) {
    struct delivery_source_frame *f = d ? d->source_frame : NULL;
    if (!f) return;
    if (f->phase != SOURCE_FRAME_FROZEN || !source_frame_registry_current_locked(d) ||
        d->phase != D_PREPARE || d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER ||
        !execution || task->mutation != execution || execution->delivery_key != task->key ||
        strcmp(d->reuse_origin_request,execution->request_id) || strcmp(d->reuse_origin_challenge,execution->challenge)) {
        f->phase = SOURCE_FRAME_REVOKED; return;
    }
    f->backend_task = task; f->execution = execution; f->phase = SOURCE_FRAME_ACTIVE;
    memcpy(f->execution_id,execution->request_id,65); memcpy(f->challenge,execution->challenge,65);
}
static int source_frame_prepare_version_locked(const struct continuation *d, const struct task *task) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    return f && f->phase == SOURCE_FRAME_ACTIVE && f->backend_task == task &&
        f->execution && f->execution == task->mutation && source_frame_registry_current_locked(d);
}
static int source_frame_adoption_ready_locked(const struct continuation *d) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    return f && f->phase == SOURCE_FRAME_CAPTURED && d->phase == D_PREPARE && d->sent == 1 &&
        d->complete && !d->failed && source_frame_registry_current_locked(d);
}
static void source_frame_capture_locked(struct continuation *d, struct task *task, int valid) {
    struct delivery_source_frame *f = d ? d->source_frame : NULL;
    if (!f || f->backend_task != task) return;
    if (!valid || f->phase != SOURCE_FRAME_ACTIVE || task->mutation != f->execution ||
        !source_frame_registry_current_locked(d)) f->phase = SOURCE_FRAME_REVOKED;
    else f->phase = SOURCE_FRAME_CAPTURED;
}
static void source_frame_close_locked(struct task *task) {
    struct mutation_execution *execution = task ? task->mutation : NULL;
    struct handoff *entry = execution && execution->delivery_key ? delivery_entry(execution->delivery_key) : NULL;
    struct delivery_source_frame *f = entry && entry->delivery ? entry->delivery->source_frame : NULL;
    if (!f || f->backend_task != task || f->execution != execution) return;
    if (f->phase != SOURCE_FRAME_CAPTURED) f->phase = SOURCE_FRAME_REVOKED;
    f->backend_task = NULL; f->execution = NULL;
}
/* The independent reply contains no continuation, worker, task, native pin or
 * borrowed view pointer. Parent cancellation cannot invalidate its bytes. */
static struct delivery_public_view *source_frame_view_copy(const struct delivery_public_view *v) {
    struct delivery_public_view *copy = calloc(1,sizeof(*copy));
    if (!copy) return NULL;
    *copy = *v; copy->body = NULL; copy->extents = NULL; copy->events = NULL;
    copy->body = malloc(v->length ? v->length : 1);
    if (!copy->body || (v->extent_count && !(copy->extents = malloc(v->extent_count*sizeof(*v->extents)))) ||
        (v->event_count && !(copy->events = malloc(v->event_count*sizeof(*v->events))))) {
        delivery_public_view_free(copy); return NULL;
    }
    if (v->length) memcpy(copy->body,v->body,v->length);
    if (v->extent_count) memcpy(copy->extents,v->extents,v->extent_count*sizeof(*v->extents));
    if (v->event_count) memcpy(copy->events,v->events,v->event_count*sizeof(*v->events));
    return copy;
}
static struct delivery_source_frame *source_frame_reply_copy_locked(
    const struct continuation *d, const struct mutation_execution *execution) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    struct delivery_source_frame *copy;
    size_t i;
    if (!f || f->phase != SOURCE_FRAME_ACTIVE || f->execution != execution || !f->backend_task ||
        f->backend_task->mutation != execution || !execution->live || !execution->awaiting_receipt ||
        !mutation_context_current(execution) || !source_frame_registry_current_locked(d) ||
        d->phase != D_PREPARE || d->sent != 1 || d->complete ||
        strcmp(f->execution_id,execution->request_id) || strcmp(f->challenge,execution->challenge) ||
        execution->delivery_key != d->association.key || !(copy = calloc(1,sizeof(*copy)))) return NULL;
    *copy = *f; copy->backend_task = NULL; copy->execution = NULL; copy->units = NULL;
    copy->site = copy->host = copy->url = copy->application_scope = copy->entry_mode = copy->javascript_policy = NULL;
    if (!(copy->site = strdup(f->site)) || !(copy->host = strdup(f->host)) || !(copy->url = strdup(f->url)) ||
        !(copy->application_scope = strdup(f->application_scope)) || !(copy->entry_mode = strdup(f->entry_mode)) ||
        !(copy->javascript_policy = strdup(f->javascript_policy)) || !(copy->units = calloc(f->count,sizeof(*copy->units)))) goto fail;
    for (i = 0; i < f->count; ++i) {
        struct delivery_source_frame_unit *u = &copy->units[i];
        *u = f->units[i]; u->url = NULL; u->application_scope = NULL; u->view = NULL;
        if (!(u->url = strdup(f->units[i].url)) || !(u->application_scope = strdup(f->units[i].application_scope)) ||
            (f->units[i].view && !(u->view = source_frame_view_copy(f->units[i].view)))) goto fail;
    }
    return copy;
fail:
    delivery_source_frame_free(copy); return NULL;
}
/* Stream binary-safe public bytes into the already owned control reply. No
 * native object/task pointers or private fragment bodies cross this boundary. */
static void source_frame_base64(struct vsb *json, const unsigned char *body, size_t length) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0;
    VSB_putc(json,'"');
    while (i < length) {
        unsigned a = body[i++], b = 0, c = 0, remaining = 0;
        if (i < length) { b = body[i++]; ++remaining; }
        if (i < length) { c = body[i++]; ++remaining; }
        VSB_putc(json,alphabet[a>>2]); VSB_putc(json,alphabet[((a&3)<<4)|(b>>4)]);
        VSB_putc(json,remaining ? alphabet[((b&15)<<2)|(c>>6)] : '=');
        VSB_putc(json,remaining == 2 ? alphabet[c&63] : '=');
    }
    VSB_putc(json,'"');
}
static int source_frame_json_units(struct vsb *json, const struct delivery_source_frame *f, int private_units) {
    size_t i, k;
    int first = 1;
    VSB_putc(json,'[');
    for (i = 0; i < f->count; ++i) {
        const struct delivery_source_frame_unit *u = &f->units[i];
        const struct delivery_public_view *v = u->view;
        if (!!u->private_unit != private_units) continue;
        if (!first) VSB_putc(json,',');
        first = 0;
        VSB_cat(json,"{\"unitRef\":"); reuse_json(json,u->unit_ref);
        reuse_json_field(json,"occurrenceRef",u->occurrence_ref);
        reuse_json_field(json,"generation",u->generation);
        reuse_json_field(json,"scope",private_units ? "private" : "public");
        reuse_json_field(json,"applicationScope",u->application_scope);
        if (private_units) {
            reuse_json_field(json,"boundaryLease",u->boundary_lease);
            reuse_json_field(json,"url",u->url);
            reuse_json_field(json,"manifestDescriptor",u->descriptor);
            VSB_printf(json,",\"rowOccurrences\":%" PRIu64,u->row_occurrences);
        } else {
            if (!v || (v->length && !v->body)) return 0;
            VSB_printf(json,",\"byteLength\":%zu",v->length);
            reuse_json_field(json,"bodySha256",v->body_sha256);
            VSB_cat(json,",\"bodyBase64\":"); source_frame_base64(json,v->body,v->length);
            VSB_cat(json,",\"extents\":[");
            for (k = 0; k < v->extent_count; ++k) {
                const struct delivery_view_extent *e = &v->extents[k];
                if (k) VSB_putc(json,',');
                VSB_printf(json,"{\"offset\":%zu,\"length\":%zu,\"output\":%s",e->offset,e->length,e->output ? "true" : "false");
                reuse_json_field(json,"sha256",e->sha256); VSB_putc(json,'}');
            }
            VSB_cat(json,"],\"events\":[");
            for (k = 0; k < v->event_count; ++k) {
                const struct delivery_view_event *e = &v->events[k];
                if (e->occurrence >= f->count) return 0;
                if (k) VSB_putc(json,',');
                VSB_printf(json,"{\"offset\":%zu,\"order\":%zu",e->offset,e->order);
                reuse_json_field(json,"occurrenceRef",f->units[e->occurrence].occurrence_ref); VSB_putc(json,'}');
            }
            VSB_putc(json,']');
        }
        VSB_putc(json,'}');
    }
    VSB_putc(json,']'); return 1;
}
static int source_frame_json(struct vsb *json, const struct delivery_source_frame *f) {
    if (!f || !f->count || !f->units || f->units[0].private_unit) return 0;
    VSB_cat(json,",\"sourceFrame\":{\"version\":1");
    reuse_json_field(json,"frameId",f->id); reuse_json_field(json,"publicSourceContext",f->context);
    reuse_json_field(json,"entryMode",f->entry_mode); reuse_json_field(json,"javascriptPolicy",f->javascript_policy);
    reuse_json_field(json,"applicationScope",f->application_scope); reuse_json_field(json,"manifestIdentity",f->manifest);
    reuse_json_field(json,"rootOccurrenceRef",f->units[0].occurrence_ref);
    VSB_cat(json,",\"publicUnits\":");
    if (!source_frame_json_units(json,f,0)) return 0;
    VSB_cat(json,",\"privateBoundaries\":");
    if (!source_frame_json_units(json,f,1)) return 0;
    VSB_putc(json,'}'); return 1;
}
#else
static void delivery_source_frame_free(struct delivery_source_frame *f) { (void)f; }
static void source_frame_bind_locked(struct continuation *d, struct task *t, struct mutation_execution *e) { (void)d; (void)t; (void)e; }
static void source_frame_close_locked(struct task *t) { (void)t; }
static void source_frame_capture_locked(struct continuation *d, struct task *t, int valid) { (void)d; (void)t; (void)valid; }
static int source_frame_prepare_version_locked(const struct continuation *d, const struct task *t) { (void)d; (void)t; return 0; }
static int source_frame_adoption_ready_locked(const struct continuation *d) { (void)d; return 0; }
static struct delivery_source_frame *source_frame_reply_copy_locked(const struct continuation *d, const struct mutation_execution *e) { (void)d; (void)e; return NULL; }
static int source_frame_json(struct vsb *json, const struct delivery_source_frame *f) { (void)json; (void)f; return 0; }
#endif
