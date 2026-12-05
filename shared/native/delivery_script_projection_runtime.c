/* SPDX-License-Identifier: GPL-3.0-or-later
 * Dormant actual-source binding kernel. No envelope adoption, VCC entry or
 * capability. A grammar digest alone never establishes these native facts.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
static int script_copy_hash_write(void *context, const void *body, size_t length) {
    VSHA256_Update(context,body,length); return 1;
}
static int script_copy_hash(const struct delivery_copy_program *p, char digest[65]) {
    struct VSHA256Context hash;
    VSHA256_Init(&hash);
    if (!delivery_copy_emit(p,script_copy_hash_write,&hash)) return 0;
    inventory_native_hex(&hash,digest); return 1;
}
static int script_frame_matches_locked(const struct continuation *d, const struct delivery_script_projection *p) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    return p && f && f->phase == SOURCE_FRAME_CAPTURED && source_frame_registry_current_locked(d) &&
        !strcmp(p->frame_id,f->id) && !strcmp(p->context,f->context) &&
        !strcmp(p->entry_mode,f->entry_mode) && !strcmp(p->javascript_policy,f->javascript_policy) &&
        !strcmp(p->application_scope,f->application_scope) && !strcmp(p->manifest,f->manifest);
}
/* Return the real original COPY unit, not a row found from a client URL. */
static int script_source_span(const struct delivery_source_frame *f, const struct delivery_copy_state *original,
    const struct delivery_script_span *s, size_t *unit) {
    size_t i, j;
    char hash[65];
    for (i = 0; i < f->count; ++i)
        if (!strcmp(f->units[i].unit_ref,s->unit) && !strcmp(f->units[i].occurrence_ref,s->occurrence)) break;
    if (i == f->count) return 0;
    for (j = 0; j < original->binding_count; ++j) if (original->bindings[j].occurrence == i) break;
    if (j == original->binding_count || j >= original->program->unit_count) return 0;
    const struct delivery_copy_unit *u = &original->program->units[j];
    if (u->occurrence != i || u->private_unit != f->units[i].private_unit || u->private_unit != s->private_unit ||
        strcmp(u->generation,f->units[i].generation) || strcmp(u->generation,s->generation) ||
        strcmp(u->sha256,s->body_sha256) || s->offset > u->length || !s->length ||
        s->length > u->length-s->offset || !delivery_selection_digest(u->body+(size_t)s->offset,(size_t)s->length,hash) ||
        strcmp(hash,s->sha256)) return 0;
    *unit = j; return 1;
}
/* COPY may move visible bytes, but cannot expose hidden native ESI syntax. */
static int script_span_visible(const struct delivery_copy_program *p, size_t unit, size_t offset, size_t length) {
    size_t i, cursor = offset;
    for (i = 0; i < p->step_count && length; ++i) {
        const struct delivery_copy_step *s = &p->steps[i];
        size_t count;
        if (s->unit != unit || cursor < s->offset || cursor >= s->offset+s->length) continue;
        count = s->offset+s->length-cursor;
        if (count > length) count = length;
        cursor += count; length -= count;
    }
    return length == 0;
}
/* Prove one contiguous exact interval in the ORIGINAL composed stream, allowing
 * a span to cross adjacent native storage blocks of the same visible unit. */
static int script_origin_current(const struct delivery_source_frame *f, const struct delivery_copy_state *original,
    const struct delivery_script_derived *derived) {
    const struct delivery_copy_program *p = original->program;
    const struct delivery_script_span *s;
    struct VSHA256Context hash;
    size_t position = SIZE_MAX, inside = 0;
    char digest[65];
    VSHA256_Init(&hash);
    for (s = derived->origin; s; s = s->next) {
        size_t unit, offset, remaining;
        if (!script_source_span(f,original,s,&unit)) return 0;
        offset = (size_t)s->offset; remaining = (size_t)s->length;
        if (position == SIZE_MAX) {
            for (position = 0; position < p->step_count; ++position) {
                const struct delivery_copy_step *step = &p->steps[position];
                if (step->unit == unit && offset >= step->offset && offset-step->offset < step->length) {
                    inside = offset-step->offset; break;
                }
            }
        }
        while (remaining) {
            const struct delivery_copy_step *step;
            size_t count;
            while (position < p->step_count && inside == p->steps[position].length) { ++position; inside = 0; }
            if (position >= p->step_count) return 0;
            step = &p->steps[position];
            if (step->unit != unit || offset != step->offset+inside) return 0;
            count = step->length-inside; if (count > remaining) count = remaining;
            inside += count; offset += count; remaining -= count;
        }
        VSHA256_Update(&hash,p->units[unit].body+(size_t)s->offset,(size_t)s->length);
    }
    inventory_native_hex(&hash,digest); return derived->origin && !strcmp(digest,derived->origin_sha256);
}
static void script_derived_authority(const struct delivery_source_frame *f, const struct delivery_script_projection *p,
    const struct delivery_script_derived *row, char authority[65]) {
    struct VSHA256Context hash;
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-private-script-derived-v1",sizeof("uc-private-script-derived-v1")-1);
    reuse_hash_lp(&hash,f->id,64); reuse_hash_lp(&hash,p->digest,64);
    reuse_hash_lp(&hash,row->unit,strlen(row->unit)); reuse_hash_lp(&hash,row->origin_sha256,64);
    inventory_native_hex(&hash,authority);
}
static int script_projection_current(VRT_CTX, struct continuation *d, const struct delivery_copy_state *s) {
    const struct delivery_copy_state *original = s ? s->original : NULL;
    const struct delivery_script_projection *p = s ? s->projection : NULL;
    const struct delivery_script_derived *row;
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    unsigned char *wire = NULL;
    size_t wire_length = 0, i;
    char digest[65];
    int current;
    if (!original || original == s || original->original || !p || !f || original->installed ||
        !delivery_copy_state_current(ctx,d,original) || original->binding_count != f->count ||
        s->program->unit_count < original->program->unit_count ||
        s->program->unit_count-original->program->unit_count != p->derived_count ||
        strcmp(s->projection_digest,p->digest)) return 0;
    pthread_mutex_lock(&lock); current = script_frame_matches_locked(d,p); pthread_mutex_unlock(&lock);
    if (!current || !delivery_script_projection_frame(p,&wire,&wire_length)) return 0;
    current = delivery_selection_digest(wire,wire_length,digest) && !strcmp(digest,p->digest);
    delivery_script_projection_frame_free(wire,wire_length);
    if (!current || !script_copy_hash(original->program,digest) || strcmp(digest,p->source_sha256) ||
        !script_copy_hash(s->program,digest) || strcmp(digest,p->sha256)) return 0;
    for (i = 0; i < original->program->unit_count; ++i) {
        const struct delivery_copy_unit *a = &original->program->units[i], *b = &s->program->units[i];
        if (a->occurrence != b->occurrence || a->private_unit != b->private_unit || a->length != b->length ||
            strcmp(a->generation,b->generation) || strcmp(a->authority,b->authority) || strcmp(a->sha256,b->sha256)) return 0;
    }
    for (row = p->derived; row; row = row->next, ++i) {
        const struct delivery_copy_unit *u = &s->program->units[i];
        if (!u->private_unit || u->occurrence != i || u->length != row->length ||
            strcmp(u->generation,row->generation) || strcmp(u->sha256,row->body_sha256) ||
            !script_origin_current(f,original,row)) return 0;
        script_derived_authority(f,p,row,digest);
        if (strcmp(digest,u->authority)) return 0;
    }
    return 1;
}
/* Takes ownership of p ONLY on success. Failure preserves the entire sealed
 * original state for one original-order output; no renderer or fetch is run. */
static inline int delivery_script_projection_try_bind(VRT_CTX, struct continuation *d, struct delivery_script_projection *p) {
    struct delivery_copy_state *original = d ? d->copy_state : NULL, *next = NULL;
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    const struct delivery_script_derived *row;
    const struct delivery_script_span *span;
    size_t i, unit;
    char hash[65];
    int current;
    if (!p || !original || !f || original->original || original->installed || original->negotiated ||
        !delivery_copy_current(ctx,d) || original->binding_count != f->count) return 0;
    pthread_mutex_lock(&lock); current = script_frame_matches_locked(d,p); pthread_mutex_unlock(&lock);
    if (!current || !script_copy_hash(original->program,hash) || strcmp(hash,p->source_sha256)) return 0;
    next = calloc(1,sizeof(*next)); if (!next) return 0;
    next->program = delivery_copy_new(f->context,f->javascript_policy);
    if (!next->program) goto failed;
    memcpy(next->policy,f->javascript_policy,65);
    for (i = 0; i < original->program->unit_count; ++i) {
        const struct delivery_copy_unit *u = &original->program->units[i];
        if (!delivery_copy_unit_add(next->program,u->occurrence,u->private_unit,u->body,u->length,u->generation,u->authority,&unit) || unit != i) goto failed;
    }
    for (row = p->derived; row; row = row->next) {
        for (i = 0; i < f->count; ++i)
            if (!strcmp(row->unit,f->units[i].unit_ref) || !strcmp(row->unit,f->units[i].occurrence_ref)) goto failed;
        if (!script_origin_current(f,original,row)) goto failed;
        script_derived_authority(f,p,row,hash);
        i = next->program->unit_count;
        if (!delivery_copy_unit_add(next->program,i,1,row->body,row->length,row->generation,hash,&unit) || unit != i) goto failed;
    }
    for (span = p->segments; span; span = span->next) {
        for (row = p->derived, i = original->program->unit_count; row && strcmp(row->unit,span->unit); row = row->next, ++i) {}
        if (row) unit = i; /* portable grammar already requires the full private body */
        else if (!script_source_span(f,original,span,&unit) ||
            !script_span_visible(original->program,unit,(size_t)span->offset,(size_t)span->length)) goto failed;
        if (!delivery_copy_append(next->program,unit,(size_t)span->offset,(size_t)span->length,span->sha256)) goto failed;
    }
    if (!delivery_copy_seal(next->program)) goto failed;
    next->original = original; next->projection = p; memcpy(next->projection_digest,p->digest,65);
    d->copy_state = next;
    if (delivery_copy_current(ctx,d)) return 1;
    d->copy_state = original; next->original = NULL; next->projection = NULL;
failed:
    delivery_copy_state_free(next); return 0;
}
#else
static inline int script_projection_current(VRT_CTX, struct continuation *d, const struct delivery_copy_state *s) { (void)ctx; (void)d; (void)s; return 0; }
#endif
