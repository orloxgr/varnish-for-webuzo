/* SPDX-License-Identifier: GPL-3.0-or-later
 * Same TOP owner, original complete private rows and existing native objects.
 * No whole-page discovery, renderer, cookie replay or derived-byte admission.
 */
#if defined(UC_NATIVE_PUBLIC_PROBE) && defined(UC_NATIVE_PRIVATE_REUSE)
struct source_body_admission {
    struct delivery_source_body_context context;
    char native_representation[65];
    struct delivery_source_body_candidate *proposal;
    struct delivery_reuse_record *record;
    struct delivery_reuse_admitted_fragment *cursor;
    const char *resume_uri; /* owned by this continuation's record/metadata URI */
    unsigned attempted, restart;
};
static void source_body_free(struct source_body_admission *s) {
    if (!s) return;
    delivery_source_body_candidate_free(s->proposal);
    delivery_reuse_record_free(s->record); free(s);
}
/* Actor lock held. No HSH/native lookup from a control worker. */
static int source_body_context_locked(const struct continuation *d, struct delivery_source_body_context *c) {
    const struct delivery_source_frame *f = d ? d->source_frame : NULL;
    const struct reuse_scope *scope = delivery_reuse_current_scope(d);
    const char *representation = d && d->source_body ? d->source_body->native_representation : d ? d->reuse_representation : NULL;
    if (!f || !scope || !scope->fragment_route || scope->fragment_cache_disabled ||
        !source_frame_registry_current_locked(d) || !*d->reuse_publication ||
        !public_policy(representation) || strcmp(f->javascript_policy,d->inventory_manifest->javascript_policy)) return 0;
    memset(c,0,sizeof(*c));
    memcpy(c->javascript_policy,f->javascript_policy,65); memcpy(c->public_context,f->context,65);
    memcpy(c->publication,d->reuse_publication,65);
    return delivery_source_body_representation(f->javascript_policy,f->context,representation,c->representation);
}
static int source_body_context_json(struct vsb *json, const struct continuation *d) {
    struct delivery_source_body_context c;
    if (!source_body_context_locked(d,&c)) return 1;
    VSB_cat(json,",\"sourceBodyAdmissionVersion\":1");
    reuse_json_field(json,"sourceBodyAdmissionBaseRepresentation",d->reuse_representation);
    VSB_cat(json,",\"sourceBodyAdmissionContext\":{\"version\":1");
    reuse_json_field(json,"role",DELIVERY_SOURCE_BODY_ROLE);
    reuse_json_field(json,"scriptSourceFormat",DELIVERY_SOURCE_BODY_FORMAT);
    reuse_json_field(json,"javascriptPolicy",c.javascript_policy);
    reuse_json_field(json,"publicSourceContext",c.public_context);
    reuse_json_field(json,"publicationDigest",c.publication);
    reuse_json_field(json,"representation",c.representation); VSB_putc(json,'}');
    return 1;
}
static const struct delivery_reuse_candidate *source_body_candidate(const struct continuation *d) {
    return d && d->source_body && d->source_body->proposal ? d->source_body->proposal->candidate : NULL;
}
static const char *source_body_representation(const struct continuation *d) {
    return source_body_candidate(d) ? d->source_body->context.representation : d ? d->reuse_representation : NULL;
}
static int source_body_selected(const struct continuation *d, const struct delivery_fragment *fragment) {
    const struct delivery_reuse_candidate *p = source_body_candidate(d);
    const struct delivery_reuse_descriptor *row;
    for (row = p ? p->recipe->fragments : NULL; row; row = row->next)
        if (fragment && !strcmp(row->url,fragment->url)) return 1;
    return 0;
}
static uint64_t source_body_occurrences(const struct continuation *d) {
    const struct delivery_reuse_candidate *p = source_body_candidate(d);
    return p ? p->recipe->occurrences : d ? d->occurrences : 0;
}
static int source_body_current_locked(const struct continuation *d) {
    struct delivery_source_body_context c;
    return source_body_candidate(d) && d->source_frame && d->script_source_complete &&
        d->source_frame->phase == SOURCE_FRAME_CAPTURED && source_body_context_locked(d,&c) &&
        delivery_source_body_context_equal(&c,&d->source_body->context) &&
        delivery_source_body_context_equal(&c,&d->source_body->proposal->context);
}
static void source_body_capture(VRT_CTX, struct continuation *d, const char *wire, size_t length) {
    struct delivery_source_body_candidate *p = NULL;
    struct source_body_admission *s = NULL;
    struct delivery_source_body_context context;
    const struct delivery_reuse_descriptor *row;
    struct reuse_scope *scope;
    unsigned char *frame = NULL;
    size_t frame_length = 0;
    char evidence[65];
    int valid = 0;
    (void)ctx;
    if (d->source_body || !d->script_source_complete || !d->script_projection_pending ||
        !delivery_source_body_candidate_parse(wire,length,&p) ||
        strcmp(p->candidate->request_id,d->reuse_origin_request) ||
        strcmp(p->candidate->challenge,d->reuse_origin_challenge)) goto done;
    for (row = p->candidate->recipe->fragments; row; row = row->next) {
        const struct delivery_fragment *body = delivery_fragment_named(d,row->url);
        const struct inventory_boundary_descriptor *boundary;
        for (boundary = d->inventory_manifest->boundaries; boundary && strcmp(boundary->url,row->url); boundary = boundary->next) {}
        if (!boundary || strcmp(boundary->descriptor,row->descriptor) || boundary->occurrences != row->occurrences ||
            !body || body->occurrences != row->occurrences || !body->cache_key || !body->cache_tags || !body->cache_ttl) goto done;
    }
    if (delivery_reuse_input_projection(p->candidate->recipe->inputs,
        (const unsigned char *)delivery_personal_cookie(d),strlen(delivery_personal_cookie(d)),&frame,&frame_length) != DELIVERY_REUSE_INPUT_OK ||
        !(s = calloc(1,sizeof(*s)))) goto done;
    pthread_mutex_lock(&lock);
    scope = delivery_reuse_current_scope(d);
    if (scope && source_body_context_locked(d,&context) && delivery_source_body_context_equal(&context,&p->context)) {
        struct delivery_reuse_context page = {d->site,d->host,scope->scope,public_registry_epoch,
            scope->native_policy,scope->wordpress_policy,scope->policy,NULL,NULL,NULL};
        valid = delivery_reuse_identity_mac(scope->reuse_key,&page,frame,frame_length,evidence) &&
            !strcmp(evidence,p->candidate->input_evidence);
        if (valid) {
            s->context = context; memcpy(s->native_representation,d->reuse_representation,65);
            s->proposal = p; p = NULL; d->source_body = s; s = NULL;
            memcpy(d->reuse_recipe,d->source_body->proposal->candidate->recipe->digest,65);
        }
    }
    pthread_mutex_unlock(&lock);
done:
    source_body_free(s); delivery_source_body_candidate_free(p);
    delivery_reuse_frame_free(frame,frame_length);
}
static int source_body_schedule(VRT_CTX, struct vmod_priv *priv, struct continuation *d) {
    struct source_body_admission *s = d ? d->source_body : NULL;
    size_t rows = 0;
    const struct delivery_reuse_descriptor *row;
    int sealed, current;
    if (!s || !s->proposal || s->attempted) return 0;
    s->attempted = 1;
    /* A real complete-source native binding precedes any persistence. This
     * seals the original ledger/plan but installs no output filter yet. */
    d->phase = D_DELIVERED; sealed = source_composition_seal(ctx,d); d->phase = D_READY;
    if (sealed != 1) return -1;
    pthread_mutex_lock(&lock); current = source_body_current_locked(d); pthread_mutex_unlock(&lock);
    if (!current) return 0;
    for (row = s->proposal->candidate->recipe->fragments; row; row = row->next) ++rows;
    /* One extra native object lookup per real eligible row; the existing
     * finalizer reserves its own metadata/parent transitions below. */
    if (ctx->req->max_restarts > UINT_MAX-2 || rows > UINT_MAX-ctx->req->max_restarts-2 ||
        !delivery_request_restarts(ctx,ctx->req->max_restarts+(unsigned)rows)) return 0;
    return delivery_reuse_schedule(ctx,priv,d);
}
static int source_body_record_current_locked(const struct continuation *d) {
    const struct source_body_admission *s = d ? d->source_body : NULL;
    const struct delivery_reuse_admitted_fragment *row;
    char digest[65];
    if (!s || !s->record || !source_body_current_locked(d) ||
        !delivery_reuse_record_current(d,s->record,delivery_reuse_current_scope(d),1)) return 0;
    for (row = s->record->fragments; row; row = row->next) {
        const struct delivery_fragment *f = delivery_fragment_named(d,row->url);
        if (!f || f->length != row->source_byte_length || !source_body_selected(d,f) ||
            !delivery_selection_digest((const unsigned char *)f->html,f->length,digest) || strcmp(digest,row->source_body_sha256)) return 0;
    }
    return 1;
}
/* The next finite operation uses the same TOP association. Never emit its body. */
static int source_body_next(VRT_CTX, struct continuation *d) {
    struct source_body_admission *s = d->source_body;
    int current;
    char context[65];
    pthread_mutex_lock(&lock); current = source_body_record_current_locked(d); pthread_mutex_unlock(&lock);
    if (current) current = delivery_inventory_manifest_context(ctx,d,context) && !strcmp(context,s->context.public_context);
    if (s->cursor && current && ctx->req->restarts < UINT_MAX) {
        s->restart = ctx->req->restarts+1; d->phase = D_SOURCE_BODY_OBJECT; return 1;
    }
    s->cursor = NULL; d->phase = D_FINALIZE_RETURN;
    d->reuse_final_restart = ctx->req->restarts+1; return 1;
}
static int source_body_finish(VRT_CTX, struct continuation *d) {
    struct source_body_admission *s = d->source_body;
    struct delivery_source_body_context c;
    struct delivery_reuse_record *record = NULL;
    int accepted = 0;
    s->resume_uri = d->reuse_metadata_uri;
    if (!d->reuse_failed && d->reuse_fetched && d->complete && ctx->req->objcore && http_GetStatus(ctx->http_resp) == 200 &&
        delivery_source_body_record_parse(d->body,d->length,&c,&record) &&
        !strcmp(record->request_id,d->request_id) && !strcmp(record->original_url,d->url) &&
        delivery_source_body_context_equal(&c,&s->context) &&
        delivery_reuse_bound_record(d,record,fmin(d->public_deadline,ctx->req->objcore->t_origin+ctx->req->objcore->ttl),1)) {
        s->record = record; record = NULL;
        pthread_mutex_lock(&lock); accepted = source_body_record_current_locked(d); pthread_mutex_unlock(&lock);
        if (accepted) s->cursor = s->record->fragments;
    }
    VSLb(ctx->vsl,SLT_Debug,"uc-source-body admission=%s",accepted ? "accepted" : "declined");
    delivery_reuse_record_free(record);
    free(d->body); d->body = NULL; d->length = d->capacity = 0;
    return source_body_next(ctx,d);
}
static int source_body_resume(VRT_CTX, const struct continuation *d) {
    const struct source_body_admission *s = d ? d->source_body : NULL;
    const char *url = ctx->http_req->hd[HTTP_HDR_URL].b;
    return s && s->cursor && d->phase == D_SOURCE_BODY_OBJECT && !d->failed && !ctx->req->esi_level &&
        ctx->req->restarts == s->restart && !strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") &&
        delivery_header_equals(ctx->http_req,H_Host,d->host) &&
        delivery_header_equals(ctx->http_req,h_adapter_site,d->site) &&
        ((s->resume_uri && !strcmp(s->resume_uri,url)) || !strcmp(s->cursor->url,url));
}
static int source_body_return_uri(const struct continuation *d, const char *url) {
    return d && d->source_body && d->source_body->resume_uri && url && !strcmp(d->source_body->resume_uri,url);
}
static int source_body_object(VRT_CTX, const struct continuation *d) {
    return source_body_resume(ctx,d) && !strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,d->source_body->cursor->url);
}
static int source_body_recv(VRT_CTX, struct continuation *d) {
    struct source_body_admission *s = d->source_body;
    const struct delivery_fragment *f;
    if (!source_body_resume(ctx,d) || !(f = delivery_fragment_named(d,s->cursor->url))) return -1;
    delivery_request_url(ctx,f->url);
    http_ForceHeader(ctx->http_req,h_private_key,f->cache_key);
    http_ForceHeader(ctx->http_req,h_key,d->request_id);
    http_Unset(ctx->http_req,H_Cookie); http_Unset(ctx->http_req,H_Authorization);
    http_Unset(ctx->http_req,H_Accept_Encoding);
    return WS_Overflowed(ctx->ws) ? -1 : 3;
}
static int source_body_source_owned(const struct continuation *d, const char *url, const char *key) {
    return d && d->source_body && d->source_body->cursor && d->phase == D_SOURCE_BODY_OBJECT && url && key &&
        !strcmp(d->source_body->cursor->url,url) && !strcmp(d->source_body->cursor->cache_key,key) &&
        source_body_record_current_locked(d);
}
static int source_body_deliver(VRT_CTX, struct continuation *d) {
    struct source_body_admission *s = d->source_body;
    struct delivery_reuse_pin wire = {0};
    struct boc *busy;
    char digest[65];
    int stored = 0;
    if (!source_body_object(ctx,d)) return -1;
    busy = ctx->req->objcore ? HSH_RefBoc(ctx->req->objcore) : NULL;
    if (busy) HSH_DerefBoc(ctx->req->wrk,ctx->req->objcore);
    if (!busy && ctx->req->objcore && http_GetStatus(ctx->http_resp) == 200 &&
        HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Private-Object")) &&
        !strcmp(HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Private-Object")),"1") && VRT_r_obj_ttl(ctx) > 0 &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,H_Set_Cookie) &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,h_set_cookie2) &&
        ObjGetLen(ctx->req->wrk,ctx->req->objcore) == s->cursor->source_byte_length &&
        !ObjIterate(ctx->req->wrk,ctx->req->objcore,&wire,delivery_reuse_chunk,1) &&
        delivery_selection_digest((const unsigned char *)(wire.copy ? wire.copy : ""),wire.length,digest) &&
        !strcmp(digest,s->cursor->source_body_sha256)) stored = 1;
    free(wire.copy);
    pthread_mutex_lock(&lock);
    stored = stored && source_body_record_current_locked(d);
    pthread_mutex_unlock(&lock);
    VSLb(ctx->vsl,SLT_Debug,"uc-source-body object=%s",stored ? "stored" : "unavailable");
    s->resume_uri = s->cursor->url; s->cursor = s->cursor->next;
    return source_body_next(ctx,d);
}
#else
static inline void source_body_free(struct source_body_admission *s) { (void)s; }
static inline int source_body_context_json(struct vsb *j, const struct continuation *d) { (void)j; (void)d; return 1; }
static inline void source_body_capture(VRT_CTX, struct continuation *d, const char *w, size_t n) { (void)ctx; (void)d; (void)w; (void)n; }
static inline const struct delivery_reuse_candidate *source_body_candidate(const struct continuation *d) { (void)d; return NULL; }
static inline const char *source_body_representation(const struct continuation *d) { return d ? d->reuse_representation : NULL; }
static inline int source_body_current_locked(const struct continuation *d) { (void)d; return 0; }
static inline int source_body_selected(const struct continuation *d, const struct delivery_fragment *f) { (void)d; (void)f; return 0; }
static inline uint64_t source_body_occurrences(const struct continuation *d) { return d ? d->occurrences : 0; }
static inline int source_body_schedule(VRT_CTX, struct vmod_priv *p, struct continuation *d) { (void)ctx; (void)p; (void)d; return 0; }
static inline int source_body_finish(VRT_CTX, struct continuation *d) { (void)ctx; (void)d; return -1; }
static inline int source_body_recv(VRT_CTX, struct continuation *d) { (void)ctx; (void)d; return -1; }
static inline int source_body_deliver(VRT_CTX, struct continuation *d) { (void)ctx; (void)d; return -1; }
static inline int source_body_object(VRT_CTX, const struct continuation *d) { (void)ctx; (void)d; return 0; }
static inline int source_body_resume(VRT_CTX, const struct continuation *d) { (void)ctx; (void)d; return 0; }
static inline int source_body_return_uri(const struct continuation *d, const char *u) { (void)d; (void)u; return 0; }
static inline int source_body_source_owned(const struct continuation *d, const char *u, const char *k) { (void)d; (void)u; (void)k; return 0; }
#endif
