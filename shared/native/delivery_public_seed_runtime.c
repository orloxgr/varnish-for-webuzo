/* SPDX-License-Identifier: GPL-3.0-or-later
 * Existing top-request continuation and virtual source, typed PUBLIC scope.
 * Registry entries below contain authority/descriptor metadata, never bodies.
 * Native ESI remains serial; its ordinary public GETs consume seeded objects. */

static struct public_fill_receipt *public_seed_receipt(const struct continuation *d) {
    struct public_declaration *p;
    struct public_fill_receipt *r;
    if (!d || !d->public_seed) return NULL;
    p = public_declaration(d->site,d->host,d->public_seed->scope);
    for (r = p ? p->public_fills : NULL; r; r = r->next)
        if (!strcmp(r->token,d->public_seed->receipt)) return r;
    return NULL;
}
/* Caller holds the same actor lock as registration and actual public
 * invalidations. Opaque private-tag writers fence private reuse, not PUBLIC
 * admission; public fills and committed objects follow the public purge path. */
/* A resolver tuple remains an expected-input hint across a content-only
 * invalidation. It never grants admission to old source bytes. Declaration,
 * registry and private authority changes require the real resolver again. */
static int public_seed_authority_current(const struct continuation *d) {
    const struct public_seed_context *s = d ? d->public_seed : NULL;
    const struct public_declaration *p = s ? public_declaration(d->site,d->host,s->scope) : NULL;
    const struct reuse_scope *owner = s ? reuse_scope_find(d->site,d->host,s->scope) : NULL;
    return s && p && p->public_seed && p->identity == s->declaration_identity &&
        !strcmp(public_registry_epoch,s->registry_epoch) && reuse_scope_ready(owner) &&
        owner->fragment_cache_disabled == s->fragment_cache_disabled &&
        !strcmp(owner->incarnation,s->incarnation) && !strcmp(owner->revision,s->scope_revision) &&
        !strcmp(owner->native_policy,d->selection_policy) && !strcmp(p->wordpress_policy,d->wordpress_policy);
}
static int public_seed_current(const struct continuation *d) {
    const struct public_fill_receipt *r = public_seed_receipt(d);
    const struct public_declaration *p = d && d->public_seed ? public_declaration(d->site,d->host,d->public_seed->scope) : NULL;
    return public_seed_authority_current(d) && r && r->state != 2 &&
        p->public_fill_revision == d->public_seed->revision;
}
static int public_seed_commit(struct continuation *d) {
    struct public_fill_receipt *r;
    int current;
    pthread_mutex_lock(&lock);
    r = public_seed_receipt(d); current = public_seed_current(d);
    if (r) r->state = current ? 1 : 2;
    d->public_seed->committed = current;
    pthread_mutex_unlock(&lock);
    if (!current) {
        delivery_free_fragments(d->public_seed->rows); d->public_seed->rows = d->public_seed->cursor = NULL;
    }
    return current;
}
static int public_seed_capture(VRT_CTX, struct continuation *d) {
    struct public_declaration *p;
    const struct reuse_scope *owner;
    struct public_fill_receipt *r, **link;
    struct public_seed_context *s;
    const struct guest_request *guest = guest_context(ctx);
    char identity[sizeof(public_registry_epoch)+32];
    if (d->public_seed || !d->selection_scope) return 1;
    pthread_mutex_lock(&lock);
    p = public_declaration(d->site,d->host,d->selection_scope);
    owner = reuse_scope_find(d->site,d->host,d->selection_scope);
    if (!p || !p->public_seed || !reuse_scope_ready(owner)) { pthread_mutex_unlock(&lock); return 1; }
    s = calloc(1,sizeof(*s)); r = calloc(1,sizeof(*r));
    if (!s || !r) { free(s); free(r); pthread_mutex_unlock(&lock); return 0; }
    if (serial == UINT64_MAX) { free(s); free(r); pthread_mutex_unlock(&lock); return 0; }
    snprintf(identity,sizeof(identity),"%s/%" PRIu64,public_registry_epoch,++serial);
    s->scope = strdup(p->scope); s->revision = p->public_fill_revision;
    s->fragment_cache_disabled = owner->fragment_cache_disabled;
    s->declaration_identity = p->identity; memcpy(s->registry_epoch,public_registry_epoch,65);
    s->guest_disabled = guest ? guest->disabled : 1;
    s->guest_requested = d->guest_requested || d->guest_complete;
    s->inline_allowed = s->guest_requested && !s->guest_disabled
        ? inline_selection_operation(ctx,d,guest,p->inline_selection,p->inline_cookie_selection) : INLINE_NONE;
    memcpy(s->incarnation,owner->incarnation,65); memcpy(s->scope_revision,owner->revision,65);
    if (!s->scope || !delivery_selection_digest((const unsigned char *)identity,strlen(identity),s->receipt)) {
        free(s->scope); free(s); free(r); pthread_mutex_unlock(&lock); return 0;
    }
    memcpy(r->token,s->receipt,65);
    r->revision = s->revision;
    /* A pending entry is owned by a live request. Settled entries are bounded
     * by actual admitted object deadlines; do not retain visitor state. */
    link = &p->public_fills;
    while (*link) {
        struct public_fill_receipt *old = *link;
        if (old->state && old->deadline <= VTIM_real()) { *link = old->next; public_fill_receipt_free(old); }
        else link = &old->next;
    }
    r->next = p->public_fills; p->public_fills = r; d->public_seed = s;
    pthread_mutex_unlock(&lock); return 1;
}
static void public_seed_free(struct continuation *d) {
    struct public_seed_context *s = d->public_seed;
    struct public_fill_receipt *r;
    if (!s) return;
    pthread_mutex_lock(&lock);
    r = public_seed_receipt(d); if (r && !r->state) r->state = 2;
    pthread_mutex_unlock(&lock);
    free(s->scope); free(s->ticket); free(s->operation); free(s->expected_url); free(s->missing);
    while (s->failed) {
        struct delivery_fragment_failure *f = s->failed;
        s->failed = f->next; free(f->url); free(f->code); free(f);
    }
    delivery_fragment_batch_free(s->plan); delivery_free_fragments(s->rows); free(s); d->public_seed = NULL;
}
static const struct delivery_fragment *public_seed_named(const struct continuation *d, const char *url) {
    const struct delivery_fragment *f;
    if (!d || !d->public_seed || !url) return NULL;
    for (f = d->public_seed->rows; f; f = f->next) if (!strcmp(f->url,url)) return f;
    return NULL;
}
static const struct delivery_fragment_failure *public_seed_failed_named(const struct continuation *d, const char *url) {
    const struct delivery_fragment_failure *f;
    if (!d || !d->public_seed || !url) return NULL;
    for (f = d->public_seed->failed; f; f = f->next) if (!strcmp(f->url,url)) return f;
    return NULL;
}
static int public_seed_accept(VRT_CTX, struct continuation *d, struct delivery_public_selection *selection) {
    struct public_seed_context *s = d->public_seed;
    struct delivery_fragment_request *request;
    struct delivery_fragment *row, *include;
    const struct reuse_scope *owner;
    unsigned char key[32] = {0};
    int current;
    if (!selection->public_fragment_ticket) return 1; /* negotiated legacy fallback */
    if (!s || !selection->guest_composition || !selection->resolved) return 0;
    pthread_mutex_lock(&lock); current = public_seed_current(d);
    struct public_fill_receipt *receipt = public_seed_receipt(d);
    if (receipt && receipt->deadline < d->public_deadline) receipt->deadline = d->public_deadline;
    owner = reuse_scope_find(d->site,d->host,s->scope);
    if (current) memcpy(key,owner->reuse_key,32);
    pthread_mutex_unlock(&lock);
    if (!current) { s->parsed = 1; return 1; } /* final parent CAS selects current original-route fallback */
    current = delivery_fragment_batch_parse_scoped(selection->public_fragment_ticket,strlen(selection->public_fragment_ticket),key,s->scope,&s->plan);
    { volatile unsigned char *wipe = key; unsigned i; for (i = 0; i < 32; ++i) wipe[i] = 0; }
    if (!current || !s->plan->public_scope ||
        (strcmp(s->plan->source_url,d->url) && (!d->guest_canonical || strcmp(s->plan->source_url,d->guest_canonical))) ||
        strcmp(s->plan->context[0],d->wordpress_policy) || strcmp(s->plan->context[1],selection->resolved->bucket) ||
        strcmp(s->plan->context[3],selection->resolved->locale) || strcmp(s->plan->context[4],selection->resolved->language)) return 0;
    for (request = s->plan->requested; request; request = request->next) {
        for (include = selection->public_includes; include && strcmp(include->url,request->url); include = include->next) {}
        for (row = selection->public_fragments; row && strcmp(row->url,request->url); row = row->next) {}
        if (!include || include->occurrences != request->occurrences || !row || row->occurrences != request->occurrences) return 0;
    }
    for (include = selection->public_includes; include; include = include->next) {
        for (request = s->plan->requested; request && strcmp(request->url,include->url); request = request->next) {}
        if (!request) return 0;
    }
    for (row = selection->public_fragments; row; row = row->next) {
        for (request = s->plan->requested; request && strcmp(request->url,row->url); request = request->next) {}
        if (!request) return 0;
        /* Authenticated bytes remain usable in this request, but OFF never
         * inherits a positive storage grant, including from an older producer. */
        if (s->fragment_cache_disabled) row->cache_ttl = row->cache_deadline = 0;
        if (row->cache_ttl) row->cache_deadline = fmin(row->cache_deadline,d->prepare_response_time+(double)row->cache_ttl);
    }
    s->ticket = strdup(selection->public_fragment_ticket);
    if (!s->ticket) return 0;
    pthread_mutex_lock(&lock);
    receipt = public_seed_receipt(d);
    if (receipt) receipt->pure_parent = selection->guest_composition && selection->guest_inputs &&
        !selection->guest_inputs->occurrences;
    pthread_mutex_unlock(&lock);
    s->rows = selection->public_fragments; selection->public_fragments = NULL; s->parsed = 1;
    (void)ctx; return 1;
}
static int public_seed_dispatch(VRT_CTX) {
    const struct guest_request *g;
    const struct continuation *d;
    if (!ctx->req || ctx->req->esi_level) return 0;
    g = guest_context(ctx); d = g ? g->public_seed_owner : NULL;
    return d && d->public_seed && d->public_seed->phase > PS_IDLE && d->public_seed->phase < PS_DONE;
}
VCL_BOOL vmod_public_seed_dispatch(VRT_CTX) { return public_seed_dispatch(ctx); }

/* Reserve precisely this signed finite sequence and the parent return; all
 * transitions bind their next restart, URI, method and host independently. */
static int public_seed_queue(VRT_CTX, struct continuation *d, enum public_seed_phase phase) {
    struct public_seed_context *s = d->public_seed;
    if (ctx->req->restarts == UINT_MAX || !delivery_request_restarts(ctx,ctx->req->restarts+1)) return -1;
    free(s->expected_url); s->expected_url = strdup(ctx->http_req->hd[HTTP_HDR_URL].b);
    if (!s->expected_url) return -1;
    s->phase = phase; s->expected_restart = ctx->req->restarts+1;
    return 1;
}
static void public_seed_clear_string(char **value) { free(*value); *value = NULL; }
/* A real purge may invalidate a captured skeleton as well as a child. Reuse
 * the existing original-route resolver continuation once, preserving its real
 * issuer handoff and original Cookie. No new queue, route or stale TTL grant. */
static int public_seed_restart_current(VRT_CTX, struct continuation *d) {
    struct guest_request *g = guest_context(ctx);
    struct public_seed_context previous = *d->public_seed;
    int retain_projection;
    unsigned guest_disabled = d->public_seed->guest_disabled;
    unsigned guest_requested = d->public_seed->guest_requested;
    enum inline_selection_version inline_allowed = d->public_seed->inline_allowed;
    if (d->public_seed_retried || !g || !d->selection_rules || ctx->req->restarts > UINT_MAX-4 ||
        !delivery_request_restarts(ctx,ctx->req->restarts+4) || !delivery_restore(ctx,d))
        return -2; /* explicit state conflict, never an empty success */
    source_retention_free(d);
    pthread_mutex_lock(&lock);
    retain_projection = d->projection && d->projection_header && d->source_cookie &&
        d->lookup_variant && !d->source_unstable && public_seed_authority_current(d);
    pthread_mutex_unlock(&lock);
    d->public_seed_retried = 1;
    public_seed_free(d); g->public_seed_owner = NULL;
    delivery_selection_free(d->selection); d->selection = NULL;
    delivery_selection_free(d->warm_source); d->warm_source = NULL;
    delivery_public_parent_free(d->public_parent); d->public_parent = NULL;
    delivery_private_document_free(d->document); d->document = NULL;
    clear_fields(d->document_headers); d->document_headers = NULL;
    delivery_free_fragments(d->fragments); d->fragments = NULL;
    clear_fields(d->public_headers); d->public_headers = NULL;
    public_seed_clear_string(&d->target); public_seed_clear_string(&d->manifest);
    public_seed_clear_string(&d->variant); public_seed_clear_string(&d->candidate);
    public_seed_clear_string(&d->source_url);
    public_seed_clear_string(&d->source_manifest);
    free(d->body); d->body = NULL; d->length = d->capacity = 0;
    d->source_generation[0] = 0; d->source_deadline = d->public_deadline = 0;
    d->source_declined = d->source_resolved_response = d->source_unstable = 0;
    /* source_reselected is request history, never a new retry allowance. */
    d->guest_reply = d->guest_complete = d->guest_composition = d->guest_declined = 0;
    d->snapshot_ready = d->snapshot_mode = d->recovery_ready = d->recovery_sent = d->recovery_received = d->recovery_restart = 0;
    d->warm_pair = d->warm_parent_only = 0; d->parent = NULL;
    d->sent = d->complete = d->failed = d->inline_reply = d->inline_ephemeral = 0;
    delivery_reuse_release(ctx,d->reuse_plan); d->reuse_plan = NULL;
    delivery_reuse_candidate_free(d->reuse_candidate); d->reuse_candidate = NULL;
    delivery_reuse_record_free(d->reuse_record); d->reuse_record = NULL;
    free(d->reuse_scope); d->reuse_scope = NULL;
    delivery_mutation_header_free(d->reuse_finalize_header); d->reuse_finalize_header = NULL;
    free(d->reuse_metadata_uri); d->reuse_metadata_uri = NULL;
    d->reuse_origin_request[0] = d->reuse_origin_challenge[0] = d->reuse_recipe[0] = 0;
    d->reuse_publication[0] = d->reuse_representation[0] = d->reuse_binding[0] = d->reuse_metadata_key[0] = 0;
    d->reuse_epoch[0] = d->reuse_incarnation[0] = d->reuse_native_policy[0] = d->reuse_wp_policy[0] = d->reuse_policy[0] = 0;
    d->reuse_discovery_revision[0] = 0;
    d->reuse_negotiated = d->reuse_final_restart = d->reuse_done = d->reuse_failed = d->reuse_fetched = d->reuse_fast = 0;
    d->source_url = strdup(d->url);
    /* Hot guest-composition owners enter after lookup and have no cold
     * lookup_variant yet. Construct only that missing ORIGINAL namespace. */
    if (!d->lookup_variant) d->lookup_variant = delivery_selection_projection(d->cookie,d->selection_rules);
    if (!d->source_url || !d->lookup_variant) return -1;
    d->selection_entry = d->cold_entry = d->projected_lookup = d->source_projected = 1;
    d->guest_requested = guest_requested; g->disabled = guest_disabled;
    d->source_stage = SOURCE_COMPLETE; d->source_next = SOURCE_RESOLVER;
    d->inline_requested = inline_allowed;
    g->filling = 1;
    if (!public_seed_capture(ctx,d)) return -1;
    retain_projection = retain_projection && d->public_seed &&
        previous.declaration_identity == d->public_seed->declaration_identity &&
        !strcmp(previous.registry_epoch,d->public_seed->registry_epoch) &&
        !strcmp(previous.incarnation,d->public_seed->incarnation) &&
        !strcmp(previous.scope_revision,d->public_seed->scope_revision);
    if (retain_projection) {
        d->source_next = SOURCE_CAPTURE; d->inline_requested = INLINE_NONE;
    } else {
        public_seed_clear_string(&d->source_cookie); public_seed_clear_string(&d->resolver_cookie);
        public_seed_clear_string(&d->projection_header); delivery_public_projection_free(d->projection); d->projection = NULL;
        d->source_cookie = delivery_selection_projection(d->cookie,d->selection_rules);
        if (!d->source_cookie) return -1;
    }
    if (!d->public_seed || d->inline_requested != d->public_seed->inline_allowed)
        d->inline_requested = INLINE_NONE;
    d->inline_declaration_identity = d->inline_requested == INLINE_ORIGINAL_COOKIE
        ? d->public_seed->declaration_identity : 0;
    if (d->inline_requested && !source_retention_capture(ctx,d)) return -1;
    d->restart = ctx->req->restarts; d->phase = D_SOURCE_PERSONAL_QUEUED;
    VRT_l_req_hash_always_miss(ctx,0); VRT_l_req_hash_ignore_busy(ctx,0);
    VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache public seed state conflict: %s",
        retain_projection ? "fresh parent with request-local resolver hints" : "current original-route resolver");
    return 1;
}
static int public_seed_start(VRT_CTX, struct continuation *d) {
    struct public_seed_context *s = d->public_seed;
    unsigned count = 0;
    const struct delivery_fragment *row;
    if (!s || !s->parsed || !s->plan || s->phase != PS_IDLE) return 0;
    for (row = s->rows; row; row = row->next) {
        if (count == UINT_MAX) return 0;
        ++count;
    }
    if (ctx->req->restarts > UINT_MAX-4 || count > (UINT_MAX-ctx->req->restarts-4)/2 ||
        !delivery_request_restarts(ctx,ctx->req->restarts+2*count+4)) return 0;
    if (guest_context(ctx)) guest_context(ctx)->public_seed_owner = d;
    s->return_phase = D_RETURN; s->cursor = s->rows;
    while (s->cursor && (!s->cursor->cache_ttl || s->cursor->cache_deadline <= VTIM_real())) s->cursor = s->cursor->next;
    if (!s->cursor) return 0;
    return public_seed_queue(ctx,d,PS_FILL_QUEUED);
}

static int public_seed_recv(VRT_CTX, struct continuation *d) {
    struct public_seed_context *s = d->public_seed;
    const char *host = NULL, *url = ctx->http_req->hd[HTTP_HDR_URL].b;
    if (!s || d->failed || ctx->req->restarts != s->expected_restart || !s->expected_url ||
        strcmp(url,s->expected_url) || strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") ||
        !http_GetHdr(ctx->http_req,H_Host,&host) || strcmp(host,d->host)) return -1;
    if (s->phase == PS_RETURN) {
        int current;
        pthread_mutex_lock(&lock); current = public_seed_current(d); pthread_mutex_unlock(&lock);
        if (!current) {
            int retry = public_seed_restart_current(ctx,d);
            if (retry != 1) return retry;
            /* Already in the next original-route recv: enter that existing
             * resolver transition now, without an unrelated extra restart. */
            d->restart = ctx->req->restarts-1;
            return 4;
        }
        if (!delivery_restore(ctx,d)) return -1;
        s->phase = PS_DONE; s->return_restart = ctx->req->restarts;
        VRT_l_req_hash_ignore_busy(ctx,0);
        d->phase = s->hot ? D_DELIVERED : s->return_phase;
        /* Re-enter the existing exact D_RETURN transition for cold publication. */
        if (!s->hot) return 4; /* original delivery_recv continues its exact D_RETURN */
        return 0;
    }
    if (s->phase == PS_BATCH_QUEUED) {
        VRT_l_req_hash_ignore_busy(ctx,0);
        delivery_request_url(ctx,s->operation);
        if (!vmod_request_header(ctx,"X-SCP-Cookie-Handoff",d->request_id)) http_ForceHeader(ctx->http_req,h_key,d->request_id);
        http_Unset(ctx->http_req,H_Cookie); http_Unset(ctx->http_req,H_Authorization); http_Unset(ctx->http_req,H_Accept_Encoding);
        s->phase = PS_BATCH; d->phase = D_PREPARE; d->complete = d->sent = 0;
        return WS_Overflowed(ctx->ws) ? -1 : 1;
    }
    url = s->phase == PS_PROBE_QUEUED && s->probe ? s->probe->url : s->phase == PS_FILL_QUEUED && s->cursor ? s->cursor->url : NULL;
    if (!url) return -1;
    s->phase = s->phase == PS_PROBE_QUEUED ? PS_PROBE : PS_FILL;
    VRT_l_req_hash_ignore_busy(ctx,s->phase == PS_PROBE);
    delivery_request_url(ctx,url);
    const char *query = strchr(url,'?');
    http_Unset(ctx->http_req,HDR("X-SCP-Query"));
    if (!vmod_request_query(ctx) && query) http_ForceHeader(ctx->http_req,HDR("X-SCP-Query"),query+1);
    if (!vmod_request_header(ctx,"X-SCP-Cookie-Handoff",d->request_id)) http_ForceHeader(ctx->http_req,h_key,d->request_id);
    http_Unset(ctx->http_req,H_Cookie); http_Unset(ctx->http_req,H_Authorization); http_Unset(ctx->http_req,h_private_key);
    /* This dispatch is cookie-free, just like its public ESI child. The first
     * restart may still carry the parent's classification reuse marker. Let
     * the ordinary classifier derive the current empty-cookie variant/Vary;
     * never restore that saved parent variant into this signed fragment key. */
    http_Unset(ctx->http_req,HDR("X-SCP-Admin-Reuse"));
    http_Unset(ctx->http_req,h_lookup_variant);
    for (unsigned i = 0; i < 6; ++i) http_Unset(ctx->http_req,conditional_headers[i]);
    return WS_Overflowed(ctx->ws) ? -1 : 0; /* actual ordinary recv/hash/Vary */
}

/* The prototype hooks below are supplied by the same continuation, never an
 * external request flag. A miss is intercepted before any upstream dispatch. */
VCL_BOOL vmod_public_seed_probe(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    if (inventory_probe_miss(ctx)) return 1;
    return !ctx->req->esi_level && d && d->public_seed && d->public_seed->phase == PS_PROBE &&
        d->public_seed->probe && !strcmp(d->public_seed->probe->url,ctx->http_req->hd[HTTP_HDR_URL].b);
}
static int public_seed_source(VRT_CTX, struct continuation *d, const struct delivery_fragment *f) {
    struct public_fill_receipt *r;
    if (!d || !f || !f->public_seed || !d->public_seed || d->public_seed->phase != PS_FILL ||
        d->public_seed->cursor != f || !public_seed_current(d) || !f->cache_ttl || f->cache_deadline <= VTIM_real()) return 0;
    r = public_seed_receipt(d);
    if (r->deadline < f->cache_deadline) r->deadline = f->cache_deadline;
    (void)ctx; return 1;
}

static int public_seed_hot(VRT_CTX, struct vmod_priv *priv) {
    struct guest_request *g = guest_context(ctx);
    struct public_declaration *p;
    struct guest_input_publication *publication;
    const struct reuse_scope *owner;
    const char *manifest = NULL;
    struct continuation *d;
    struct handoff *entry;
    char *ticket = NULL, *names = NULL;
    unsigned char key[32] = {0};
    char native_policy[65] = {0};
    if (ctx->req->esi_level || !g || g->warm_public || !vmod_guest_composition_result(ctx) ||
        VRT_r_obj_uncacheable(ctx) || VRT_r_obj_ttl(ctx) <= 0 ||
        !http_GetHdr(ctx->http_resp,h_guest_object_manifest,&manifest)) return 0;
    pthread_mutex_lock(&lock);
    p = public_declaration(g->site,g->host,g->scope);
    owner = reuse_scope_find(g->site,g->host,g->scope);
    if (p && p->public_seed && reuse_scope_ready(owner)) {
        for (publication = p->guest_inputs[guest_input_bucket(g->key,manifest)]; publication; publication = publication->next)
            if (!strcmp(publication->key,g->key) && !strcmp(publication->manifest,manifest) &&
                publication->deadline > VTIM_real() && publication->public_ticket) {
                ticket = strdup(publication->public_ticket); names = strdup(p->names); memcpy(key,owner->reuse_key,32);
                memcpy(native_policy,owner->native_policy,65); break;
            }
    }
    pthread_mutex_unlock(&lock);
    if (!ticket) { free(names); return 0; }
    if (!names) { free(ticket); return -1; }
    d = calloc(1,sizeof(*d));
    if (!d) { free(ticket); free(names); return -1; }
    priv->priv = d; priv->methods = &delivery_methods;
    d->phase = D_FAILED; d->restart = ctx->req->restarts;
    d->url = strdup(ctx->http_req->hd[HTTP_HDR_URL].b); d->site = strdup(g->site); d->host = strdup(g->host);
    d->selection_scope = strdup(g->scope); d->selection_policy = strdup(native_policy);
    d->wordpress_policy = strdup(g->wordpress_policy); d->guest_key = strdup(g->key);
    d->selection_rules = strdup(g->rules ? g->rules : "");
    d->selection_actions = public_actions(d->selection_rules,names,NULL); free(names);
    d->guest_policy = strdup(g->policy); d->guest_epoch = strdup(g->epoch); d->guest_canonical = strdup(g->url);
    d->guest_complete = d->guest_composition = d->guest_public_esi = 1;
    if (!d->url || !d->site || !d->host || !d->selection_scope || !d->selection_policy || !d->wordpress_policy || !d->guest_key || !d->selection_rules || !d->selection_actions ||
        !d->guest_policy || !d->guest_epoch || !d->guest_canonical ||
        !delivery_copy_header(ctx->http_req,H_Cookie,&d->cookie) || !delivery_copy_header(ctx->http_req,H_Accept_Encoding,&d->encoding)) {
        free(ticket); return -1;
    }
    for (unsigned i = 0; i < 6; ++i) if (!delivery_copy_header(ctx->http_req,conditional_headers[i],&d->conditional[i])) { free(ticket); return -1; }
    entry = calloc(1,sizeof(*entry));
    if (!entry) { free(ticket); return -1; }
    pthread_mutex_lock(&lock);
    if (serial == UINT64_MAX) { pthread_mutex_unlock(&lock); free(entry); free(ticket); return -1; }
    entry->key = ++serial; entry->delivery = d; entry->next = buckets[entry->key%BUCKETS];
    buckets[entry->key%BUCKETS] = entry; ++live; d->association.key = entry->key; d->association.owner = entry;
    pthread_mutex_unlock(&lock);
    snprintf(d->request_id,sizeof(d->request_id),"%" PRIu64,entry->key);
    if (!public_seed_capture(ctx,d)) { free(ticket); return -1; }
    if (!d->public_seed) {
        /* Registration can change between the metadata lookup and this
         * actor capture. Its deliberate decline retains validated legacy ESI;
         * it is not an allocation or upstream failure. */
        free(ticket); priv->priv = NULL; priv->methods = NULL;
        delivery_fini(ctx,d); return 0;
    }
    struct public_seed_context *s = d->public_seed;
    s->hot = s->parsed = 1; s->ticket = ticket; memcpy(s->parent_manifest,manifest,65);
    int parsed = delivery_fragment_batch_parse_scoped(ticket,strlen(ticket),key,s->scope,&s->plan);
    { volatile unsigned char *wipe = key; unsigned i; for (i = 0; i < 32; ++i) wipe[i] = 0; }
    if (!parsed || !s->plan->public_scope) return -1;
    unsigned count = 0;
    for (const struct delivery_fragment_request *row = s->plan->requested; row; row = row->next) {
        if (count == UINT_MAX) return -1;
        ++count;
    }
    if (ctx->req->restarts > UINT_MAX-4 || count > (UINT_MAX-ctx->req->restarts-4)/3 ||
        !delivery_request_restarts(ctx,ctx->req->restarts+3*count+4)) {
        priv->priv = NULL; priv->methods = NULL; delivery_fini(ctx,d);
        return 0; /* Keep the ordinary validated ESI path before any dispatch. */
    }
    g->public_seed_owner = d;
    if (s->fragment_cache_disabled) {
        /* A hot raw skeleton has no right to reuse any retained child body
         * while OFF. Ask the existing signed producer for all rows once. */
        for (const struct delivery_fragment_request *row = s->plan->requested; row; row = row->next) {
            if (!public_seed_missing(s)) return -1;
            ++s->index;
        }
        return public_seed_batch(ctx,d);
    }
    s->probe = s->plan->requested;
    return public_seed_queue(ctx,d,PS_PROBE_QUEUED);
}

static int public_seed_missing(struct public_seed_context *s) {
    size_t before = s->missing ? strlen(s->missing) : 0;
    char index[32], *grown;
    int n = snprintf(index,sizeof(index),"%s%zu",before ? "," : "",s->index);
    if (n <= 0 || (size_t)n >= sizeof(index) || before > SIZE_MAX-(size_t)n-1) return 0;
    grown = realloc(s->missing,before+(size_t)n+1);
    if (!grown) return 0;
    memcpy(grown+before,index,(size_t)n+1); s->missing = grown; return 1;
}
static int public_seed_batch(VRT_CTX, struct continuation *d) {
    struct public_seed_context *s = d->public_seed;
    const struct reuse_scope *owner;
    size_t length;
    char *route = NULL;
    int current, configured;
    pthread_mutex_lock(&lock);
    owner = reuse_scope_find(d->site,d->host,s->scope);
    current = public_seed_current(d);
    configured = current && owner && owner->fragment_route && *owner->fragment_route;
    if (configured) route = strdup(owner->fragment_route);
    pthread_mutex_unlock(&lock);
    if (!current) return public_seed_restart_current(ctx,d);
    if (!route) {
        d->failed = 1; /* vcl_synth may revisit this owner; never retry the allocation there. */
        VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache public seed batch rejected: %s",
            configured ? "route-allocation" : "route-unavailable");
        return -1;
    }
    length = strlen(route)+strlen(s->ticket)+strlen(s->missing)+80;
    s->operation = malloc(length);
    if (!s->operation) { free(route); return -1; }
    snprintf(s->operation,length,"%s?ultracache_fragment_delivery=%s&ultracache_fragment_subset=%s",route,s->ticket,s->missing);
    free(route);
    if (!delivery_fragment_batch_select(s->plan,s->ticket,s->missing)) return -1;
    d->fragment_batch = s->plan; s->plan = NULL;
    free(d->body); d->body = NULL; d->length = d->capacity = 0;
    return public_seed_queue(ctx,d,PS_BATCH_QUEUED);
}

VCL_INT vmod_public_seed_deliver(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    struct public_seed_context *s = d ? d->public_seed : NULL;
    const char *uri = ctx->http_req->hd[HTTP_HDR_URL].b;
    int current;
    if (inventory_probe_deliver(ctx) || inventory_fetch_deliver(ctx) || copy_encode_deliver(ctx)) return 0;
    /* Commit before scp_deliver strips internal publication receipts. */
    if (!ctx->req->esi_level && source_retention_filling(d)) return source_retention_finish(ctx,d);
    if (!s || ctx->req->esi_level || (s->phase != PS_PROBE && s->phase != PS_FILL && s->phase != PS_BATCH)) return 0;
    if (d->failed || ctx->req->restarts != s->expected_restart ||
        !delivery_header_equals(ctx->http_req,H_Host,d->host) || strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET")) return -1;
    if (s->phase == PS_PROBE) {
        if (!s->probe || strcmp(uri,s->probe->url)) return -1;
        /* Lookup-only synthetic204 is not an origin response. Busy, stale and
         * hit-for-pass all count as missing; no worker waits on a dependency. */
        if (http_GetStatus(ctx->http_resp) != 200 || VRT_r_obj_uncacheable(ctx) || VRT_r_obj_ttl(ctx) <= 0)
            if (!public_seed_missing(s)) return -1;
        s->probe = s->probe->next; ++s->index;
        if (s->probe) return public_seed_queue(ctx,d,PS_PROBE_QUEUED);
        if (s->missing) return public_seed_batch(ctx,d);
        pthread_mutex_lock(&lock); current = public_seed_current(d); pthread_mutex_unlock(&lock);
        if (!current) return public_seed_restart_current(ctx,d);
        return public_seed_queue(ctx,d,PS_RETURN);
    }
    if (s->phase == PS_BATCH) {
        struct delivery_fragment_results *results = NULL;
        if (strcmp(uri,s->operation) || !d->complete || http_GetStatus(ctx->http_resp) != 200 ||
            !delivery_fragment_envelope_parse_v1(d->body,d->length,d->request_id,s->operation,d->fragment_batch,&results)) return -1;
        s->rows = results->public_rendered; results->public_rendered = NULL;
        /* Keep an already attempted provider's typed failure for this TOP.
         * A later ESI child must not execute that same failed render again. */
        for (struct delivery_fragment_failure *f = results->public_failed; f; f = f->next)
            VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache public seed row rejected: status=%u code=%s",f->status,f->code);
        s->failed = results->public_failed; results->public_failed = NULL;
        delivery_fragment_results_free(results);
        delivery_fragment_batch_free(d->fragment_batch); d->fragment_batch = NULL;
        d->phase = D_RETURN; /* The batch capture ended; fills are virtual bytes, never envelopes. */
        free(d->body); d->body = NULL; d->length = d->capacity = 0;
        s->cursor = s->rows;
        for (struct delivery_fragment *f = s->rows; f; f = f->next)
            if (s->fragment_cache_disabled) f->cache_ttl = f->cache_deadline = 0;
            else if (f->cache_ttl) f->cache_deadline = fmin(f->cache_deadline,d->prepare_response_time+(double)f->cache_ttl);
    } else {
        if (!s->cursor || strcmp(uri,s->cursor->url)) return -1;
        if (http_GetStatus(ctx->http_resp) != 200)
            VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache public seed fill failed: status=%u",http_GetStatus(ctx->http_resp));
        s->cursor = s->cursor->next;
        s->fill_repaired = 0;
    }
    pthread_mutex_lock(&lock); current = public_seed_current(d); pthread_mutex_unlock(&lock);
    if (!current) {
        /* The normal public child route gets a current render. Do not retain
         * even TTL0 bytes from an operation revoked by a real purge. */
        delivery_free_fragments(s->rows); s->rows = s->cursor = NULL;
        return public_seed_restart_current(ctx,d);
    }
    while (s->cursor && (!s->cursor->cache_ttl || s->cursor->cache_deadline <= VTIM_real())) s->cursor = s->cursor->next;
    return public_seed_queue(ctx,d,s->cursor ? PS_FILL_QUEUED : PS_RETURN);
}

/* A receipt closes the narrow race between the final VFP validation and the
 * engine's insertion. Revoking pending work never expires committed unrelated
 * objects. Unknown/aborted receipts cannot masquerade as ordinary public HITs. */
VCL_BOOL vmod_public_seed_hit(VRT_CTX, VCL_STRING site, VCL_STRING host, VCL_STRING token) {
    const struct public_declaration *p;
    const struct public_fill_receipt *r;
    const struct reuse_scope *owner;
    int valid = 1;
    if (inventory_probe_hit(ctx) < 0) return 0;
    if (!token) return 1;
    if (!site || !host) return 0;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(site,host,ctx->http_req->hd[HTTP_HDR_URL].b);
    owner = p ? reuse_scope_find(site,host,p->scope) : NULL;
    for (r = p ? p->public_fills : NULL; r; r = r->next) if (!strcmp(r->token,token)) break;
    valid = r && (r->state == 1 || (!r->state && r->revision == p->public_fill_revision));
    /* A mixed parent produced while ON cannot freeze expanded private output
     * after OFF. Only positive canonical pure-parent evidence permits reuse.
     * This is a new lookup, not retirement of an already selected response. */
    if (valid && owner && owner->fragment_cache_disabled && !r->pure_parent && !r->raw_source) valid = 0;
    pthread_mutex_unlock(&lock);
#ifdef UC_NATIVE_PRIVATE_REUSE
    /* Expire only this revoked object, never all Vary siblings/the hash head.
     * A later ordinary lookup can therefore refill it instead of repeatedly
     * passing while a dead owner's fresh-but-revoked object remains retained. */
    if (!valid && ctx->req->objcore) HSH_Kill(ctx->req->objcore);
#endif
    return valid;
}

VCL_INT vmod_public_seed_repair(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    struct public_seed_context *s = d ? d->public_seed : NULL;
    if (!s || ctx->req->esi_level) return 0;
    if (s->phase == PS_DONE && ctx->req->restarts == s->return_restart &&
        !strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") &&
        !strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,d->url) &&
        delivery_header_equals(ctx->http_req,H_Host,d->host))
        return public_seed_restart_current(ctx,d);
    if (s->phase == PS_PROBE) return 2; /* actual revoked HIT is a lookup MISS */
    if (s->phase != PS_FILL || !s->cursor || s->fill_repaired ||
        strcmp(s->cursor->url,ctx->http_req->hd[HTTP_HDR_URL].b)) return -1;
    s->fill_repaired = 1;
    /* One normal hash/Vary retry after killing this exact revoked object. A
     * concurrent fresh replacement is preserved; never force-miss a valid HIT. */
    return public_seed_queue(ctx,d,PS_FILL_QUEUED);
}
