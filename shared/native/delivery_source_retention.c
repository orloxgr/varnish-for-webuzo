/* SPDX-License-Identifier: GPL-3.0-or-later
 * Same-operation pure source publication. The selected owner bundle stays in
 * its original continuation fields; this side effect never renders a provider.
 */
static struct public_fill_receipt *source_retention_receipt(const struct continuation *d) {
    const struct source_retention *s = d ? d->source_retention : NULL;
    struct public_declaration *p = s ? public_declaration(d->site,d->host,d->selection_scope) : NULL;
    struct public_fill_receipt *r;
    for (r = p ? p->public_fills : NULL; r; r = r->next)
        if (r->raw_source && !strcmp(r->token,s->receipt)) return r;
    return NULL;
}
/* Caller holds the publication/invalidation lock. No private-tag dependency. */
static int source_retention_current(const struct continuation *d) {
    const struct source_retention *s = d ? d->source_retention : NULL;
    const struct public_declaration *p = s ? public_declaration(d->site,d->host,d->selection_scope) : NULL;
    const struct public_fill_receipt *r = source_retention_receipt(d);
    int source_current = s && (s->warm_parent
        ? !d->inline_requested && d->warm_parent_only && !d->guest_complete &&
          d->source_stage == SOURCE_COMPLETE && d->selection && d->selection->source_only &&
          d->public_parent && d->source_manifest && d->manifest &&
          !strcmp(d->source_generation,d->public_parent->generation) &&
          !strcmp(d->source_manifest,d->manifest) && s->deadline == d->source_deadline
        : s->source && s->source->source_only && s->source->parent);
    return (!d || !d->completed_publication || (d->completed_publication->phase == 2 &&
        completed_publication_current_locked(d))) &&
        s && source_current && p && p->parent_enabled && p->source_retention &&
        public_declaration_for_url(d->site,d->host,d->url) == p &&
        p->identity == s->declaration_identity && p->public_fill_revision == s->revision &&
        !strcmp(public_registry_epoch,s->epoch) && !strcmp(p->wordpress_policy,d->wordpress_policy) &&
        !d->source_declined && !d->source_unstable && r && r->state != 2 &&
        s->deadline > VTIM_real();
}
static void source_retention_free(struct continuation *d) {
    struct source_retention *s = d->source_retention;
    struct public_fill_receipt *r;
    if (!s) return;
    pthread_mutex_lock(&lock);
    r = source_retention_receipt(d);
    if (r && !r->state) { r->state = 2; r->deadline = VTIM_real(); }
    pthread_mutex_unlock(&lock);
    delivery_selection_free(s->source); free(s); d->source_retention = NULL;
}
static int source_retention_capture(VRT_CTX, struct continuation *d) {
    struct source_retention *s;
    struct public_fill_receipt *r;
    struct public_declaration *p;
    char identity[128];
    int warm = !d->inline_requested && vmod_guest_warm_public_result(ctx) &&
        (d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER);
    source_retention_free(d);
    d->source_frame_version = 0;
    pthread_mutex_lock(&lock);
    p = public_declaration(d->site,d->host,d->selection_scope);
    if (!p || !p->parent_enabled || !p->source_retention ||
        (!d->inline_requested && !(warm && public_policy(p->javascript_policy)))) {
        pthread_mutex_unlock(&lock); return 1;
    }
    s = calloc(1,sizeof(*s)); r = calloc(1,sizeof(*r));
    if (!s || !r || serial == UINT64_MAX) { free(s); free(r); pthread_mutex_unlock(&lock); return 1; }
    snprintf(identity,sizeof(identity),"raw-source-v1/%s/%" PRIu64,public_registry_epoch,++serial);
    if (!delivery_selection_digest((const unsigned char *)identity,strlen(identity),s->receipt)) {
        free(s); free(r); pthread_mutex_unlock(&lock); return 1;
    }
    s->declaration_identity = p->identity; s->revision = p->public_fill_revision;
    /* Warm already owns both real snapshot fills. This mode owns receipt
     * metadata only; never alias its parent body or enter the inline restart. */
    s->warm_parent = warm;
    d->source_frame_version = public_policy(p->javascript_policy) ? 1 : 0;
    memcpy(s->epoch,public_registry_epoch,65);
    struct public_fill_receipt **at = &p->public_fills;
    while (*at) {
        struct public_fill_receipt *old = *at;
        if (old->state && old->deadline <= VTIM_real()) { *at = old->next; public_fill_receipt_free(old); }
        else at = &old->next;
    }
    memcpy(r->token,s->receipt,65); r->revision = s->revision; r->raw_source = 1;
    r->next = p->public_fills; p->public_fills = r; d->source_retention = s;
    pthread_mutex_unlock(&lock); return 1;
}
static int source_retention_begin(VRT_CTX, struct continuation *d) {
    struct source_retention *s = d->source_retention;
    struct guest_request *g = guest_context(ctx);
    int current;
    if (!s || s->phase != 1) return 0;
    pthread_mutex_lock(&lock); current = source_retention_current(d); pthread_mutex_unlock(&lock);
    if (!current || ctx->req->max_restarts == UINT_MAX || ctx->req->restarts == UINT_MAX ||
        !delivery_request_restarts(ctx,ctx->req->max_restarts+1)) {
        s->phase = 4;
        VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache raw source retention: admission-declined"); return 0;
    }
    if (!delivery_restore(ctx,d)) { s->phase = 4; return 0; }
    s->restart = ctx->req->restarts; s->guest_disabled = g ? g->disabled : 1;
    if (g) g->disabled = 1;
    s->phase = 2;
    http_ForceHeader(ctx->http_req,h_key,d->request_id);
    http_Unset(ctx->http_req,H_Accept_Encoding);
    for (unsigned i = 0; i < 6; ++i) http_Unset(ctx->http_req,conditional_headers[i]);
    VRT_l_req_hash_always_miss(ctx,1);
    return 1; /* Same original-route hash; only the backend is virtual. */
}
/* Called under the backend association lock. */
static int source_retention_backend(VRT_CTX, struct continuation *d, struct task *task) {
    task->source_retention_backend = 1;
    struct vmod_priv *filter = VRT_priv_task(ctx,&filter_task_token);
    if (!filter) { VRT_fail(ctx,"Raw source association unavailable"); return 0; }
    filter->priv = &task->key;
    http_ForceHeader(ctx->http_bereq,h_version,"1");
    http_ForceHeader(ctx->http_bereq,h_phase,"parent-snapshot");
    http_ForceHeader(ctx->http_bereq,h_request,d->request_id);
    http_ForceHeader(ctx->http_bereq,h_original,d->url);
    return 1;
}
static void source_retention_response(VRT_CTX) {
    const struct vmod_priv *priv = VRT_priv_task_get(ctx,&filter_task_token);
    struct handoff *entry;
    struct continuation *d;
    double remaining;
    pthread_mutex_lock(&lock);
    entry = priv && priv->priv ? delivery_entry(*(uint64_t *)priv->priv) : NULL;
    d = entry ? entry->delivery : NULL;
    if (source_retention_filling(d) || (d && d->source_retention &&
        d->source_retention->warm_parent && d->warm_parent_only && d->snapshot_mode)) {
        remaining = fmax(0,d->source_retention->deadline-VTIM_real());
        if (!source_retention_current(d) ||
            (d->completed_publication && !completed_publication_vary_current_locked(ctx,d)) ||
            http_GetStatus(ctx->http_beresp) != 200 ||
            http_CountHdr(ctx->http_beresp,H_Set_Cookie) || http_CountHdr(ctx->http_beresp,h_set_cookie2)) {
            VRT_l_beresp_uncacheable(ctx,1); VRT_l_beresp_ttl(ctx,0);
        } else if (VRT_r_beresp_ttl(ctx) > remaining) VRT_l_beresp_ttl(ctx,remaining);
    }
    pthread_mutex_unlock(&lock);
}
static int source_retention_finish(VRT_CTX, struct continuation *d) {
    struct source_retention *s = d->source_retention;
    struct public_fill_receipt *r;
    int valid;
    pthread_mutex_lock(&lock);
    r = source_retention_receipt(d);
    valid = source_retention_current(d) && http_GetStatus(ctx->http_resp) == 200 &&
        !VRT_r_obj_uncacheable(ctx) && VRT_r_obj_ttl(ctx) > 0 &&
        delivery_header_equals(ctx->http_resp,HDR("X-SCP-Public-Fill"),s->receipt);
    if (r) {
        /* Optional declaration failure withholds analysis authority, never the
         * independently valid ordinary raw-source publication. */
        if (valid) (void)source_manifest_receipt_capture(ctx,d,r);
        r->state = valid ? 1 : 2; r->deadline = valid ? s->deadline : VTIM_real();
    }
    s->stored = valid; s->phase = 3;
    pthread_mutex_unlock(&lock);
    VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache raw source retention: %s",valid ? "stored" : "publication-declined");
    return 1; /* Intercept before ESI/cookies reach the browser. */
}
/* Actual authenticated Warm parent delivery, after its existing native fill.
 * No additional fetch/store, and no authority over a prior cached object. */
static void source_retention_warm_finish(VRT_CTX, struct continuation *d) {
    struct source_retention *s = d->source_retention;
    struct public_fill_receipt *r;
    int valid;
    double ttl;
    const char *marker;
    if (!s || !s->warm_parent) return;
    pthread_mutex_lock(&lock);
    r = source_retention_receipt(d);
    ttl = VRT_r_obj_ttl(ctx);
    /* VCL removes internal fields from the response before this Warm branch.
     * The actual stored object, not a restored/browser header, owns the token. */
    marker = ctx->req->objcore ? HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Public-Fill")) : NULL;
    valid = vmod_guest_warm_public_result(ctx) && source_retention_current(d) &&
        d->phase == D_RECOVERY && d->recovery_received &&
        http_GetStatus(ctx->http_resp) == 200 && !VRT_r_obj_uncacheable(ctx) &&
        isfinite(ttl) && ttl > 0 && !http_CountHdr(ctx->http_resp,H_Set_Cookie) &&
        !http_CountHdr(ctx->http_resp,h_set_cookie2) &&
        marker && !strcmp(marker,s->receipt);
    if (r) {
        if (valid) (void)source_manifest_receipt_capture(ctx,d,r);
        r->state = valid ? 1 : 2;
        r->deadline = valid ? fmin(s->deadline,ctx->now+ttl) : VTIM_real();
    }
    s->stored = valid;
    pthread_mutex_unlock(&lock);
    VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache Warm source receipt: %s",valid ? "stored" : "publication-declined");
}
static int source_retention_resume(VRT_CTX, struct continuation *d) {
    struct source_retention *s = d->source_retention;
    struct guest_request *g = guest_context(ctx);
    if (ctx->req->restarts != s->restart+1 || !delivery_restore(ctx,d)) return 0;
    if (g) g->disabled = s->guest_disabled;
    ++d->restart;
    if (d->public_seed && d->public_seed->return_restart) ++d->public_seed->return_restart;
    s->phase = 4; VRT_l_req_hash_always_miss(ctx,0);
    return 1;
}
