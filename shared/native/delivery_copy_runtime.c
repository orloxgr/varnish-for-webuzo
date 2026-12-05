/* SPDX-License-Identifier: GPL-3.0-or-later
 * Owned expanded COPY binding and identity VDP. No new VCC entry,
 * application wire, JavaScript semantics or shared expanded object storage.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
struct delivery_copy_binding {
    size_t occurrence;
    struct delivery_public_view *view;
    const struct delivery_fragment *fragment;
    char generation[65], authority[65], sha256[65];
};
struct delivery_copy_state {
    struct delivery_copy_program *program;
    struct delivery_copy_state *original; /* complete current fallback/authority, never shared */
    struct delivery_script_projection *projection; /* owned only after successful native binding */
    char projection_digest[65];
    struct delivery_copy_binding *bindings;
    size_t binding_count;
    struct req *request;
    char *cookie;
    char policy[65];
    char *raw_encoding, *working_encoding;
    char raw_encoding_hash[65];
    unsigned negotiated, gzip_output, encoding_attempted, encoding_inflight, virtual_fetches, source_complete, encoded_complete;
    unsigned char *encoded_body;
    size_t encoded_length;
    char encoded_sha256[65], encode_receipt[65];
    VCL_BACKEND encode_backend;
    unsigned restart, installed, initialized, emitted, ended;
};
static const char delivery_copy_token;
static void delivery_copy_state_free(struct delivery_copy_state *s) {
    size_t i;
    if (!s) return;
    for (i = 0; i < s->binding_count; ++i) delivery_public_view_free(s->bindings[i].view);
    free(s->bindings); free(s->cookie); free(s->raw_encoding); free(s->working_encoding); free(s->encoded_body);
    delivery_copy_free(s->program); delivery_script_projection_free(s->projection);
    delivery_copy_state_free(s->original); free(s);
}
static int delivery_copy_active(VRT_CTX) {
    const struct vmod_priv *priv = VRT_priv_top_get(ctx,&delivery_copy_token);
    const struct continuation *d = priv ? priv->priv : NULL;
    return d && d->copy_state && d->copy_state->installed && d->copy_state->request == ctx->req;
}
static int copy_private_owned(const struct continuation *d, size_t index, const struct delivery_fragment *f) {
    const struct delivery_fragment *owned;
    if (!d || d->failed || !d->public_inventory || index >= d->public_inventory->count || !f || f->public_seed ||
        !inventory_manifest_boundary_current((void *)d,&d->public_inventory->nodes[index]) ||
        strcmp(d->public_inventory->nodes[index].url,f->url)) return 0;
    for (owned = d->fragments; owned && owned != f; owned = owned->next) {}
    return owned != NULL; /* accepted same-TOP prepare result, not a URL-derived body */
}
static int copy_range_output(const struct delivery_public_view *v, size_t offset, size_t length) {
    size_t i, cursor = offset;
    if (!v || offset > v->length || length > v->length-offset) return 0;
    for (i = 0; i < v->extent_count && length; ++i) {
        const struct delivery_view_extent *e = &v->extents[i];
        if (cursor < e->offset || cursor >= e->offset+e->length) continue;
        if (!e->output) return 0;
        size_t count = e->offset+e->length-cursor;
        if (count > length) count = length;
        cursor += count; length -= count;
    }
    return length == 0;
}
static inline int delivery_copy_begin(VRT_CTX, struct continuation *d, const char *policy) {
    char context[65];
    struct delivery_copy_state *s;
    if (!d || d->copy_state || ctx->req->esi_level || !delivery_inventory_manifest_context(ctx,d,context) ||
        !(s = calloc(1,sizeof(*s)))) return 0;
    s->program = delivery_copy_new(context,policy);
    if (!s->program) { free(s); return 0; }
    memcpy(s->policy,policy,65);
    d->copy_state = s; return 1;
}
static inline int delivery_copy_bind(VRT_CTX, struct continuation *d, size_t index,
    const struct delivery_fragment *fragment, size_t *unit) {
    struct delivery_copy_state *s = d ? d->copy_state : NULL;
    struct delivery_copy_binding binding, *grown;
    const struct delivery_inventory_occurrence *o;
    const void *body;
    size_t length;
    unsigned private_unit;
    (void)ctx;
    if (!s || s->program->sealed || index >= d->public_inventory->count ||
        s->binding_count >= SIZE_MAX/sizeof(*grown)) return 0;
    memset(&binding,0,sizeof(binding)); binding.occurrence = index; o = &d->public_inventory->nodes[index];
    private_unit = o->kind == INVENTORY_PRIVATE_BOUNDARY;
    if (private_unit) {
        struct VSHA256Context hash;
        if (!copy_private_owned(d,index,fragment)) return 0;
        binding.fragment = fragment; body = fragment->html; length = fragment->length;
        memcpy(binding.authority,o->boundary,65);
        VSHA256_Init(&hash);
        reuse_hash_lp(&hash,"uc-private-copy-generation-internal-v1",sizeof("uc-private-copy-generation-internal-v1")-1);
        reuse_hash_lp(&hash,d->request_id,strlen(d->request_id)); reuse_hash_lp(&hash,o->boundary,64);
        char number[32]; int n = snprintf(number,sizeof(number),"%zu",index);
        reuse_hash_lp(&hash,number,(size_t)n); inventory_native_hex(&hash,binding.generation);
    } else {
        if (fragment || o->kind != INVENTORY_PUBLIC || !delivery_inventory_public_view(d->public_inventory,index,&binding.view)) return 0;
        body = binding.view->body; length = binding.view->length;
        memcpy(binding.generation,binding.view->generation,65); memcpy(binding.authority,o->source->authority,65);
    }
    if (!delivery_selection_digest(body,length,binding.sha256) ||
        !(grown = realloc(s->bindings,(s->binding_count+1)*sizeof(*grown)))) {
        delivery_public_view_free(binding.view); return 0;
    }
    s->bindings = grown;
    if (!delivery_copy_unit_add(s->program,index,private_unit,body,length,binding.generation,binding.authority,unit)) {
        delivery_public_view_free(binding.view); return 0;
    }
    s->bindings[s->binding_count++] = binding; return 1;
}
static inline int delivery_copy_span(struct continuation *d, size_t unit, size_t offset, size_t length, const char *sha256) {
    struct delivery_copy_state *s = d ? d->copy_state : NULL;
    if (!s || unit >= s->binding_count ||
        (s->bindings[unit].view && !copy_range_output(s->bindings[unit].view,offset,length))) return 0;
    return delivery_copy_append(s->program,unit,offset,length,sha256);
}
static int delivery_copy_state_current(VRT_CTX, struct continuation *d, const struct delivery_copy_state *s) {
    char context[65], sha256[65];
    const char *site, *host, *cookie = NULL;
    size_t i;
    if (!d || !s || d->failed || d->phase != D_DELIVERED || ctx->req->esi_level ||
        !http_GetHdr(ctx->http_req,h_adapter_site,&site) || strcmp(site,d->site) ||
        !http_GetHdr(ctx->http_req,H_Host,&host) || strcmp(host,d->host) ||
        strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") || strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,d->url) ||
        strcmp(s->policy,s->program->policy) || !delivery_copy_valid(s->program) ||
        (!s->original && s->binding_count != s->program->unit_count) ||
        !delivery_inventory_manifest_context(ctx,d,context) || strcmp(context,s->program->context)) return 0;
    http_GetHdr(ctx->http_req,H_Cookie,&cookie);
    if (s->installed && (s->request != ctx->req || s->restart != ctx->req->restarts ||
        (s->cookie && cookie ? strcmp(s->cookie,cookie) : s->cookie != cookie))) return 0;
    if (s->negotiated && !copy_negotiation_current(ctx,s)) return 0;
    if (s->gzip_output && (s->installed || s->encoded_complete) &&
        (!s->encoded_complete || !delivery_selection_digest(s->encoded_body,s->encoded_length,sha256) ||
         strcmp(sha256,s->encoded_sha256))) return 0;
    if (s->original) return script_projection_current(ctx,d,s);
    for (i = 0; i < s->binding_count; ++i) {
        const struct delivery_copy_unit *u = &s->program->units[i];
        const struct delivery_copy_binding *b = &s->bindings[i];
        if (u->occurrence != b->occurrence || strcmp(u->generation,b->generation) ||
            strcmp(u->authority,b->authority) || strcmp(u->sha256,b->sha256)) return 0;
        if (b->fragment) {
            if (!u->private_unit || !copy_private_owned(d,u->occurrence,b->fragment) ||
                b->fragment->length != u->length || !delivery_selection_digest((const unsigned char *)b->fragment->html,u->length,sha256) ||
                strcmp(sha256,u->sha256)) return 0;
        } else if (u->private_unit || u->occurrence >= d->public_inventory->count ||
            !b->view || u->length != b->view->length ||
            strcmp(u->generation,d->public_inventory->nodes[u->occurrence].source->generation)) return 0;
    }
    for (i = 0; i < s->program->step_count; ++i) {
        const struct delivery_copy_step *step = &s->program->steps[i];
        const struct delivery_public_view *v = s->bindings[step->unit].view;
        if (v && !copy_range_output(v,step->offset,step->length)) return 0;
    }
    return 1;
}
static int delivery_copy_current(VRT_CTX, struct continuation *d) {
    return delivery_copy_state_current(ctx,d,d ? d->copy_state : NULL);
}
/* Parent document headers remain authoritative. Only real issuer fields from
 * acquired occurrences are appended, in canonical tree order, never COPY order.
 * Stage the full header set before replacing the actual response. */
static int copy_occurrence_headers(VRT_CTX, struct continuation *d, struct http *candidate, size_t parent) {
    size_t i;
    for (i = 1; i < d->public_inventory->count; ++i) if (d->public_inventory->nodes[i].parent == parent) {
        const struct inventory_fetch_result *r;
        const struct fields *f;
        for (r = d->inventory_results; r && r->index != i; r = r->next) {}
        if (r) {
            if (!r->complete || !r->headers_complete || !r->approved) return 0;
            for (f = r->headers; f; f = f->next) if (delivery_header_name(f->line,"Set-Cookie") || delivery_header_name(f->line,"Set-Cookie2")) {
                const char *line = WS_Copy(ctx->ws,f->line,-1);
                if (!line || candidate->nhd >= candidate->shd) return 0;
                http_SetHeader(candidate,line);
            }
        }
        if (!copy_occurrence_headers(ctx,d,candidate,i)) return 0;
    }
    return 1;
}
static int delivery_copy_headers(VRT_CTX, struct continuation *d) {
    unsigned bytes = HTTP_estimate(ctx->http_resp->shd);
    void *memory = WS_Alloc(ctx->ws,bytes);
    struct http *candidate;
    if (!memory) return 0;
    candidate = HTTP_create(memory,ctx->http_resp->shd,bytes);
    HTTP_Setup(candidate,ctx->ws,ctx->vsl,SLT_RespMethod); HTTP_Clone(candidate,ctx->http_resp);
    http_Unset(candidate,H_Content_Length); http_Unset(candidate,H_Content_Encoding); http_Unset(candidate,H_ETag);
    http_Unset(candidate,H_Last_Modified); http_Unset(candidate,H_Accept_Ranges); http_Unset(candidate,H_Content_Range);
    http_Unset(candidate,HDR("Digest")); http_Unset(candidate,HDR("Content-Digest")); http_Unset(candidate,HDR("Repr-Digest"));
    http_Unset(candidate,H_Age);
    http_ForceHeader(candidate,H_Cache_Control,"private, no-store");
    http_ForceHeader(candidate,h_surrogate_control,"no-store");
    if (d->copy_state->gzip_output) http_ForceHeader(candidate,H_Content_Encoding,"gzip");
    if (d->copy_state->negotiated) RFC2616_Vary_AE(candidate);
    /* cnt_transmit read the old C-L before filter init. Supply the final value
     * even if its later reuse branch observes equal old/new lengths. */
    http_PrintfHeader(candidate,"Content-Length: %zu",d->copy_state->gzip_output
        ? d->copy_state->encoded_length : d->copy_state->program->length);
    if (!copy_occurrence_headers(ctx,d,candidate,0) || WS_Overflowed(ctx->ws) || !delivery_copy_current(ctx,d)) return 0;
    HTTP_Clone(ctx->http_resp,candidate); return 1;
}
static inline int delivery_copy_install_identity(VRT_CTX, struct continuation *d) {
    struct delivery_copy_state *s = d ? d->copy_state : NULL;
    struct vmod_priv *slot;
    const char *encoding = NULL, *cookie = NULL;
    /* Scoped identity prototype. General negotiation/native gzip uses its own
     * later qualification; do not silently claim support for identity;q=0. */
    http_GetHdr(ctx->http_req,H_Accept_Encoding,&encoding);
    if (!s || s->installed || encoding || http_GetStatus(ctx->http_resp) != 200 || s->program->length > INT64_MAX ||
        !delivery_copy_current(ctx,d)) return 0;
    slot = VRT_priv_top(ctx,&delivery_copy_token); if (!slot || slot->priv) return 0;
    http_GetHdr(ctx->http_req,H_Cookie,&cookie);
    if (cookie && !(s->cookie = strdup(cookie))) return 0;
    s->request = ctx->req; s->restart = ctx->req->restarts; s->installed = 1; slot->priv = d;
    VRT_l_resp_filters(ctx,NULL,TOSTRAND("uc_expanded_copy")); return 1;
}
static int v_matchproto_(vdp_init_f)
delivery_copy_init(VRT_CTX, struct vdp_ctx *vdc, void **priv) {
    const struct vmod_priv *slot = VRT_priv_top_get(ctx,&delivery_copy_token);
    struct continuation *d = slot ? slot->priv : NULL;
    const char *encoding = NULL;
    http_GetHdr(ctx->http_req,H_Accept_Encoding,&encoding);
    if (!delivery_copy_active(ctx) || d->copy_state->initialized || http_GetStatus(ctx->http_resp) != 200 ||
        (!d->copy_state->negotiated && encoding) || !delivery_copy_current(ctx,d) || !delivery_copy_headers(ctx,d)) return -1;
    d->copy_state->initialized = 1;
    *vdc->clen = (intmax_t)(d->copy_state->gzip_output ? d->copy_state->encoded_length : d->copy_state->program->length);
    *priv = d->copy_state; return 0;
}
static int delivery_copy_sink(void *context, const void *body, size_t length) {
    struct vdp_ctx *vdc = context;
    while (length) {
        size_t count = length > SSIZE_MAX ? SSIZE_MAX : length;
        if (VDP_bytes(vdc,VDP_NULL,body,(ssize_t)count)) return 0;
        body = (const unsigned char *)body+count; length -= count;
    }
    return 1;
}
static int v_matchproto_(vdp_bytes_f)
delivery_copy_bytes(struct vdp_ctx *vdc, enum vdp_action action, void **priv, const void *body, ssize_t length) {
    struct delivery_copy_state *s = *priv;
    (void)body; (void)length;
    if (!s->emitted) {
        if (s->gzip_output ? !delivery_copy_sink(vdc,s->encoded_body,s->encoded_length)
            : !delivery_copy_emit(s->program,delivery_copy_sink,vdc)) return -1;
        s->emitted = 1;
    }
    if (action == VDP_END && !s->ended) { s->ended = 1; return VDP_bytes(vdc,VDP_END,NULL,0); }
    return 0;
}
static int v_matchproto_(vdp_fini_f)
delivery_copy_fini(struct vdp_ctx *vdc, void **priv) { (void)vdc; *priv = NULL; return 0; }
static const struct vdp delivery_copy_filter = {
    .name = "uc_expanded_copy", .init = delivery_copy_init, .bytes = delivery_copy_bytes, .fini = delivery_copy_fini,
};
#else
static void delivery_copy_state_free(struct delivery_copy_state *s) { (void)s; }
static int delivery_copy_active(VRT_CTX) { (void)ctx; return 0; }
#endif
