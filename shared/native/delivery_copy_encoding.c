/* SPDX-License-Identifier: GPL-3.0-or-later
 * Request-owned native VFP encoding. No external origin, ESI, shared admission,
 * application wire or production caller. Identity has no additional fetch.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
struct copy_encode_frame {
    struct continuation *owner;
    struct req *child, *parent;
    VCL_BACKEND backend;
    unsigned woken, selected_restart;
    struct objcore *selected;
};
static const char copy_encode_token, copy_source_token;
static struct copy_encode_frame *copy_encode_frame(VRT_CTX) {
    const struct vmod_priv *priv = VRT_priv_top_get(ctx,&copy_encode_token);
    struct copy_encode_frame *f = priv ? priv->priv : NULL;
    return f && f->child == ctx->req ? f : NULL;
}
static int copy_encode_active(VRT_CTX) { return copy_encode_frame(ctx) != NULL; }
static void copy_raw_encoding_hash(const struct http *hp, char digest[65]) {
    struct VSHA256Context hash; unsigned i;
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-copy-request-encoding-v1",sizeof("uc-copy-request-encoding-v1")-1);
    for (i = HTTP_HDR_FIRST; i < hp->nhd; ++i)
        if (hp->hd[i].b && http_IsHdr(&hp->hd[i],H_Accept_Encoding))
            reuse_hash_lp(&hash,hp->hd[i].b,strlen(hp->hd[i].b));
    inventory_native_hex(&hash,digest);
}
/* Reuse the native token/q parser, including combined header fields. Keep the
 * immutable original request separate from native hash's normalized A-E. */
static int copy_encoding_choice(VRT_CTX, struct delivery_copy_state *s) {
    unsigned bytes = HTTP_estimate(ctx->http_req0->shd);
    void *memory = calloc(1,bytes);
    struct http *hp;
    const char *value = NULL;
    double gzip = 0, identity = 1, wildcard = 0;
    int choice = -1;
    if (!memory) return -2;
    hp = HTTP_create(memory,ctx->http_req0->shd,bytes); HTTP_Clone(hp,ctx->http_req0);
    http_CollectHdr(hp,H_Accept_Encoding);
    copy_raw_encoding_hash(ctx->http_req0,s->raw_encoding_hash);
    if (http_GetHdr(hp,H_Accept_Encoding,&value)) {
        s->raw_encoding = strdup(value); if (!s->raw_encoding) { free(memory); return -2; }
        if (http_GetHdrToken(hp,H_Accept_Encoding,"*",NULL,NULL)) wildcard = http_GetHdrQ(hp,H_Accept_Encoding,"*");
        if (http_GetHdrToken(hp,H_Accept_Encoding,"identity",NULL,NULL)) identity = http_GetHdrQ(hp,H_Accept_Encoding,"identity");
        else if (http_GetHdrToken(hp,H_Accept_Encoding,"*",NULL,NULL) && wildcard == 0) identity = 0;
        if (http_GetHdrToken(hp,H_Accept_Encoding,"gzip",NULL,NULL)) gzip = http_GetHdrQ(hp,H_Accept_Encoding,"gzip");
        else if (http_GetHdrToken(hp,H_Accept_Encoding,"x-gzip",NULL,NULL)) gzip = http_GetHdrQ(hp,H_Accept_Encoding,"x-gzip");
        else gzip = wildcard;
    }
    if (!cache_param->http_gzip_support) gzip = 0;
    /* Preserve native Varnish's server preference for acceptable gzip. */
    if (gzip > 0) choice = 1;
    else if (identity > 0) choice = 0;
    free(memory); return WS_Overflowed(ctx->ws) ? -2 : choice;
}
static int copy_negotiation_current(VRT_CTX, const struct delivery_copy_state *s) {
    char digest[65]; const char *working = NULL;
    copy_raw_encoding_hash(ctx->http_req0,digest); http_GetHdr(ctx->http_req,H_Accept_Encoding,&working);
    return !strcmp(digest,s->raw_encoding_hash) && (!s->gzip_output || cache_param->http_gzip_support) &&
        (working && s->working_encoding ? !strcmp(working,s->working_encoding) : working == s->working_encoding);
}
static int copy_encode_recv(VRT_CTX) {
    struct copy_encode_frame *f = copy_encode_frame(ctx);
    if (!f) return 0;
    if (!f->owner->copy_state->encoding_inflight || strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,f->owner->url)) return -1;
    http_ForceHeader(ctx->http_req,h_key,f->owner->request_id);
    http_Unset(ctx->http_req,H_Cookie); http_Unset(ctx->http_req,H_Authorization);
    http_Unset(ctx->http_req,h_private_key); http_Unset(ctx->http_req,HDR("X-SCP-Aggressive"));
    http_Unset(ctx->http_req,HDR("X-SCP-Aggressive-TTL"));
    VRT_l_req_backend_hint(ctx,f->backend); return 1; /* PASS, never a shared lookup. */
}
/* Same actor lock as the existing handoff association. Only the exact native
 * frontend frame stamps h_key after managed ingress erased browser copies. */
static int copy_encode_backend_locked(VRT_CTX, struct continuation *d, struct task *task) {
    struct vmod_priv *source;
    const char *host;
    if (!d || !d->copy_state || !d->copy_state->encoding_inflight) return 0;
    if (!http_GetHdr(ctx->http_bereq,H_Host,&host) || strcmp(host,d->host) ||
        strcmp(ctx->http_bereq->hd[HTTP_HDR_URL].b,d->url) || !ctx->bo->uncacheable) {
        VRT_fail(ctx,"COPY virtual fetch association rejected"); return -1;
    }
    source = VRT_priv_task(ctx,&copy_source_token);
    if (!source) { VRT_fail(ctx,"COPY source association unavailable"); return -1; }
    source->priv = &task->key; return 1;
}
/* The existing managed VCL branch assigns this exact backend and immediately
 * returns(fetch), so supported earlier backend overrides cannot bypass it. */
static VCL_BACKEND copy_encode_backend_source(VRT_CTX, struct task *task, VCL_BACKEND backend) {
    const struct handoff *entry; struct continuation *d; VCL_BACKEND result = NULL;
    pthread_mutex_lock(&lock); entry = delivery_entry(task->key); d = entry ? entry->delivery : NULL;
    if (d && d->copy_state && d->copy_state->encoding_inflight) {
        if (d->copy_state->encode_backend != backend || copy_encode_backend_locked(ctx,d,task) != 1)
            VRT_fail(ctx,"COPY owned virtual director mismatch");
        else result = backend;
    }
    pthread_mutex_unlock(&lock); return result;
}
static struct continuation *copy_backend_owner(VRT_CTX) {
    const struct vmod_priv *source = VRT_priv_task_get(ctx,&copy_source_token);
    const struct handoff *entry = source && source->priv ? delivery_entry(*(uint64_t *)source->priv) : NULL;
    struct continuation *d = entry ? entry->delivery : NULL;
    return d && d->copy_state && d->copy_state->encoding_inflight && !d->failed ? d : NULL;
}
static int copy_encode_gethdrs(VRT_CTX, VCL_BACKEND backend) {
    struct continuation *d;
    struct http_conn *htc;
    int owned = VRT_priv_task_get(ctx,&copy_source_token) != NULL, valid;
    if (!owned) return -2;
    htc = WS_Alloc(ctx->ws,sizeof(*htc)); if (!htc) return -1;
    INIT_OBJ(htc,HTTP_CONN_MAGIC); htc->ws = ctx->ws; htc->doclose = SC_NULL;
    htc->body_status = BS_TAKEN; htc->content_length = -1;
    pthread_mutex_lock(&lock); d = copy_backend_owner(ctx);
    valid = d && d->copy_state->encode_backend == backend && inventory_manifest_current_locked(d) && !d->copy_state->virtual_fetches;
    if (valid) {
        ++d->copy_state->virtual_fetches;
        http_PutResponse(ctx->http_beresp,"HTTP/1.1",200,"OK");
        http_ForceHeader(ctx->http_beresp,H_Content_Type,"text/html; charset=UTF-8");
        http_ForceHeader(ctx->http_beresp,H_Cache_Control,"private, no-store");
        http_ForceHeader(ctx->http_beresp,h_surrogate_control,"no-store");
        http_ForceHeader(ctx->http_beresp,HDR("X-SCP-Copy-Encode"),d->copy_state->encode_receipt);
    }
    pthread_mutex_unlock(&lock);
    if (!valid || WS_Overflowed(ctx->ws)) return -1;
    ctx->bo->htc = htc; VSLb(ctx->bo->vsl,SLT_VCL_Log,"COPY request-owned native encoding stage"); return 0;
}
static int copy_encode_response(VRT_CTX) {
    struct continuation *d; int valid;
    if (!VRT_priv_task_get(ctx,&copy_source_token)) return 0;
    pthread_mutex_lock(&lock); d = copy_backend_owner(ctx);
    valid = d && inventory_manifest_current_locked(d) && http_GetStatus(ctx->http_beresp) == 200;
    if (!valid)
        VRT_fail(ctx,"COPY encoding authority unavailable");
    pthread_mutex_unlock(&lock);
    if (!valid) return 1; /* An invalid encode association is never ordinary. */
    VRT_l_beresp_uncacheable(ctx,1); VRT_l_beresp_ttl(ctx,0); VRT_l_beresp_grace(ctx,0); VRT_l_beresp_keep(ctx,0);
    VRT_l_beresp_do_stream(ctx,0);
    http_Unset(ctx->http_beresp,H_Content_Encoding); http_Unset(ctx->http_beresp,H_Content_Length);
    VRT_l_beresp_filters(ctx,NULL,TOSTRAND("uc_copy_source gzip")); return 1;
}
struct copy_source_stream { uint64_t key; size_t step, offset, total; };
static enum vfp_status v_matchproto_(vfp_init_f)
copy_source_init(VRT_CTX, struct vfp_ctx *vc, struct vfp_entry *vfe) {
    const struct vmod_priv *source = VRT_priv_task_get(ctx,&copy_source_token);
    struct copy_source_stream *stream; struct continuation *d; int valid;
    (void)vc;
    if (!source || !source->priv || !(stream = calloc(1,sizeof(*stream)))) return VFP_ERROR;
    stream->key = *(uint64_t *)source->priv;
    pthread_mutex_lock(&lock); d = copy_backend_owner(ctx);
    valid = d && inventory_manifest_current_locked(d) && delivery_copy_valid(d->copy_state->program);
    pthread_mutex_unlock(&lock);
    if (!valid) { free(stream); return VFP_ERROR; }
    vfe->priv1 = stream; return VFP_OK;
}
static enum vfp_status copy_source_pull(struct vfp_ctx *vc, struct vfp_entry *vfe, void *body, ssize_t *length) {
    struct copy_source_stream *stream = vfe->priv1;
    struct handoff *entry; struct continuation *d;
    size_t written = 0, capacity; int valid, ended = 0;
    if (*length < 0 || !stream) return VFP_ERROR;
    capacity = (size_t)*length;
    pthread_mutex_lock(&lock); entry = delivery_entry(stream->key); d = entry ? entry->delivery : NULL;
    valid = d && d->copy_state && d->copy_state->encoding_inflight && inventory_manifest_current_locked(d);
    if (valid) {
        const struct delivery_copy_program *p = d->copy_state->program;
        while (stream->step < p->step_count && written < capacity) {
            const struct delivery_copy_step *s = &p->steps[stream->step];
            size_t count = s->length-stream->offset;
            if (count > capacity-written) count = capacity-written;
            if (count) memcpy((unsigned char *)body+written,p->units[s->unit].body+s->offset+stream->offset,count);
            written += count; stream->offset += count; stream->total += count;
            if (stream->offset == s->length) { ++stream->step; stream->offset = 0; }
        }
        ended = stream->step == p->step_count;
        if (ended) { valid = stream->total == p->length; if (valid) d->copy_state->source_complete = 1; }
    }
    pthread_mutex_unlock(&lock); *length = (ssize_t)written;
    if (!valid) return VFP_Error(vc,"COPY local encoding source unavailable");
    return ended ? VFP_END : VFP_OK;
}
static void copy_source_fini(struct vfp_ctx *vc, struct vfp_entry *vfe) { (void)vc; free(vfe->priv1); vfe->priv1 = NULL; }
static const struct vfp delivery_copy_source = {
    .name = "uc_copy_source", .init = copy_source_init, .pull = copy_source_pull, .fini = copy_source_fini,
};
static int copy_encode_deliver(VRT_CTX) {
    struct copy_encode_frame *f = copy_encode_frame(ctx);
    if (!f) return 0;
    f->selected = ctx->method == VCL_MET_DELIVER ? ctx->req->objcore : NULL;
    f->selected_restart = ctx->req->restarts;
    VRT_l_resp_filters(ctx,NULL,TOSTRAND("")); return 1;
}
static enum vtr_deliver_e v_matchproto_(vtr_deliver_f)
copy_encode_transport_deliver(struct req *req, int sendbody) {
    struct copy_encode_frame *f = req->transport_priv; struct delivery_copy_state *s = f->owner->copy_state;
    struct delivery_reuse_pin material = {0}; const char *receipt, *encoding;
    (void)sendbody;
    if (req->boc) (void)ObjWaitState(req->objcore,BOS_FINISHED);
    receipt = ObjHasAttr(req->wrk,req->objcore,OA_HEADERS) ? HTTP_GetHdrPack(req->wrk,req->objcore,HDR("X-SCP-Copy-Encode")) : NULL;
    encoding = receipt ? HTTP_GetHdrPack(req->wrk,req->objcore,H_Content_Encoding) : NULL;
    if (req->objcore == f->selected && req->restarts == f->selected_restart && http_GetStatus(req->resp) == 200 &&
        (req->objcore->flags & OC_F_PRIVATE) && !(req->objcore->flags & OC_F_FAILED) &&
        receipt && !strcmp(receipt,s->encode_receipt) && encoding && !strcmp(encoding,"gzip") &&
        ObjCheckFlag(req->wrk,req->objcore,OF_GZIPED) && !ObjHasAttr(req->wrk,req->objcore,OA_ESIDATA) &&
        s->source_complete && s->virtual_fetches == 1 &&
        !ObjIterate(req->wrk,req->objcore,&material,delivery_reuse_chunk,1) &&
        material.length == ObjGetLen(req->wrk,req->objcore) &&
        delivery_selection_digest((const unsigned char *)material.copy,material.length,s->encoded_sha256)) {
        s->encoded_body = (unsigned char *)material.copy; s->encoded_length = material.length;
        material.copy = NULL; s->encoded_complete = 1;
    }
    free(material.copy); (void)VDP_Close(req->vdc,NULL,NULL); return VTR_D_DONE;
}
static void v_matchproto_(vtr_reembark_f) copy_encode_reembark(struct worker *worker, struct req *req) {
    struct copy_encode_frame *f = req->transport_priv; (void)worker;
    Lck_Lock(&req->sp->mtx); f->woken = 1; PTOK(pthread_cond_signal(&f->parent->wrk->cond)); Lck_Unlock(&req->sp->mtx);
}
static int v_matchproto_(vtr_minimal_response_f) copy_encode_minimal(struct req *req, uint16_t status) { (void)req; (void)status; return 0; }
static const struct transport copy_encode_transport = {
    .magic = TRANSPORT_MAGIC, .name = "UC_COPY_ENCODE", .deliver = copy_encode_transport_deliver,
    .reembark = copy_encode_reembark, .minimal_response = copy_encode_minimal,
};
static int copy_run_encoder(VRT_CTX, struct continuation *d, VCL_BACKEND backend) {
    struct delivery_copy_state *s = d->copy_state; struct copy_encode_frame frame;
    struct req *parent = ctx->req, *child; struct worker *worker = parent->wrk;
    struct wrk_vpi nested, *original_vpi = worker->vpi; struct vsl_log *original_log = worker->vsl;
    unsigned original_method = worker->cur_method, original_seen = worker->seen_methods;
    int original_strangelove = worker->strangelove; struct vmod_priv *slot;
    struct VSHA256Context hash; enum req_fsm_nxt result;
    if (!backend || s->encoding_attempted || !delivery_copy_current(ctx,d)) return 0;
    slot = VRT_priv_top(ctx,&copy_encode_token); if (!slot || slot->priv) return 0;
    s->encoding_attempted = s->encoding_inflight = 1;
    s->encode_backend = backend;
    VSHA256_Init(&hash); reuse_hash_lp(&hash,"uc-native-copy-encode-v1",sizeof("uc-native-copy-encode-v1")-1);
    reuse_hash_lp(&hash,d->request_id,strlen(d->request_id)); reuse_hash_lp(&hash,s->program->digest,64);
    inventory_native_hex(&hash,s->encode_receipt);
    child = Req_New(parent->sp,parent); child->esi_level = 1; child->vsl->wid = VXID_Get(worker,VSL_CLIENTMARKER);
    VSLb(child->vsl,SLT_Begin,"req %ju copy-encode",(uintmax_t)VXID(parent->vsl->wid));
    VSLb(parent->vsl,SLT_Link,"req %ju copy-encode",(uintmax_t)VXID(child->vsl->wid)); VSLb_ts_req(child,"Start",W_TIM_real(worker));
    HTTP_Setup(child->http,child->ws,child->vsl,SLT_ReqMethod); HTTP_Dup(child->http,parent->http0);
    http_ForceField(child->http,HTTP_HDR_METHOD,"GET"); http_ForceField(child->http,HTTP_HDR_PROTO,"HTTP/1.1");
    http_SetH(child->http,HTTP_HDR_URL,d->url); http_ForceHeader(child->http,H_Host,d->host);
    http_ForceHeader(child->http,H_Accept_Encoding,"gzip");
    http_Unset(child->http,H_If_Modified_Since); http_Unset(child->http,H_If_None_Match); http_Unset(child->http,H_Range);
    http_Unset(child->http,H_Content_Length); http_Unset(child->http,H_Transfer_Encoding);
    child->req_body_status = BS_NONE; child->vcl = child->top->vcl0 ? child->top->vcl0 : parent->vcl; VCL_Ref(child->vcl);
    child->t_req = parent->t_req; child->transport = &copy_encode_transport;
    memset(&frame,0,sizeof(frame)); frame.owner = d; frame.parent = parent; frame.child = child; frame.backend = backend;
    child->transport_priv = &frame; slot->priv = &frame;
    INIT_OBJ(&nested,WRK_VPI_MAGIC); worker->vpi = &nested; THR_SetRequest(child); VCL_TaskEnter(child->privs);
    while (1) {
        CNT_Embark(worker,child); frame.woken = 0; result = CNT_Request(child);
        if (result == REQ_FSM_DONE) break;
        assert(result == REQ_FSM_DISEMBARK); Lck_Lock(&parent->sp->mtx);
        if (!frame.woken) (void)Lck_CondWait(&worker->cond,&parent->sp->mtx);
        Lck_Unlock(&parent->sp->mtx);
    }
    slot->priv = NULL; s->encoding_inflight = 0; VCL_Rel(&child->vcl); child->wrk = NULL;
    Req_Cleanup(parent->sp,worker,child); Req_Release(child); THR_SetRequest(parent);
    worker->vpi = original_vpi; worker->vsl = original_log; worker->cur_method = original_method;
    worker->seen_methods = original_seen; worker->strangelove = original_strangelove; d->inventory_worker = worker;
    return s->encoded_complete && delivery_copy_current(ctx,d);
}
/* 1 installed, -406 no acceptable supported representation, 0 unavailable.
 * The caller obtains the owned virtual backend from this VCL's existing module,
 * never from a browser selector or application backend URL. */
static inline int delivery_copy_install_negotiated(VRT_CTX, struct continuation *d, VCL_BACKEND backend) {
    struct delivery_copy_state *s = d ? d->copy_state : NULL; struct vmod_priv *slot;
    const char *working = NULL, *cookie = NULL; int choice;
    if (!s || s->installed || s->negotiated || http_GetStatus(ctx->http_resp) != 200 || !delivery_copy_current(ctx,d)) return 0;
    choice = copy_encoding_choice(ctx,s); if (choice == -1) return -406; if (choice < 0) return 0;
    http_GetHdr(ctx->http_req,H_Accept_Encoding,&working); http_GetHdr(ctx->http_req,H_Cookie,&cookie);
    if ((working && !(s->working_encoding = strdup(working))) || (cookie && !(s->cookie = strdup(cookie)))) return 0;
    s->gzip_output = choice; s->negotiated = 1;
    if (choice && !copy_run_encoder(ctx,d,backend)) return 0;
    if (!delivery_copy_current(ctx,d) || (choice ? s->encoded_length : s->program->length) > INT64_MAX) return 0;
    slot = VRT_priv_top(ctx,&delivery_copy_token); if (!slot || slot->priv) return 0;
    s->request = ctx->req; s->restart = ctx->req->restarts; s->installed = 1; slot->priv = d;
    VRT_l_resp_filters(ctx,NULL,TOSTRAND("uc_expanded_copy")); return 1;
}
#else
static int copy_encode_active(VRT_CTX) { (void)ctx; return 0; }
static int copy_encode_recv(VRT_CTX) { (void)ctx; return 0; }
static int copy_encode_deliver(VRT_CTX) { (void)ctx; return 0; }
static int copy_encode_backend_locked(VRT_CTX, struct continuation *d, struct task *t) { (void)ctx; (void)d; (void)t; return 0; }
static VCL_BACKEND copy_encode_backend_source(VRT_CTX, struct task *t, VCL_BACKEND b) { (void)ctx; (void)t; (void)b; return NULL; }
static int copy_encode_gethdrs(VRT_CTX, VCL_BACKEND b) { (void)ctx; (void)b; return -2; }
static int copy_encode_response(VRT_CTX) { (void)ctx; return 0; }
#endif
