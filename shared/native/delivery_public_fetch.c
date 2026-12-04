/* SPDX-License-Identifier: GPL-3.0-or-later
 * Dormant canonical once-only acquisition, separate from read-only probes.
 * Each actual occurrence owns its response until TOP finalization. No wire,
 * production caller, delivery emitter or cross-request retention permission.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
struct inventory_fetch_result {
    struct inventory_fetch_result *next;
    size_t index;
    unsigned status, approved, retained_eligible, resumptions, complete, headers_complete;
    struct fields *headers; /* actual occurrence response, including issuer fields */
    unsigned char *body;
    size_t body_length;
    const struct delivery_inventory_source *source; /* inventory owns approved copy */
};
struct inventory_fetch_frame {
    struct continuation *owner;
    struct req *child, *parent;
    struct inventory_fetch_result *result;
    unsigned woken, response_seen, eligible;
    struct objcore *selected;
    unsigned restart;
};
static const char inventory_fetch_token;
static struct inventory_fetch_frame *inventory_fetch_frame(VRT_CTX) {
    const struct vmod_priv *p = VRT_priv_top_get(ctx,&inventory_fetch_token);
    struct inventory_fetch_frame *f = p ? p->priv : NULL;
    return f && f->child == ctx->req ? f : NULL;
}
static int inventory_fetch_active(VRT_CTX) { return inventory_fetch_frame(ctx) != NULL; }
static void inventory_fetch_results_free(struct inventory_fetch_result *r) {
    while (r) {
        struct inventory_fetch_result *next = r->next;
        clear_fields(r->headers); free(r->body); free(r); r = next;
    }
}
/* A selected native include grants only its ordinary request. It is not proof
 * of public content. Existing authenticated manifest ownership must still be
 * current, and a private descriptor is never sent through this operation. */
static int inventory_fetch_authorized(struct continuation *d, size_t index) {
    const struct delivery_inventory_occurrence *o;
    const struct public_declaration *p;
    const struct inventory_manifest *m = d ? d->inventory_manifest : NULL;
    const struct inventory_boundary_descriptor *descriptor;
    int current;
    if (!m || !d->public_inventory || d->public_inventory->failed || !index ||
        index >= d->public_inventory->count) return 0;
    o = &d->public_inventory->nodes[index];
    if (o->kind != INVENTORY_UNRESOLVED || strcmp(o->host,m->host) ||
        o->parent >= d->public_inventory->count ||
        d->public_inventory->nodes[o->parent].kind != INVENTORY_PUBLIC ||
        !d->public_inventory->nodes[o->parent].source) return 0;
    for (descriptor = m->boundaries; descriptor; descriptor = descriptor->next)
        if (!strcmp(descriptor->url,o->url)) return 0;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(d->site,o->host,o->url);
    current = inventory_manifest_current_locked(d) && p &&
        p->identity == m->declaration_identity && !strcmp(p->scope,m->scope);
    pthread_mutex_unlock(&lock);
    return current;
}
/* Before scp_deliver removes internal provenance. The native backend's public
 * fragment marker follows the application's verified endpoint response, never
 * a browser header or a query-name classification. Unclassified responses
 * remain occurrence-local; their bytes cannot enter the public inventory. */
static int inventory_fetch_deliver(VRT_CTX) {
    struct inventory_fetch_frame *f = inventory_fetch_frame(ctx);
    const char *marker;
    if (!f) return 0;
    /* A later VCL action can restart or synthesize. Bind each iteration afresh;
     * the transport rechecks the final selected object before public capture. */
    f->response_seen = 1; f->result->status = http_GetStatus(ctx->http_resp);
    f->selected = ctx->req->objcore; f->restart = ctx->req->restarts;
    marker = ctx->req->objcore && ObjHasAttr(ctx->req->wrk,ctx->req->objcore,OA_HEADERS)
        ? HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Public-Fragment")) : NULL;
    f->eligible = ctx->method == VCL_MET_DELIVER && f->result->status == 200 && marker && !strcmp(marker,"1") &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Private-Object")) &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,h_guest_object_key) &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-SCP-Personal-Delivery")) &&
        !HTTP_GetHdrPack(ctx->req->wrk,ctx->req->objcore,HDR("X-UltraCache-Application-Private"));
    f->result->retained_eligible = f->eligible && !VRT_r_obj_uncacheable(ctx) && VRT_r_obj_ttl(ctx) > 0;
    /* Explicit empty filters suppress ESI. resp.do_esi cannot be assigned after
     * a prior deliver iteration fixed filters, including after a restart. */
    VRT_l_resp_filters(ctx,NULL,TOSTRAND("")); return 1;
}
static int inventory_fetch_headers(struct req *req, struct inventory_fetch_result *r) {
    struct fields **tail = &r->headers;
    unsigned i;
    r->status = http_GetStatus(req->resp);
    for (i = HTTP_HDR_FIRST; i < req->resp->nhd; ++i) if (req->resp->hd[i].b) {
        struct fields *field = calloc(1,sizeof(*field));
        if (!field || !(field->line = strdup(req->resp->hd[i].b))) { free(field); return 0; }
        *tail = field; tail = &field->next;
    }
    r->headers_complete = 1; return 1;
}
/* Raw selected storage and ESI metadata are copied only after the actual fetch
 * completed. Transient pass/no-store objects have the same request lifecycle;
 * copying them does not require making them cacheable or extending their TTL. */
static int inventory_fetch_capture(struct req *req, struct inventory_fetch_frame *f) {
    struct delivery_reuse_pin material = {0};
    struct delivery_inventory_source *source = NULL;
    struct inventory_native_pin *pin = NULL;
    struct vrt_ctx ctx[1];
    const struct public_declaration *p;
    const void *value;
    const char *host, *encoding;
    struct VSHA256Context hash;
    ssize_t length;
    uint64_t xid;
    unsigned i;
    int approved = 0;
    if (req->boc) (void)ObjWaitState(req->objcore,BOS_FINISHED);
    if ((req->objcore->flags & OC_F_FAILED) ||
        ObjIterate(req->wrk,req->objcore,&material,delivery_reuse_chunk,1) ||
        material.length != ObjGetLen(req->wrk,req->objcore)) goto done;
    f->result->body = (unsigned char *)material.copy; f->result->body_length = material.length; material.copy = NULL;
    f->result->complete = 1;
    const char *marker = ObjHasAttr(req->wrk,req->objcore,OA_HEADERS)
        ? HTTP_GetHdrPack(req->wrk,req->objcore,HDR("X-SCP-Public-Fragment")) : NULL;
    if (!f->eligible || !f->result->headers_complete || req->objcore != f->selected || req->restarts != f->restart ||
        f->result->status != 200 || !marker || strcmp(marker,"1") ||
        HTTP_GetHdrPack(req->wrk,req->objcore,HDR("X-SCP-Private-Object")) ||
        HTTP_GetHdrPack(req->wrk,req->objcore,h_guest_object_key) ||
        HTTP_GetHdrPack(req->wrk,req->objcore,HDR("X-SCP-Personal-Delivery")) ||
        HTTP_GetHdrPack(req->wrk,req->objcore,HDR("X-UltraCache-Application-Private")) ||
        !inventory_fetch_authorized(f->owner,f->result->index) ||
        !http_GetHdr(req->http,H_Host,&host)) goto done;
    source = calloc(1,sizeof(*source)); pin = calloc(1,sizeof(*pin));
    if (!source || !pin) goto done;
    source->pin = pin; source->release = inventory_native_release; source->release_context = f->owner;
    pin->owner = f->owner; pin->request_local = source->request_local = 1;
    pin->site = strdup(f->owner->site); pin->host = strdup(host); pin->url = strdup(req->http->hd[HTTP_HDR_URL].b);
    source->selected_host = strdup(host); source->selected_url = strdup(req->http->hd[HTTP_HDR_URL].b);
    INIT_OBJ(ctx,VRT_CTX_MAGIC); VCL_Req2Ctx(ctx,req);
    if (!pin->site || !pin->host || !pin->url || !source->selected_host || !source->selected_url ||
        !inventory_native_snapshot(ctx,pin)) goto done;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(pin->site,pin->host,pin->url);
    if (p && inventory_manifest_current_locked(f->owner) &&
        p->identity == f->owner->inventory_manifest->declaration_identity &&
        !strcmp(p->scope,f->owner->inventory_manifest->scope)) {
        pin->scope = strdup(p->scope); pin->declaration_identity = p->identity;
        pin->revision = p->public_fill_revision; memcpy(pin->epoch,public_registry_epoch,65);
        approved = pin->scope && inventory_native_authority(pin,p);
    }
    if (approved) {
        VSHA256_Init(&hash);
        reuse_hash_lp(&hash,"uc-public-local-authority-internal-v1",sizeof("uc-public-local-authority-internal-v1")-1);
        reuse_hash_lp(&hash,pin->epoch,64); reuse_hash_lp(&hash,p->site,strlen(p->site));
        reuse_hash_lp(&hash,p->host,strlen(p->host)); reuse_hash_lp(&hash,p->scope,strlen(p->scope));
        reuse_hash_lp(&hash,f->owner->inventory_manifest->declaration_digest,64);
        inventory_native_hex(&hash,source->authority);
    }
    pthread_mutex_unlock(&lock);
    if (!approved) goto done;
    approved = 0;
    /* This is the live selected-root evidence deadline, NOT a child cache TTL. */
    source->deadline = f->owner->public_inventory->nodes[0].source->deadline;
    source->body_length = f->result->body_length;
    source->body = malloc(source->body_length ? source->body_length : 1);
    if (!source->body) goto done;
    if (source->body_length) memcpy(source->body,f->result->body,source->body_length);
    if (ObjHasAttr(req->wrk,req->objcore,OA_ESIDATA)) {
        value = ObjGetAttr(req->wrk,req->objcore,OA_ESIDATA,&length);
        if (!value || length <= 0 || (uintmax_t)length > SIZE_MAX || !(source->esi = malloc((size_t)length))) goto done;
        memcpy(source->esi,value,(size_t)length); source->esi_length = (size_t)length;
    }
    if (source->esi_length && source->esi[0] == 0x21) {
        const unsigned char *bits = ObjGetAttr(req->wrk,req->objcore,OA_GZIPBITS,&length);
        if (!bits || length != 32 || !ObjCheckFlag(req->wrk,req->objcore,OF_GZIPED)) goto done;
        for (i = 0; i < 8; ++i) {
            source->gzip_start = (source->gzip_start<<8)|bits[i]; source->gzip_last = (source->gzip_last<<8)|bits[8+i];
            source->gzip_stop = (source->gzip_stop<<8)|bits[16+i];
        }
    }
    encoding = HTTP_GetHdrPack(req->wrk,req->objcore,H_Content_Encoding);
    source->encoding = strdup(encoding ? encoding : "identity"); if (!source->encoding) goto done;
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-public-local-representation-internal-v1",sizeof("uc-public-local-representation-internal-v1")-1);
    reuse_hash_lp(&hash,pin->digest,sizeof(pin->digest));
    if (ObjHasAttr(req->wrk,req->objcore,OA_VARY)) {
        value = ObjGetAttr(req->wrk,req->objcore,OA_VARY,&length);
        if (length < 0 || (uintmax_t)length > UINT32_MAX || (!value && length)) goto done;
        reuse_hash_lp(&hash,value,(size_t)length);
    } else reuse_hash_lp(&hash,NULL,0);
    value = ObjGetAttr(req->wrk,req->objcore,OA_HEADERS,&length);
    if (length < 0 || (uintmax_t)length > UINT32_MAX || (!value && length)) goto done;
    reuse_hash_lp(&hash,value,(size_t)length); inventory_native_hex(&hash,source->representation);
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-public-local-generation-internal-v1",sizeof("uc-public-local-generation-internal-v1")-1);
    reuse_hash_lp(&hash,pin->epoch,64); reuse_hash_lp(&hash,f->owner->request_id,strlen(f->owner->request_id));
    if (ObjGetU64(req->wrk,req->objcore,OA_VXID,&xid)) goto done;
    char numbers[64]; int n = snprintf(numbers,sizeof(numbers),"%zu/%" PRIu64,f->result->index,xid);
    reuse_hash_lp(&hash,numbers,(size_t)n); reuse_hash_lp(&hash,source->representation,64);
    inventory_native_hex(&hash,source->generation);
    const struct delivery_inventory_source *attached = source;
    approved = delivery_inventory_attach(f->owner->public_inventory,f->result->index,source); source = NULL; pin = NULL;
    if (approved) { f->result->source = attached; f->result->approved = 1; }
done:
    free(material.copy);
    if (!approved) f->result->retained_eligible = 0;
    /* On refusal, preserve actual already-fetched bytes for the same response;
     * they are not public readback material and must not trigger another fetch. */
    if (source) delivery_inventory_source_free(source);
    else if (pin) inventory_native_release(f->owner,pin);
    return approved;
}
static enum vtr_deliver_e v_matchproto_(vtr_deliver_f)
inventory_fetch_transport_deliver(struct req *req, int sendbody) {
    struct inventory_fetch_frame *f = req->transport_priv;
    (void)inventory_fetch_headers(req,f->result);
    (void)sendbody; /* A valid empty 200 also has sendbody == 0. */
    (void)inventory_fetch_capture(req,f);
    (void)VDP_Close(req->vdc,NULL,NULL); return VTR_D_DONE;
}
static void v_matchproto_(vtr_reembark_f)
inventory_fetch_reembark(struct worker *worker, struct req *req) {
    struct inventory_fetch_frame *f = req->transport_priv;
    (void)worker;
    Lck_Lock(&req->sp->mtx); f->woken = 1;
    PTOK(pthread_cond_signal(&f->parent->wrk->cond)); Lck_Unlock(&req->sp->mtx);
}
static int v_matchproto_(vtr_minimal_response_f)
inventory_fetch_minimal(struct req *req, uint16_t status) {
    struct inventory_fetch_frame *f = req->transport_priv;
    f->result->status = status; return 0;
}
static const struct transport inventory_fetch_transport = {
    .magic = TRANSPORT_MAGIC, .name = "UC_OCCURRENCE_FETCH",
    .deliver = inventory_fetch_transport_deliver, .reembark = inventory_fetch_reembark,
    .minimal_response = inventory_fetch_minimal,
};
static inline struct inventory_fetch_result *delivery_inventory_fetch_child(VRT_CTX,
    struct continuation *d, size_t index) {
    struct delivery_public_inventory *inventory = d ? d->public_inventory : NULL;
    struct inventory_fetch_frame frame;
    struct inventory_fetch_result *r;
    struct vmod_priv *slot;
    struct req *child, *parent = ctx->req;
    struct worker *worker = parent->wrk;
    struct wrk_vpi nested, *original_vpi = worker->vpi;
    struct vsl_log *original_log = worker->vsl;
    unsigned original_method = worker->cur_method, original_seen = worker->seen_methods;
    int original_strangelove = worker->strangelove;
    size_t ancestor;
    unsigned depth = 1, header;
    enum req_fsm_nxt result;
    if (!d || parent->esi_level) return NULL;
    for (r = d->inventory_results; r; r = r->next) if (r->index == index) return r;
    if (!inventory_fetch_authorized(d,index)) return NULL;
    for (ancestor = inventory->nodes[index].parent; ancestor; ancestor = inventory->nodes[ancestor].parent) {
        if (ancestor >= inventory->count || depth == UINT_MAX) return NULL;
        ++depth;
    }
    if (depth > cache_param->max_esi_depth) return NULL;
    const struct inventory_native_pin *source_pin = inventory->nodes[inventory->nodes[index].parent].source->pin;
    if (!source_pin || !source_pin->ingress_headers || !source_pin->vcl) return NULL;
    slot = VRT_priv_top(ctx,&inventory_fetch_token); if (!slot || slot->priv) return NULL;
    r = calloc(1,sizeof(*r)); if (!r) return NULL;
    r->index = index; r->next = d->inventory_results; d->inventory_results = r;
    child = Req_New(parent->sp,parent); child->esi_level = depth;
    child->vsl->wid = VXID_Get(worker,VSL_CLIENTMARKER);
    VSLb(child->vsl,SLT_Begin,"req %ju occurrence-fetch %u",(uintmax_t)VXID(parent->vsl->wid),depth);
    VSLb(parent->vsl,SLT_Link,"req %ju occurrence-fetch %u",(uintmax_t)VXID(child->vsl->wid),depth);
    VSLb_ts_req(child,"Start",W_TIM_real(worker));
    HTTP_Setup(child->http,child->ws,child->vsl,SLT_ReqMethod);
    if (source_pin->ingress_nhd > child->http->shd) { child->wrk = NULL; Req_Release(child); return r; }
    for (header = 0; header < HTTP_HDR_FIRST; ++header)
        if (source_pin->ingress_headers[header]) http_SetH(child->http,header,source_pin->ingress_headers[header]);
    for (; header < source_pin->ingress_nhd; ++header)
        if (source_pin->ingress_headers[header]) http_SetHeader(child->http,source_pin->ingress_headers[header]);
    http_SetH(child->http,HTTP_HDR_URL,inventory->nodes[index].url);
    http_ForceHeader(child->http,H_Host,inventory->nodes[index].host);
    http_ForceField(child->http,HTTP_HDR_METHOD,"GET"); http_ForceField(child->http,HTTP_HDR_PROTO,"HTTP/1.1");
    http_Unset(child->http,H_If_Modified_Since); http_Unset(child->http,H_If_None_Match); http_Unset(child->http,H_Range);
    http_Unset(child->http,H_Content_Length); http_Unset(child->http,H_Transfer_Encoding);
    const struct delivery_inventory_source *parent_source = inventory->nodes[inventory->nodes[index].parent].source;
    if (parent_source->esi_length && parent_source->esi[0] == 0x21) http_ForceHeader(child->http,H_Accept_Encoding,"gzip");
    else http_Unset(child->http,H_Accept_Encoding);
    child->req_body_status = BS_NONE;
    child->vcl = child->top->vcl0 ? child->top->vcl0 : source_pin->vcl; VCL_Ref(child->vcl);
    child->t_req = parent->t_req; child->transport = &inventory_fetch_transport;
    memset(&frame,0,sizeof(frame)); frame.owner = d; frame.child = child; frame.parent = parent; frame.result = r;
    child->transport_priv = &frame; slot->priv = &frame;
    INIT_OBJ(&nested,WRK_VPI_MAGIC); worker->vpi = &nested;
    THR_SetRequest(child); VCL_TaskEnter(child->privs);
    while (1) {
        CNT_Embark(worker,child); frame.woken = 0; result = CNT_Request(child);
        if (result == REQ_FSM_DONE) break;
        assert(result == REQ_FSM_DISEMBARK);
        Lck_Lock(&parent->sp->mtx);
        if (!frame.woken) (void)Lck_CondWait(&worker->cond,&parent->sp->mtx);
        Lck_Unlock(&parent->sp->mtx); ++r->resumptions;
    }
    slot->priv = NULL; VCL_Rel(&child->vcl); child->wrk = NULL;
    Req_Cleanup(parent->sp,worker,child); Req_Release(child);
    THR_SetRequest(parent); worker->vpi = original_vpi; worker->vsl = original_log;
    worker->cur_method = original_method; worker->seen_methods = original_seen; worker->strangelove = original_strangelove;
    d->inventory_worker = worker; return r;
}
#else
static int inventory_fetch_active(VRT_CTX) { (void)ctx; return 0; }
static int inventory_fetch_deliver(VRT_CTX) { (void)ctx; return 0; }
static void inventory_fetch_results_free(struct inventory_fetch_result *r) { (void)r; }
#endif
