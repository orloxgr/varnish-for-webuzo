/* SPDX-License-Identifier: GPL-3.0-or-later
 * Internal TOP-owned acquisition primitive. No VCC entry, wire capability or
 * production caller: canonical public CHILD dispatch before private lookup and
 * authenticated private-boundary classification are still required integration.
 * Never invent a child digest from its URL or use the private object namespace.
 */
#ifdef UC_NATIVE_PRIVATE_REUSE
struct inventory_native_pin {
    struct continuation *owner;
    struct objcore *object;
    unsigned char digest[VSHA256_LEN];
    char **headers;
    unsigned nhd;
    char **ingress_headers;
    unsigned ingress_nhd;
    struct vcl *vcl;
    char *site, *host, *url, *scope;
    char epoch[65], receipt[65];
    uint64_t declaration_identity, revision;
    unsigned request_local;
};
static void inventory_native_release(void *context, void *value) {
    struct inventory_native_pin *pin = value;
    struct continuation *d = context;
    unsigned i;
    if (pin->object) (void)HSH_DerefObjCore(d->inventory_worker,&pin->object);
    for (i = 0; i < pin->nhd; ++i) free(pin->headers[i]);
    for (i = 0; i < pin->ingress_nhd; ++i) free(pin->ingress_headers[i]);
    if (pin->vcl) VCL_Rel(&pin->vcl);
    free(pin->ingress_headers);
    free(pin->headers); free(pin->site); free(pin->host); free(pin->url); free(pin->scope); free(pin);
}
/* No header carries permission to capture a personal/expanded object. This
 * initial primitive accepts only the native committed public-source receipt or
 * the existing approved public-fragment response, never a guest publication. */
static int inventory_native_authority(const struct inventory_native_pin *pin,
    const struct public_declaration *p) {
    const struct public_fill_receipt *receipt;
    if (!p || !p->parent_enabled || !p->public_source || p->identity != pin->declaration_identity ||
        p->public_fill_revision != pin->revision || strcmp(public_registry_epoch,pin->epoch)) return 0;
    if (!*pin->receipt) return 1; /* public fragment's existing response contract */
    for (receipt = p->public_fills; receipt; receipt = receipt->next)
        if (!strcmp(receipt->token,pin->receipt)) return receipt->state == 1;
    return 0;
}
static int inventory_native_snapshot(VRT_CTX, struct inventory_native_pin *pin) {
    const struct http *hp = ctx->http_req;
    unsigned i;
    pin->headers = calloc(hp->nhd,sizeof(*pin->headers));
    if (!pin->headers) return 0;
    pin->nhd = hp->nhd;
    for (i = 0; i < hp->nhd; ++i) if (hp->hd[i].b) {
        pin->headers[i] = strdup(hp->hd[i].b);
        if (!pin->headers[i]) return 0;
    }
    memcpy(pin->digest,ctx->req->digest,sizeof(pin->digest));
    hp = ctx->http_req0;
    pin->ingress_headers = calloc(hp->nhd,sizeof(*pin->ingress_headers));
    if (!pin->ingress_headers) return 0;
    pin->ingress_nhd = hp->nhd;
    for (i = 0; i < hp->nhd; ++i) if (hp->hd[i].b) {
        pin->ingress_headers[i] = strdup(hp->hd[i].b);
        if (!pin->ingress_headers[i]) return 0;
    }
    pin->vcl = ctx->req->vcl; VCL_Ref(pin->vcl);
    return 1;
}
/* Replay only the ACTUAL previously selected canonical digest and request Vary
 * evidence. Headers live privately on this TOP pin, never in the public frame.
 * A miss/busy/refill is reported unavailable without fetching or parking. */
static int inventory_native_selected(VRT_CTX, const struct inventory_native_pin *pin) {
    struct worker *worker = ctx->req->wrk;
    struct req *r = Req_New(ctx->req->sp,ctx->req);
    struct objcore *object = NULL, *busy = NULL;
    struct boc *fetch;
    enum lookup_e result;
    int saved = worker->strangelove, valid = 0;
    unsigned i;
    r->wrk = worker; r->vsl->wid = VXID_Get(worker,VSL_CLIENTMARKER);
    VSLb(r->vsl,SLT_Begin,"req %ju public-inventory",(uintmax_t)VXID(ctx->req->vsl->wid));
    VSLb(ctx->req->vsl,SLT_Link,"req %ju public-inventory",(uintmax_t)VXID(r->vsl->wid));
    HTTP_Setup(r->http,r->ws,r->vsl,SLT_ReqMethod);
    if (pin->nhd > r->http->shd) goto done;
    for (i = 0; i < HTTP_HDR_FIRST; ++i) if (pin->headers[i]) http_SetH(r->http,i,pin->headers[i]);
    for (; i < pin->nhd; ++i) if (pin->headers[i]) http_SetHeader(r->http,pin->headers[i]);
    r->t_req = VTIM_real(); r->d_ttl = -1; r->d_grace = -1; r->hash_ignore_busy = 1;
    memcpy(r->digest,pin->digest,sizeof(r->digest));
    VRY_Prep(r); result = HSH_Lookup(r,&object,&busy); VRY_Finish(r,DISCARD);
    if (busy) HSH_Withdraw(worker,&busy);
    if (result != HSH_HIT || !object || object != pin->object ||
        object->t_origin+object->ttl <= VTIM_real()) goto done;
    fetch = HSH_RefBoc(object);
    if (fetch) { HSH_DerefBoc(worker,object); goto done; }
    valid = 1;
done:
    if (object) (void)HSH_DerefObjCore(worker,&object);
    r->wrk = NULL; Req_Release(r); worker->strangelove = saved; return valid;
}
static void inventory_native_hex(struct VSHA256Context *hash, char out[65]) {
    unsigned char bytes[VSHA256_LEN]; size_t i;
    static const char hex[] = "0123456789abcdef";
    VSHA256_Final(bytes,hash);
    for (i = 0; i < sizeof(bytes); ++i) { out[2*i] = hex[bytes[i]>>4]; out[2*i+1] = hex[bytes[i]&15]; }
    out[64] = 0;
}
/* Actual selected object's digest/Vary/header identity, shared by source
 * receipt commit and later inventory capture. No URL-derived representation. */
static int inventory_native_object_identity(VRT_CTX, struct objcore *object,
    const unsigned char digest[VSHA256_LEN], const char epoch[65], char representation[65], char generation[65]) {
    struct VSHA256Context hash;
    const void *value;
    ssize_t length;
    uint64_t xid;
    char number[32]; int n;
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-public-representation-internal-v1",sizeof("uc-public-representation-internal-v1")-1);
    reuse_hash_lp(&hash,digest,VSHA256_LEN);
    if (ObjHasAttr(ctx->req->wrk,object,OA_VARY)) {
        value = ObjGetAttr(ctx->req->wrk,object,OA_VARY,&length);
        if (length < 0 || (uintmax_t)length > UINT32_MAX || (!value && length)) return 0;
        reuse_hash_lp(&hash,value,(size_t)length);
    } else reuse_hash_lp(&hash,NULL,0);
    value = ObjGetAttr(ctx->req->wrk,object,OA_HEADERS,&length);
    if (length < 0 || (uintmax_t)length > UINT32_MAX || (!value && length)) return 0;
    reuse_hash_lp(&hash,value,(size_t)length); inventory_native_hex(&hash,representation);
    VSHA256_Init(&hash);
    reuse_hash_lp(&hash,"uc-public-generation-internal-v1",sizeof("uc-public-generation-internal-v1")-1);
    reuse_hash_lp(&hash,epoch,64);
    if (ObjGetU64(ctx->req->wrk,object,OA_VXID,&xid)) return 0;
    n = snprintf(number,sizeof(number),"%" PRIu64,xid);
    reuse_hash_lp(&hash,number,(size_t)n); reuse_hash_lp(&hash,representation,64);
    inventory_native_hex(&hash,generation); return 1;
}
/* Caller is positioned at the real canonical public object's deliver boundary.
 * This function does not execute vcl_recv/hash for children. Missing objects
 * must come from the future canonical dispatcher, not from another PHP render. */
static inline int delivery_inventory_capture_selected(VRT_CTX, struct continuation *d, size_t index) {
    struct delivery_public_inventory *inventory = d ? d->public_inventory : NULL;
    struct delivery_inventory_source *source = NULL;
    struct inventory_native_pin *pin = NULL;
    struct delivery_reuse_pin material = {0};
    const struct delivery_inventory_occurrence *o;
    const struct public_declaration *p;
    const char *host = NULL, *marker, *receipt, *encoding;
    const void *value;
    ssize_t length;
    struct VSHA256Context hash;
    int valid = 0;
    if (!inventory || inventory->failed || index >= inventory->count ||
        inventory->nodes[index].kind != INVENTORY_UNRESOLVED || !ctx->req->objcore ||
        !d->site || http_GetStatus(ctx->http_resp) != 200 || VRT_r_obj_uncacheable(ctx) ||
        !http_GetHdr(ctx->http_req,H_Host,&host)) return 0;
    o = &inventory->nodes[index];
    if (((strcmp(o->url,ctx->http_req->hd[HTTP_HDR_URL].b) || strcmp(o->host,host)) &&
         !inventory_probe_selected(ctx,d,index)) ||
        strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET")) return 0;
    d->inventory_worker = ctx->req->wrk;
    source = calloc(1,sizeof(*source)); pin = calloc(1,sizeof(*pin));
    if (!source || !pin) goto done;
    source->pin = pin; source->release = inventory_native_release; source->release_context = d;
    pin->owner = d;
    pin->object = delivery_reuse_lookup(ctx,d,NULL); /* exact selected public digest/Vary, no URL hash */
    if (!pin->object ||
        HTTP_GetHdrPack(ctx->req->wrk,pin->object,HDR("X-SCP-Private-Object")) ||
        HTTP_GetHdrPack(ctx->req->wrk,pin->object,h_guest_object_key) ||
        HTTP_GetHdrPack(ctx->req->wrk,pin->object,HDR("X-SCP-Personal-Delivery")) ||
        HTTP_GetHdrPack(ctx->req->wrk,pin->object,HDR("X-UltraCache-Application-Private"))) goto done;
    marker = HTTP_GetHdrPack(ctx->req->wrk,pin->object,HDR("X-SCP-Public-Fragment"));
    receipt = HTTP_GetHdrPack(ctx->req->wrk,pin->object,HDR("X-SCP-Public-Fill"));
    if (index && (!marker || strcmp(marker,"1"))) goto done;
    if (!index && !receipt) goto done;
    if (receipt) {
        if (!public_policy(receipt)) goto done;
        memcpy(pin->receipt,receipt,65);
    }
    pin->site = strdup(d->site); pin->host = strdup(host); pin->url = strdup(ctx->http_req->hd[HTTP_HDR_URL].b);
    source->selected_host = strdup(host); source->selected_url = strdup(ctx->http_req->hd[HTTP_HDR_URL].b);
    if (!pin->site || !pin->host || !pin->url || !source->selected_host || !source->selected_url ||
        !inventory_native_snapshot(ctx,pin)) goto done;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(pin->site,pin->host,pin->url);
    if (p) {
        pin->scope = strdup(p->scope); pin->declaration_identity = p->identity; pin->revision = p->public_fill_revision;
        memcpy(pin->epoch,public_registry_epoch,65);
    }
    valid = pin->scope && inventory_native_authority(pin,p);
    if (valid && !index) {
        const struct public_fill_receipt *r;
        for (r = p->public_fills; r && strcmp(r->token,pin->receipt); r = r->next) {}
        valid = r && r->raw_source; /* never an expanded complete guest */
    }
    if (valid) {
        VSHA256_Init(&hash);
        reuse_hash_lp(&hash,"uc-public-authority-internal-v1",sizeof("uc-public-authority-internal-v1")-1);
        reuse_hash_lp(&hash,pin->epoch,64); reuse_hash_lp(&hash,p->site,strlen(p->site));
        reuse_hash_lp(&hash,p->host,strlen(p->host)); reuse_hash_lp(&hash,p->scope,strlen(p->scope));
        reuse_hash_lp(&hash,p->wordpress_policy,64);
        /* Integers are encoded independently of host endianness. */
        char numbers[48];
        int n = snprintf(numbers,sizeof(numbers),"%" PRIu64 "/%" PRIu64,pin->declaration_identity,pin->revision);
        reuse_hash_lp(&hash,numbers,(size_t)n); inventory_native_hex(&hash,source->authority);
    }
    pthread_mutex_unlock(&lock);
    if (!valid) goto done;
    valid = 0;
    source->deadline = pin->object->t_origin+pin->object->ttl;
    if (ObjIterate(ctx->req->wrk,pin->object,&material,delivery_reuse_chunk,1) ||
        material.length != ObjGetLen(ctx->req->wrk,pin->object)) goto done;
    source->body = (unsigned char *)material.copy; source->body_length = material.length; material.copy = NULL;
    if (ObjHasAttr(ctx->req->wrk,pin->object,OA_ESIDATA)) {
        value = ObjGetAttr(ctx->req->wrk,pin->object,OA_ESIDATA,&length);
        if (!value || length <= 0 || (uintmax_t)length > SIZE_MAX ||
            !(source->esi = malloc((size_t)length))) goto done;
        memcpy(source->esi,value,(size_t)length); source->esi_length = (size_t)length;
    }
    if (source->esi_length && source->esi[0] == 0x21) {
        const unsigned char *bits;
        unsigned i;
        value = ObjGetAttr(ctx->req->wrk,pin->object,OA_GZIPBITS,&length);
        if (!value || length != 32 || !ObjCheckFlag(ctx->req->wrk,pin->object,OF_GZIPED)) goto done;
        bits = value;
        for (i = 0; i < 8; ++i) {
            source->gzip_start = (source->gzip_start<<8)|bits[i];
            source->gzip_last = (source->gzip_last<<8)|bits[8+i];
            source->gzip_stop = (source->gzip_stop<<8)|bits[16+i];
        }
    }
    encoding = HTTP_GetHdrPack(ctx->req->wrk,pin->object,H_Content_Encoding);
    source->encoding = strdup(encoding ? encoding : "identity");
    if (!source->encoding) goto done;
    if (!inventory_native_object_identity(ctx,pin->object,pin->digest,pin->epoch,source->representation,source->generation)) goto done;
    valid = source->deadline > VTIM_real() && inventory_native_selected(ctx,pin);
    if (!valid) goto done;
    valid = delivery_inventory_attach(inventory,index,source); source = NULL; pin = NULL;
done:
    free(material.copy);
    if (source) delivery_inventory_source_free(source);
    else if (pin) inventory_native_release(d,pin);
    return valid;
}
struct inventory_native_validation {
    const struct vrt_ctx *ctx;
    delivery_inventory_current_f *private_current;
    void *private_context;
};
static int inventory_native_current(void *value, const struct delivery_inventory_occurrence *o) {
    const struct inventory_native_validation *validation = value;
    const struct vrt_ctx *ctx = validation->ctx;
    const struct inventory_native_pin *pin;
    const struct public_declaration *p;
    int current;
    if (o->kind == INVENTORY_PRIVATE_BOUNDARY)
        return validation->private_current && validation->private_current(validation->private_context,o);
    if (o->kind != INVENTORY_PUBLIC || !o->source || !o->source->pin ||
        o->source->deadline <= VTIM_real()) return 0;
    pin = o->source->pin;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(pin->site,pin->host,pin->url);
    current = p && !strcmp(p->scope,pin->scope) && inventory_native_authority(pin,p);
    pthread_mutex_unlock(&lock);
    return current && (pin->request_local || inventory_native_selected(ctx,pin));
}
static inline int delivery_inventory_native_begin(VRT_CTX, struct continuation *d,
    const char *entry_mode, const char *javascript_policy) {
    if (!d || d->public_inventory || ctx->req->esi_level || !d->site || !d->host || !d->url) return 0;
    d->inventory_worker = ctx->req->wrk;
    d->public_inventory = delivery_inventory_new(d->site,d->host,d->url,entry_mode,javascript_policy);
    return d->public_inventory != NULL;
}
static inline int delivery_inventory_native_context(VRT_CTX, struct continuation *d,
    delivery_inventory_current_f *private_current, void *private_context, char digest[65]) {
    struct inventory_native_validation validation = {ctx,private_current,private_context};
    if (!d) return 0;
    d->inventory_worker = ctx->req->wrk;
    return delivery_inventory_context(d->public_inventory,VTIM_real(),inventory_native_current,&validation,digest);
}
#endif
