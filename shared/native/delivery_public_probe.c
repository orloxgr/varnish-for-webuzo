/* SPDX-License-Identifier: GPL-3.0-or-later
 * Internal read-only canonical child acquisition. No production caller,
 * capability, wire format, cold fetch or private-boundary authorization.
 * Read-only unavailability is NOT completion of the full cold delivery goal.
 */
#ifdef UC_NATIVE_PUBLIC_PROBE
#include "uc_engine_transport.h"
#include "uc_engine_vcc_interface.h"
enum inventory_probe_outcome {
    INVENTORY_PROBE_ERROR, INVENTORY_PROBE_HIT, INVENTORY_PROBE_MISSING_OR_BUSY,
    INVENTORY_PROBE_POLICY, INVENTORY_PROBE_SOURCE_REFUSED
};
struct inventory_probe_frame {
    struct continuation *owner;
    struct req *child;
    size_t index;
    enum inventory_probe_outcome outcome;
};
static const char inventory_probe_token;
static struct inventory_probe_frame *inventory_probe_frame(VRT_CTX) {
    const struct vmod_priv *p = VRT_priv_top_get(ctx,&inventory_probe_token);
    struct inventory_probe_frame *frame = p ? p->priv : NULL;
    return frame && frame->child == ctx->req ? frame : NULL;
}
static int inventory_probe_ingress(VRT_CTX) {
    if (!inventory_probe_frame(ctx)) return 0;
    /* cnt_recv_prep clears this before recv. The generated canonical hash's
     * existing key helper enforces it again AFTER custom receive handling. */
    VRT_l_req_hash_ignore_busy(ctx,1); return 1;
}
static int inventory_probe_miss(VRT_CTX) {
    struct inventory_probe_frame *frame = inventory_probe_frame(ctx);
    if (!frame) return 0;
    if (frame->outcome == INVENTORY_PROBE_ERROR)
        frame->outcome = ctx->method == VCL_MET_MISS ? INVENTORY_PROBE_MISSING_OR_BUSY : INVENTORY_PROBE_POLICY;
    return 1; /* Existing managed miss/pass branches synthesize without fetch. */
}
static int inventory_probe_hit(VRT_CTX) {
    struct inventory_probe_frame *frame = inventory_probe_frame(ctx);
    struct boc *fetch;
    if (!frame) return 0;
    if (VRT_r_obj_uncacheable(ctx) || VRT_r_obj_ttl(ctx) <= 0) {
        frame->outcome = INVENTORY_PROBE_MISSING_OR_BUSY; return -1;
    }
    /* Refuse streaming before cnt_lookup can choose background fetch or
     * cnt_transmit can wait on a body. Do not kill another owner's object. */
    fetch = HSH_RefBoc(ctx->req->objcore);
    if (fetch) {
        HSH_DerefBoc(ctx->req->wrk,ctx->req->objcore);
        frame->outcome = INVENTORY_PROBE_MISSING_OR_BUSY; return -1;
    }
    return 1;
}
static int inventory_probe_deliver(VRT_CTX) {
    struct inventory_probe_frame *frame = inventory_probe_frame(ctx);
    if (!frame) return 0;
    if (ctx->method != VCL_MET_DELIVER || frame->outcome != INVENTORY_PROBE_ERROR) {
        if (frame->outcome == INVENTORY_PROBE_ERROR) frame->outcome = INVENTORY_PROBE_POLICY;
        return 1;
    }
    frame->outcome = delivery_inventory_capture_selected(ctx,frame->owner,frame->index)
        ? INVENTORY_PROBE_HIT : INVENTORY_PROBE_SOURCE_REFUSED;
    /* Do not synthesize over this selected HIT: cnt_deliver's synth path
     * cancels/stashes its object. The private transport simply consumes no
     * body after the independent pin/copy, preserving the original object. */
    VRT_l_resp_filters(ctx,NULL,TOSTRAND("")); return 1;
}
static inline int inventory_probe_selected(VRT_CTX, const struct continuation *d, size_t index) {
    const struct inventory_probe_frame *frame = inventory_probe_frame(ctx);
    return frame && frame->owner == d && frame->index == index;
}
static enum vtr_deliver_e v_matchproto_(vtr_deliver_f)
inventory_probe_transport_deliver(struct req *req, int sendbody) {
    (void)sendbody;
    /* Close processors, not the selected object: a non-NULL objcore would
     * cancel the shared source through HSH_Cancel. cnt_finish owns its ref. */
    (void)VDP_Close(req->vdc,NULL,NULL); return VTR_D_DONE;
}
static int v_matchproto_(vtr_minimal_response_f)
inventory_probe_transport_minimal(struct req *req, uint16_t status) {
    (void)req; (void)status; return 0;
}
static const struct transport inventory_probe_transport = {
    .magic = TRANSPORT_MAGIC, .name = "UC_PUBLIC_ACQUIRE",
    .deliver = inventory_probe_transport_deliver,
    .minimal_response = inventory_probe_transport_minimal,
};
/* Lookup through the real receive/hash/Vary path at the correct ESI depth.
 * This primitive alone does not classify an unresolved boundary as PUBLIC.
 * Authenticated selected-manifest ownership and whole-tree completeness are
 * the caller's separate responsibilities. Missing/cold work is explicit. */
static inline enum inventory_probe_outcome delivery_inventory_probe_child(VRT_CTX,
    struct continuation *d, size_t index) {
    struct delivery_public_inventory *inventory = d ? d->public_inventory : NULL;
    struct inventory_probe_frame frame;
    struct vmod_priv *slot;
    struct req *child, *parent = ctx->req;
    struct worker *worker = parent->wrk;
    struct wrk_vpi nested;
    struct wrk_vpi *original_vpi = worker->vpi;
    struct vsl_log *original_log = worker->vsl;
    unsigned original_method = worker->cur_method, original_seen = worker->seen_methods;
    int original_strangelove = worker->strangelove;
    size_t ancestor;
    unsigned depth = 1;
    unsigned header;
    enum req_fsm_nxt result;
    if (!inventory || inventory->failed || !index || index >= inventory->count ||
        inventory->nodes[index].kind != INVENTORY_UNRESOLVED || parent->esi_level) return INVENTORY_PROBE_ERROR;
    for (ancestor = inventory->nodes[index].parent; ancestor; ancestor = inventory->nodes[ancestor].parent) {
        if (ancestor >= inventory->count || depth == UINT_MAX) return INVENTORY_PROBE_ERROR;
        ++depth;
    }
    if (depth > cache_param->max_esi_depth) return INVENTORY_PROBE_POLICY;
    const struct delivery_inventory_source *source = inventory->nodes[inventory->nodes[index].parent].source;
    const struct inventory_native_pin *source_pin = source ? source->pin : NULL;
    if (!source_pin || !source_pin->ingress_headers || !source_pin->vcl) return INVENTORY_PROBE_ERROR;
    slot = VRT_priv_top(ctx,&inventory_probe_token);
    if (!slot || slot->priv) return INVENTORY_PROBE_ERROR;
    child = Req_New(parent->sp,parent);
    child->esi_level = depth;
    child->vsl->wid = VXID_Get(worker,VSL_CLIENTMARKER);
    VSLb(child->vsl,SLT_Begin,"req %ju public-acquire %u",(uintmax_t)VXID(parent->vsl->wid),depth);
    VSLb(parent->vsl,SLT_Link,"req %ju public-acquire %u",(uintmax_t)VXID(child->vsl->wid),depth);
    VSLb_ts_req(child,"Start",W_TIM_real(worker));
    HTTP_Setup(child->http,child->ws,child->vsl,SLT_ReqMethod);
    if (source_pin->ingress_nhd > child->http->shd) {
        child->wrk = NULL; Req_Release(child); return INVENTORY_PROBE_ERROR;
    }
    for (header = 0; header < HTTP_HDR_FIRST; ++header)
        if (source_pin->ingress_headers[header]) http_SetH(child->http,header,source_pin->ingress_headers[header]);
    for (; header < source_pin->ingress_nhd; ++header)
        if (source_pin->ingress_headers[header]) http_SetHeader(child->http,source_pin->ingress_headers[header]);
    http_SetH(child->http,HTTP_HDR_URL,inventory->nodes[index].url);
    http_ForceHeader(child->http,H_Host,inventory->nodes[index].host);
    http_ForceField(child->http,HTTP_HDR_METHOD,"GET");
    http_ForceField(child->http,HTTP_HDR_PROTO,"HTTP/1.1");
    http_Unset(child->http,H_If_Modified_Since); http_Unset(child->http,H_If_None_Match); http_Unset(child->http,H_Range);
    http_Unset(child->http,H_Content_Length); http_Unset(child->http,H_Transfer_Encoding);
    if (source && source->esi_length && source->esi[0] == 0x21) http_ForceHeader(child->http,H_Accept_Encoding,"gzip");
    else http_Unset(child->http,H_Accept_Encoding);
    child->req_body_status = BS_NONE;
    child->vcl = child->top->vcl0 ? child->top->vcl0 : source_pin->vcl; VCL_Ref(child->vcl);
    child->t_req = parent->t_req;
    child->transport = &inventory_probe_transport;
    memset(&frame,0,sizeof(frame)); frame.owner = d; frame.child = child; frame.index = index;
    slot->priv = &frame;
    INIT_OBJ(&nested,WRK_VPI_MAGIC); worker->vpi = &nested;
    THR_SetRequest(child); VCL_TaskEnter(child->privs);
    CNT_Embark(worker,child); result = CNT_Request(child);
    /* Managed receive/hash hooks guarantee read-only no-busy semantics. A
     * disembark must never be treated as a successful completed acquisition. */
    assert(result == REQ_FSM_DONE);
    slot->priv = NULL;
    VCL_Rel(&child->vcl); child->wrk = NULL;
    Req_Cleanup(parent->sp,worker,child); Req_Release(child);
    THR_SetRequest(parent);
    worker->vpi = original_vpi; worker->vsl = original_log;
    worker->cur_method = original_method; worker->seen_methods = original_seen; worker->strangelove = original_strangelove;
    d->inventory_worker = worker;
    return frame.outcome;
}
#else
static int inventory_probe_ingress(VRT_CTX) { (void)ctx; return 0; }
static int inventory_probe_miss(VRT_CTX) { (void)ctx; return 0; }
static int inventory_probe_hit(VRT_CTX) { (void)ctx; return 0; }
static int inventory_probe_deliver(VRT_CTX) { (void)ctx; return 0; }
static inline int inventory_probe_selected(VRT_CTX, const struct continuation *d, size_t i) { (void)ctx; (void)d; (void)i; return 0; }
#endif
