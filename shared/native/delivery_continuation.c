/* SPDX-License-Identifier: GPL-3.0-or-later
 * Included by cookie_handoff.c. Candidate UltraCache-only continuation.
 * No worker, cookie issuer, public cookie jar or persistent visitor state. */
#include <stdio.h>
#include <strings.h>
#include "cache/cache_filter.h"
#include "vcl.h"
#include "vtim.h"
#include "vrt_obj.h"
#include "delivery_envelope.h"
#include "delivery_reuse_wire.h"
#include "delivery_mutation_wire.h"
#include "delivery_fragments_wire.h"
#include "delivery_public_inventory.h"
#include "delivery_public_view.h"
#include "delivery_copy_program.h"
#include "delivery_script_projection.h"
#include "delivery_source_body_wire.h"

/* Separate top-request eligibility storage does not create a continuation. */
static const char guest_top_token;
struct guest_request;
struct public_declaration;
static int completed_publication_header_digest(const struct http *, const char *, const char *, int, char [65]);
static void completed_publication_warm_capture(VRT_CTX, struct guest_request *, const struct public_declaration *, const char *);
static int completed_publication_warm_current_locked(const struct continuation *);
static int completed_publication_warm_probe_current_locked(const struct guest_request *);
static int completed_publication_warm_source_current(VRT_CTX, const struct continuation *, const struct delivery_public_selection *);
static int public_seed_dispatch(VRT_CTX);
static int inventory_probe_ingress(VRT_CTX);
static int inventory_probe_miss(VRT_CTX);
static int inventory_probe_hit(VRT_CTX);
static int inventory_probe_deliver(VRT_CTX);
static inline int inventory_probe_selected(VRT_CTX, const struct continuation *, size_t);
static int inventory_fetch_active(VRT_CTX);
static int inventory_fetch_deliver(VRT_CTX);
struct inventory_fetch_result;
static void inventory_fetch_results_free(struct inventory_fetch_result *);
struct delivery_copy_state;
struct delivery_source_frame;
struct vsb;
struct mutation_execution;
struct public_fill_receipt;
static int source_manifest_receipt_capture(VRT_CTX, struct continuation *, struct public_fill_receipt *);
static void delivery_source_frame_free(struct delivery_source_frame *);
static void source_frame_bind_locked(struct continuation *, struct task *, struct mutation_execution *);
static void source_frame_close_locked(struct task *);
static void source_frame_capture_locked(struct continuation *, struct task *, int);
static int source_frame_prepare_version_locked(const struct continuation *, const struct task *);
static int source_frame_adoption_ready_locked(const struct continuation *);
static struct delivery_source_frame *source_frame_reply_copy_locked(const struct continuation *, const struct mutation_execution *);
static int source_frame_json(struct vsb *, const struct delivery_source_frame *);
static int source_composition_prepare(VRT_CTX, struct continuation *);
static int source_composition_finish(VRT_CTX, struct continuation *, struct vmod_priv *);
static int source_composition_seal(VRT_CTX, struct continuation *);
struct source_body_admission;
static void source_body_free(struct source_body_admission *);
static int source_body_context_json(struct vsb *, const struct continuation *);
static void source_body_capture(VRT_CTX, struct continuation *, const char *, size_t);
static const struct delivery_reuse_candidate *source_body_candidate(const struct continuation *);
static int source_body_current_locked(const struct continuation *);
static int source_body_selected(const struct continuation *, const struct delivery_fragment *);
static uint64_t source_body_occurrences(const struct continuation *);
static const char *source_body_representation(const struct continuation *);
static int source_body_schedule(VRT_CTX, struct vmod_priv *, struct continuation *);
static int source_body_finish(VRT_CTX, struct continuation *);
static int source_body_recv(VRT_CTX, struct continuation *);
static int source_body_deliver(VRT_CTX, struct continuation *);
static int source_body_object(VRT_CTX, const struct continuation *);
static int source_body_resume(VRT_CTX, const struct continuation *);
static int source_body_return_uri(const struct continuation *, const char *);
static int source_body_source_owned(const struct continuation *, const char *, const char *);
static int script_projection_current(VRT_CTX, struct continuation *, const struct delivery_copy_state *);
#ifdef UC_NATIVE_PUBLIC_PROBE
static int delivery_script_projection_try_bind(VRT_CTX, struct continuation *, struct delivery_script_projection *);
#endif
static void delivery_copy_state_free(struct delivery_copy_state *);
static int delivery_copy_active(VRT_CTX);
static int copy_encode_active(VRT_CTX);
static int copy_encode_recv(VRT_CTX);
static int copy_encode_deliver(VRT_CTX);
static int copy_encode_backend_locked(VRT_CTX, struct continuation *, struct task *);
static VCL_BACKEND copy_encode_backend_source(VRT_CTX, struct task *, VCL_BACKEND);
static int copy_encode_gethdrs(VRT_CTX, VCL_BACKEND);
static int copy_encode_response(VRT_CTX);
#ifdef UC_NATIVE_PUBLIC_PROBE
static int copy_negotiation_current(VRT_CTX, const struct delivery_copy_state *);
static const struct vdp delivery_copy_filter;
static const struct vfp delivery_copy_source;
#endif
struct guest_request {
    unsigned captured, eligible, disabled, public_esi;
    unsigned shared_candidate, shared_proved, fallback_restart, projected_fill, filling;
    char *original_cookie, *site, *host, *url;
    char *classified_cookie, *classified_variant, *projected_variant;
    unsigned classified, projected_variant_restart;
    char shared_manifest[65];
    unsigned warm_requested, warm_single, warm_checked, warm_valid, warm_delivered;
    unsigned warm_guest_filling, warm_guest_populated, warm_public;
    unsigned warm_guest_probe;
    char warm_import[65], warm_generation[65], warm_accept_encoding[65];
    double warm_deadline;
    char *warm_projection, *warm_authorization, *warm_delivery;
    char *key, *policy, *wordpress_policy, *epoch, *scope;
    char *native_policy, *rules;
    struct continuation *public_seed_owner; /* same PRIV_TOP owner, no separate lifetime */
};
static void guest_fini(VRT_CTX, void *value) {
    struct guest_request *g = value;
    (void)ctx;
    free(g->warm_projection); free(g->warm_authorization); free(g->warm_delivery);
    free(g->original_cookie); free(g->site); free(g->host); free(g->url);
    free(g->classified_cookie); free(g->classified_variant); free(g->projected_variant);
    free(g->native_policy); free(g->rules);
    free(g->key); free(g->policy); free(g->wordpress_policy); free(g->epoch); free(g->scope); free(g);
}
static const struct vmod_priv_methods guest_methods = {
    .magic = VMOD_PRIV_METHODS_MAGIC, .type = "ultracache-guest-top", .fini = guest_fini,
};
static struct guest_request *guest_context(VRT_CTX) {
    struct vmod_priv *p = VRT_priv_top_get(ctx,&guest_top_token);
    return p ? p->priv : NULL;
}
VCL_VOID vmod_guest_ingress(VRT_CTX) {
    struct vmod_priv *p;
    struct guest_request *g;
    if (ctx->req->esi_level || ctx->req->restarts) return;
    p = VRT_priv_top(ctx,&guest_top_token);
    if (!p) { VRT_fail(ctx,"Guest ingress association unavailable"); return; }
    if (p->priv) return;
    g = calloc(1,sizeof(*g));
    if (!g) { VRT_fail(ctx,"Guest ingress state unavailable"); return; }
    g->captured = 1;
    g->eligible = !http_CountHdr(ctx->http_req,H_Cookie) && !http_CountHdr(ctx->http_req,H_Authorization);
    if (!http_CountHdr(ctx->http_req,H_Authorization) && http_CountHdr(ctx->http_req,H_Cookie) == 1) {
        const char *cookie;
        if (http_GetHdr(ctx->http_req,H_Cookie,&cookie)) {
            g->original_cookie = strdup(cookie);
            if (!g->original_cookie) { free(g); VRT_fail(ctx,"Guest original input unavailable"); return; }
        }
    }
    p->priv = g; p->methods = &guest_methods;
    {
        const hdr_t projection = HDR("X-UltraCache-Warm-Projection");
        const hdr_t authorization = HDR("X-UltraCache-Warm-Projection-Authorization");
        const hdr_t delivery = HDR("X-UltraCache-Warm-Delivery");
        const char *value;
        unsigned fields = http_CountHdr(ctx->http_req,projection), proofs = http_CountHdr(ctx->http_req,authorization);
        unsigned deliveries = http_CountHdr(ctx->http_req,delivery);
        g->warm_requested = fields || proofs || deliveries;
        g->warm_single = fields == 1 && proofs == 1 && deliveries <= 1;
        g->warm_public = deliveries != 0;
        if (http_GetHdr(ctx->http_req,projection,&value)) g->warm_projection = strdup(value);
        if (http_GetHdr(ctx->http_req,authorization,&value)) g->warm_authorization = strdup(value);
        if (http_GetHdr(ctx->http_req,delivery,&value)) g->warm_delivery = strdup(value);
        if (g->warm_requested && !completed_publication_header_digest(ctx->http_req,"Accept-Encoding",NULL,0,g->warm_accept_encoding)) {
            VRT_fail(ctx,"Warm representation snapshot unavailable");
        }
    }
}
static void guest_disable(VRT_CTX) {
    struct guest_request *g = guest_context(ctx);
    if (g) g->disabled = 1;
}
VCL_STRING vmod_guest_key(VRT_CTX) {
    struct guest_request *g;
    if (ctx->req->esi_level || public_seed_dispatch(ctx)) return NULL;
    g = guest_context(ctx);
    return g && (!g->disabled || (g->warm_valid && (g->warm_guest_filling || g->warm_guest_probe))) && g->key
        ? WS_Copy(ctx->ws,g->key,-1) : NULL;
}
VCL_BOOL vmod_guest_shared_pending(VRT_CTX) {
    struct guest_request *g = guest_context(ctx);
    return !ctx->req->esi_level && !public_seed_dispatch(ctx) && g && g->shared_candidate && !g->disabled && !g->filling;
}
VCL_BOOL vmod_guest_fallback(VRT_CTX) {
    struct guest_request *g = guest_context(ctx);
    if (!vmod_guest_shared_pending(ctx) || ctx->req->restarts >= ctx->req->max_restarts) return 0;
    g->disabled = 1; g->shared_proved = 0;
    g->fallback_restart = ctx->req->restarts+1;
    return 1;
}
VCL_BOOL vmod_guest_fallback_ready(VRT_CTX) {
    struct guest_request *g = guest_context(ctx);
    const char *host;
    return !ctx->req->esi_level && g && g->disabled && g->shared_candidate &&
        g->fallback_restart && g->fallback_restart == ctx->req->restarts && g->url && g->host &&
        !strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") &&
        !strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,g->url) &&
        http_GetHdr(ctx->http_req,H_Host,&host) && !strcmp(host,g->host);
}

VCL_BOOL vmod_guest_warm_parent_result(VRT_CTX) {
    struct guest_request *g;
    if (ctx->req->esi_level) return 0;
    g = guest_context(ctx);
    return g && g->warm_valid && g->disabled;
}

VCL_BOOL vmod_guest_warm_public_result(VRT_CTX) {
    const struct guest_request *g = guest_context(ctx);
    return vmod_guest_warm_parent_result(ctx) && g->warm_public;
}

VCL_STRING vmod_guest_issuer_authorization(VRT_CTX, VCL_STRING credential, VCL_STRING canonical) {
    const char *host = NULL, *start, *end, *method, *url, *message;
    char *normalized;
    char digest[65];
    size_t i, length;
    method = ctx->http_bereq->hd[HTTP_HDR_METHOD].b; url = ctx->http_bereq->hd[HTTP_HDR_URL].b;
    if (!credential || !*credential || !delivery_relative(canonical) || !method || strcmp(method,"POST") ||
        !url || http_CountHdr(ctx->http_bereq,H_Host) != 1 || !http_GetHdr(ctx->http_bereq,H_Host,&host)) return NULL;
    start = host; while (*start == ' ' || *start == '\t') ++start;
    end = start+strlen(start); while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
    length = (size_t)(end-start); normalized = WS_Copy(ctx->ws,start,-1);
    if (!normalized || !length) return NULL;
    normalized[length] = 0;
    for (i = 0; i < length; ++i)
        if (normalized[i] >= 'A' && normalized[i] <= 'Z') normalized[i] += 'a'-'A';
    message = WS_Printf(ctx->ws,"ultracache-guest-issuer-v1\nPOST\n%s\n%s\n%s",normalized,url,canonical);
    if (!message || !delivery_hmac_sha256((const unsigned char *)credential,strlen(credential),
        (const unsigned char *)message,strlen(message),digest)) return NULL;
    return WS_Printf(ctx->ws,"v1:%s",digest);
}

enum delivery_phase { D_QUEUED, D_PREPARE, D_RETURN, D_READY,
    D_RECOVERY_QUEUED, D_RECOVERY, D_DELIVERED, D_DOCUMENT, D_DOCUMENT_SENT,
    D_RAW_PASS, D_RAW_DELIVERED, D_CONFLICT, D_RESELECT_QUEUED, D_RESELECT_READY,
    D_FINALIZE_QUEUED, D_FINALIZE, D_FINALIZE_RETURN, D_SOURCE_PERSONAL_QUEUED,
    D_FRAGMENT_OBJECT, D_FRAGMENT_METADATA, D_FRAGMENT_RETURN, D_FRAGMENT_SENT,
    D_SOURCE_BODY_OBJECT, D_FAILED };
enum public_source_stage { SOURCE_NONE, SOURCE_RESOLVER, SOURCE_CAPTURE, SOURCE_PERSONAL, SOURCE_COMPLETE };
enum reuse_lookup_result { REUSE_PLAN_MISS, REUSE_PLAN_HIT };
struct delivery_reuse_plan;
struct inventory_manifest;
static void inventory_manifest_free(struct inventory_manifest *);
struct reuse_scope;
enum public_seed_phase { PS_IDLE, PS_PROBE_QUEUED, PS_PROBE, PS_FILL_QUEUED, PS_FILL,
    PS_BATCH_QUEUED, PS_BATCH, PS_RETURN, PS_DONE };
enum inline_selection_version { INLINE_NONE = 0, INLINE_ABSENT_COOKIE = 1, INLINE_ORIGINAL_COOKIE = 2 };
struct public_seed_context {
    unsigned fill_repaired;
    unsigned fragment_cache_disabled;
    unsigned guest_disabled, guest_requested;
    enum inline_selection_version inline_allowed;
    enum public_seed_phase phase;
    enum delivery_phase return_phase;
    unsigned expected_restart, return_restart, hot, parsed, committed;
    uint64_t revision, declaration_identity;
    char registry_epoch[65], incarnation[65], scope_revision[65], receipt[65], parent_manifest[65];
    char *scope, *ticket, *operation, *expected_url, *missing;
    struct delivery_fragment_batch *plan;
    struct delivery_fragment_request *probe;
    struct delivery_fragment *rows, *cursor;
    struct delivery_fragment_failure *failed;
    size_t index;
};

/* A publication side effect, not another renderer or a private reuse grant. */
struct source_retention {
    struct delivery_public_selection *source;
    uint64_t declaration_identity, revision;
    char epoch[65], receipt[65];
    double deadline;
    unsigned phase, guest_disabled, restart, stored, warm_parent;
};
struct completed_publication_operation {
    char token[65], context[65], id[65];
    char original_accept_encoding[65]; /* Exact upload input before native restart normalization. */
    const char *operation; /* Fixed authenticated opcode, retained over restart. */
    char *reply, *scheme, *accept, *control_site, *control_host, *control_scope;
    size_t reply_length;
    unsigned phase, status; /* 0 control, 1 queued, 2 filling, 3 finished */
    unsigned stored_now; /* Only this operation's completed store, never a replay. */
};
static void delivery_reuse_release(VRT_CTX, struct delivery_reuse_plan *);
struct continuation {
    struct task association; /* only its owner slot is used */
    enum delivery_phase phase;
    unsigned restart, sent, complete, failed;
    const char *diagnostic_reason; /* fixed literal only, never request data */
    unsigned recovery_ready, recovery_sent, recovery_received, recovery_restart;
    unsigned snapshot_ready, snapshot_mode;
    unsigned selection_entry;
    unsigned reselect_attempted, conflict_verified;
    unsigned cold_entry, projected_lookup, warm_parent_only, warm_pair;
    enum public_source_stage source_stage;
    enum public_source_stage source_next;
    unsigned source_declined;
    unsigned source_projected, source_resolved_response, source_reselected, source_unstable;
    enum inline_selection_version inline_requested;
    unsigned inline_reply, inline_ephemeral;
    uint64_t inline_declaration_identity;
    unsigned personal_available, personal_requested, personal_reply;
    char *source_url, *source_cookie, *source_manifest;
    char *resolver_cookie, *projection_header;
    struct delivery_public_projection *projection;
    char source_generation[65];
    double source_deadline;
    unsigned guest_requested, guest_reply, guest_complete, guest_has_variant, guest_declined;
    unsigned guest_public_esi, guest_composition;
    char *guest_policy, *guest_epoch, *guest_key, *guest_canonical;
    unsigned cookie_delivery;
    unsigned source_frame_version; /* actual optional source operation, not browser input */
    unsigned debug_fallback;
    unsigned outcome; /* 0 unverified, 1 verified, 2 degraded; this owner only */
    double public_deadline, prepare_response_time;
    uint64_t occurrences;
    /* Identity check only; exact installed-engine lifetime still needs native
     * qualification. Also revalidate signed manifest/count on final delivery.
     * Never swap engine pointers. Default builds do not call private HSH APIs;
     * the experimental resolver requires a matching engine-source receipt. */
    const struct objcore *parent;
    char *url, *host, *site, *target, *manifest, *cookie, *encoding;
    char *retire_expression;
    char *selection_rules, *selection_policy, *wordpress_policy, *selection_actions, *selection_scope;
    char *candidate, *variant, *lookup_variant;
    char *conditional[6];
    char request_id[32];
    char *body;
    size_t length, capacity;
    struct delivery_fragment *fragments;
    struct delivery_fragment_batch *fragment_batch;
    struct delivery_fragment_results *fragment_results;
    struct delivery_fragment *fragment_cursor;
    struct delivery_fragment *fragment_metadata, *fragment_metadata_cursor;
    char fragment_ticket[65];
    unsigned fragment_metadata_done, fragment_fast;
    char *fragment_scope, *fragment_json, *fragment_resume_uri;
    size_t fragment_json_length;
    unsigned fragment_restart;
    unsigned fragment_error_status;
    struct delivery_reuse_plan *reuse_plan; /* same top-request owner, not a body store */
    struct delivery_public_parent *public_parent; /* same-request public bytes */
    struct delivery_private_document *document;
    struct delivery_public_selection *selection;
    struct delivery_public_selection *warm_source; /* same Warm owner, until both native fills */
    char warm_import[65], warm_generation[65]; /* current completed-source authority, not body storage */
    char reuse_origin_request[65], reuse_origin_challenge[65], reuse_recipe[65];
    char reuse_publication[65], reuse_representation[65];
    char *reuse_scope;
    char reuse_epoch[65], reuse_incarnation[65], reuse_native_policy[65], reuse_wp_policy[65], reuse_policy[65];
    unsigned reuse_negotiated;
    struct delivery_reuse_candidate *reuse_candidate;
    char reuse_binding[65], reuse_metadata_key[65];
    char *reuse_finalize_header, *reuse_metadata_uri;
    unsigned reuse_final_restart, reuse_done, reuse_failed, reuse_fetched, reuse_retry;
    unsigned reuse_fast;
    char reuse_discovery_revision[65];
    struct delivery_reuse_record *reuse_record;
    struct fields *public_headers;
    struct fields *document_headers;
    struct public_seed_context *public_seed;
    unsigned public_seed_retried;
    struct source_retention *source_retention;
    struct completed_publication_operation *completed_publication;
    /* Dormant internal acquisition owner; no negotiated protocol or caller yet. */
    struct delivery_public_inventory *public_inventory;
    struct worker *inventory_worker; /* refreshed by the current TOP owner */
    struct inventory_manifest *inventory_manifest;
    struct inventory_fetch_result *inventory_results;
    struct delivery_copy_state *copy_state;
    struct delivery_source_frame *source_frame; /* optional exact prepare analysis lease */
    struct delivery_script_projection *script_projection_pending; /* same actual prepare only */
    unsigned script_projection_present;
    unsigned script_source_complete; /* explicit complete source requires projection */
    struct source_body_admission *source_body;
};
static int completed_publication_current_locked(const struct continuation *);
static int completed_publication_vary_current_locked(VRT_CTX, const struct continuation *);
static int completed_publication_recv(VRT_CTX, struct continuation *);
static void completed_publication_free(struct continuation *);
static int source_retention_capture(VRT_CTX, struct continuation *);
static int source_retention_current(const struct continuation *);
static int source_retention_begin(VRT_CTX, struct continuation *);
static int source_retention_finish(VRT_CTX, struct continuation *);
static void source_retention_warm_finish(VRT_CTX, struct continuation *);
static int source_retention_resume(VRT_CTX, struct continuation *);
static int source_retention_backend(VRT_CTX, struct continuation *, struct task *);
static void source_retention_free(struct continuation *);
static void source_retention_response(VRT_CTX);
static int source_retention_filling(const struct continuation *d) {
    return d && d->source_retention && d->source_retention->phase == 2;
}
static int public_seed_capture(VRT_CTX, struct continuation *);
static int public_seed_accept(VRT_CTX, struct continuation *, struct delivery_public_selection *);
static void public_seed_free(struct continuation *);
static int public_seed_start(VRT_CTX, struct continuation *);
static int public_seed_recv(VRT_CTX, struct continuation *);
static int public_seed_hot(VRT_CTX, struct vmod_priv *);
static int public_seed_current(const struct continuation *);
static int public_seed_missing(struct public_seed_context *);
static int public_seed_batch(VRT_CTX, struct continuation *);
static const struct delivery_fragment *public_seed_named(const struct continuation *, const char *);
static const struct delivery_fragment_failure *public_seed_failed_named(const struct continuation *, const char *);
static int public_seed_source(VRT_CTX, struct continuation *, const struct delivery_fragment *);
static int public_seed_commit(struct continuation *);
static int public_seed_restart_current(VRT_CTX, struct continuation *);
static const char *delivery_personal_cookie(const struct continuation *d) {
    return d->resolver_cookie ? d->resolver_cookie : d->cookie ? d->cookie : "";
}
static int delivery_snapshot_headers(VRT_CTX, struct continuation *);
static int public_selection_parse(VRT_CTX, struct continuation *);
static int public_selection_accept(VRT_CTX, struct continuation *);
static int inline_selection_parse(VRT_CTX, struct continuation *);
/* Version 2 is an additive accepted declaration, never an inferred browser
 * capability. Version 1 keeps its exact absent-Cookie contract. */
static enum inline_selection_version inline_selection_operation(VRT_CTX,
    const struct continuation *d, const struct guest_request *g, unsigned available, unsigned cookie_available) {
    if (!available || !g || g->disabled || g->warm_requested ||
        http_CountHdr(ctx->http_req,H_Authorization)) return INLINE_NONE;
    if (!d->cookie) return g->eligible ? INLINE_ABSENT_COOKIE : INLINE_NONE;
    /* Cookie-bearing inputs are deliberately not absent-cookie eligible.
     * Only the existing declared Shared/Variant projected candidate may ask
     * for v2; its reply still needs the actual provider/issuer input proof. */
    return cookie_available && g->shared_candidate && g->projected_fill
        ? INLINE_ORIGINAL_COOKIE : INLINE_NONE;
}
static int warm_parent_select(VRT_CTX, struct continuation *);
static int public_selection_vcl_event(enum vcl_event_e);
static void reuse_registry_free(void);
static int delivery_reuse_capture_parent(VRT_CTX, struct continuation *);
static int delivery_request_restarts(VRT_CTX, unsigned);
static void delivery_request_url(VRT_CTX, const char *);
static void delivery_reuse_candidate_capture(VRT_CTX, struct continuation *, const char *, size_t);
static int delivery_reuse_schedule(VRT_CTX, struct vmod_priv *, struct continuation *);
static int delivery_reuse_recv(VRT_CTX, struct continuation *);
static int delivery_reuse_finish(VRT_CTX, struct continuation *);
static int delivery_reuse_try_hit(VRT_CTX, struct vmod_priv *, struct continuation *);
static int fragment_dispatch_owner(VRT_CTX, const struct continuation *);
static int fragment_source_owned(const struct continuation *, const char *, const char *);
static int fragment_authority_current(const struct continuation *, const struct delivery_fragment *);
static int fragment_cache_allowed_locked(const char *, const char *, const char *);
static int fragment_declaration_active(VRT_CTX, const char *);
static int fragment_admission_try_hit(VRT_CTX, struct continuation *);
static int fragment_admission_sources(struct continuation *);
static int fragment_admission_source_current(const struct continuation *, const struct delivery_fragment *);
static void fragment_admission_publish(struct continuation *);
static const char filter_task_token;
static const char private_filter_task_token;
static const hdr_t h_key = HDR("X-SCP-Cookie-Handoff");
static const hdr_t h_version = HDR("X-UltraCache-Delivery-Version");
static const hdr_t h_phase = HDR("X-UltraCache-Delivery-Phase");
static const hdr_t h_request = HDR("X-UltraCache-Delivery-Request");
static const hdr_t h_original = HDR("X-UltraCache-Delivery-Original-URL");
static const hdr_t h_manifest = HDR("X-UltraCache-Delivery-Manifest");
static const hdr_t h_recovery = HDR("X-UltraCache-Delivery-Recovery");
static const hdr_t h_recovery_version = HDR("X-UltraCache-Delivery-Recovery-Version");
static const hdr_t h_request_snapshot_version = HDR("X-UltraCache-Delivery-Request-Snapshot-Version");
static const hdr_t h_private_key = HDR("X-SCP-Private-Key");
static const hdr_t h_private_cache_version = HDR("X-UltraCache-Delivery-Private-Cache-Version");
static const hdr_t h_adapter_site = HDR("X-SCP-Site");
static const hdr_t h_private_document_version = HDR("X-UltraCache-Delivery-Private-Document-Version");
static const hdr_t h_selection_version = HDR("X-UltraCache-Delivery-Public-Selection-Version");
static const hdr_t h_selection_policy = HDR("X-UltraCache-Delivery-Policy");
static const hdr_t h_wordpress_policy = HDR("X-UltraCache-Delivery-WordPress-Policy");
static const hdr_t h_selection_actions = HDR("X-UltraCache-Delivery-Public-Selection-Actions");
static const hdr_t h_selection_scope = HDR("X-UltraCache-Delivery-Public-Selection-Scope");
static const char selection_content_type[] = "application/vnd.ultracache.delivery+json";
static const hdr_t h_reselect_version = HDR("X-UltraCache-VCL-Publication-Reselect-Version");
static const hdr_t h_conflict_version = HDR("X-UltraCache-Delivery-Conflict-Version");
static const hdr_t h_conflict = HDR("X-UltraCache-Delivery-Conflict");
static const hdr_t h_manifest_digest = HDR("X-UltraCache-Delivery-Manifest-SHA256");
static const hdr_t h_set_cookie2 = HDR("Set-Cookie2");
static const hdr_t h_contained_error = HDR("X-UltraCache-ESI-Error-Contained");
static const hdr_t h_delivery_outcome = HDR("X-UltraCache-Delivery-Outcome");
static const hdr_t h_lookup_variant = HDR("X-SCP-Admin-Variant");
static const hdr_t h_cookie_delivery = HDR("X-UltraCache-Cookie-Delivery");
static const hdr_t h_guest_version = HDR("X-UltraCache-Delivery-Guest-Publication-Version");
static const hdr_t h_guest_policy = HDR("X-UltraCache-Delivery-Guest-Publication-Policy");
static const hdr_t h_inline_version = HDR("X-UltraCache-Delivery-Inline-Selection-Version");
static const hdr_t h_personal_version = HDR("X-UltraCache-Delivery-Personal-Version");
static const hdr_t h_guest_object_key = HDR("X-SCP-Guest-Key");
static const hdr_t h_guest_object_manifest = HDR("X-SCP-Guest-Manifest");
static const hdr_t h_guest_object_complete = HDR("X-SCP-Guest-Complete");
static const hdr_t h_guest_object_kind = HDR("X-SCP-Guest-Kind");
static const hdr_t h_surrogate_control = HDR("Surrogate-Control");
static const hdr_t conditional_headers[] = {
    HDR("Range"), HDR("If-None-Match"), HDR("If-Modified-Since"), HDR("If-Match"),
    HDR("If-Unmodified-Since"), HDR("If-Range")
};

static struct handoff *delivery_entry(uint64_t key) {
    struct handoff *e = buckets[key % BUCKETS];
    while (e && e->key != key) e = e->next;
    return e;
}
static const struct delivery_fragment *delivery_fragment_named(const struct continuation *d, const char *url) {
    const struct delivery_fragment *f;
    if (!d || !url) return NULL;
    f = public_seed_named(d,url); if (f) return f;
    for (f = d->fragments; f; f = f->next) if (!strcmp(f->url,url)) return f;
    for (f = d->fragment_metadata; f; f = f->next) if (!strcmp(f->url,url)) return f;
    return NULL;
}

/* Detach the association before releasing its source-analysis lease. A verified
 * publication reselection owns a new request/publication, never the old frame,
 * COPY, native pins or pending artifact. Keep the actual visitor and retry
 * history on the continuation; no stored object is purged or re-attested. */
static void delivery_source_analysis_reset(VRT_CTX, struct continuation *d) {
    d->inventory_worker = ctx->req->wrk;
    delivery_inventory_free(d->public_inventory); d->public_inventory = NULL;
    inventory_manifest_free(d->inventory_manifest); d->inventory_manifest = NULL;
    inventory_fetch_results_free(d->inventory_results); d->inventory_results = NULL;
    delivery_copy_state_free(d->copy_state); d->copy_state = NULL;
    delivery_script_projection_free(d->script_projection_pending); d->script_projection_pending = NULL;
    delivery_source_frame_free(d->source_frame); d->source_frame = NULL;
    source_body_free(d->source_body); d->source_body = NULL;
    d->source_frame_version = d->script_projection_present = d->script_source_complete = 0;
}
static void delivery_fini(VRT_CTX, void *value) {
    struct continuation *d = value;
    unsigned i;
    /* The table lock excludes an aborting backend filter before freeing d. */
    close_owner(&d->association);
    delivery_source_analysis_reset(ctx,d);
    source_retention_free(d);
    completed_publication_free(d);
    public_seed_free(d);
    delivery_reuse_release(ctx,d->reuse_plan);
    delivery_reuse_candidate_free(d->reuse_candidate); free(d->reuse_scope);
    delivery_mutation_header_free(d->reuse_finalize_header); free(d->reuse_metadata_uri);
    delivery_reuse_record_free(d->reuse_record);
    free(d->guest_policy); free(d->guest_epoch); free(d->guest_key); free(d->guest_canonical);
    free(d->source_url); free(d->source_cookie); free(d->source_manifest);
    free(d->resolver_cookie); free(d->projection_header); delivery_public_projection_free(d->projection);
    free(d->retire_expression);
    free(d->url); free(d->host); free(d->site); free(d->target); free(d->cookie); free(d->encoding);
    free(d->selection_rules); free(d->selection_policy); free(d->wordpress_policy);
    free(d->selection_actions); free(d->selection_scope); free(d->candidate); free(d->variant); free(d->lookup_variant);
    delivery_selection_free(d->selection);
    delivery_selection_free(d->warm_source);
    delivery_manifest_free(d->manifest);
    for (i = 0; i < 6; ++i) free(d->conditional[i]);
    free(d->body);
    if (d->fragment_results) d->fragment_results->rendered = d->fragments;
    else delivery_free_fragments(d->fragments);
    delivery_fragment_results_free(d->fragment_results);
    delivery_fragment_batch_free(d->fragment_batch);
    delivery_free_fragments(d->fragment_metadata);
    free(d->fragment_scope); free(d->fragment_json); free(d->fragment_resume_uri);
    clear_fields(d->public_headers);
    clear_fields(d->document_headers);
    delivery_private_document_free(d->document);
    delivery_public_parent_free(d->public_parent); free(d);
}
static const struct vmod_priv_methods delivery_methods = {
    .magic = VMOD_PRIV_METHODS_MAGIC, .type = "ultracache-delivery-top", .fini = delivery_fini,
};

static int delivery_copy_header(const struct http *hp, hdr_t h, char **out) {
    const char *s;
    *out = NULL;
    if (!http_GetHdr(hp, h, &s)) return 1;
    *out = strdup(s);
    return *out != NULL;
}

static int delivery_restore_header(VRT_CTX, hdr_t h, const char *s) {
    /* Repeated owned restarts must not copy an unchanged original Cookie into
     * the finite client workspace again. Preserve absent/empty distinctions;
     * duplicate or changed fields still take the normal restore path. */
    const char *current = NULL;
    unsigned count = http_CountHdr(ctx->http_req,h);
    if ((!s && !count) || (s && count == 1 &&
        http_GetHdr(ctx->http_req,h,&current) && !strcmp(current,s)))
        return !WS_Overflowed(ctx->ws);
    http_Unset(ctx->http_req, h);
    if (s) http_ForceHeader(ctx->http_req, h, s);
    return !WS_Overflowed(ctx->ws);
}

static int delivery_restore(VRT_CTX, const struct continuation *d) {
    unsigned i;
    const char *current = ctx->http_req->hd[HTTP_HDR_URL].b;
    if (!current || strcmp(current,d->url))
        delivery_request_url(ctx,d->url);
    if (!delivery_restore_header(ctx, H_Host, d->host) ||
        !delivery_restore_header(ctx, H_Cookie, d->cookie) ||
        !delivery_restore_header(ctx, H_Accept_Encoding, d->encoding)) return 0;
    for (i = 0; i < 6; ++i)
        if (!delivery_restore_header(ctx, conditional_headers[i], d->conditional[i])) return 0;
    return 1;
}

static int delivery_source_resolver_update(struct continuation *d, struct delivery_public_projection *p) {
    char *candidate = NULL, *wire = NULL, *header = NULL;
    if (!delivery_public_projection_candidate(p,d->resolver_cookie ? d->resolver_cookie : d->cookie,
            d->selection_rules,&candidate) ||
        !(wire = delivery_public_projection_cookie(p,d->selection_rules)) ||
        !(header = delivery_public_projection_header(p))) {
        free(candidate); free(wire); free(header); return 0;
    }
    free(d->resolver_cookie); d->resolver_cookie = candidate;
    free(d->source_cookie); d->source_cookie = wire;
    free(d->projection_header); d->projection_header = header;
    delivery_public_projection_free(d->projection); d->projection = p;
    return 1;
}
static int delivery_parse(VRT_CTX, struct continuation *d) {
    char *legacy = NULL, *candidate = NULL;
    char *source_proposal = NULL;
    size_t source_proposal_length = 0;
    size_t legacy_length = 0, candidate_length = 0;
    int ok;
    if (d->fragment_batch) {
        ok = delivery_fragment_envelope_parse_v1(d->body,d->length,d->request_id,d->url,
            d->fragment_batch,&d->fragment_results);
        if (ok) d->fragments = d->fragment_results->rendered;
        free(d->body); d->body = NULL; d->length = d->capacity = 0;
        return ok;
    }
    if (d->inline_reply) {
        ok = inline_selection_parse(ctx,d);
        free(d->body); d->body = NULL; d->length = d->capacity = 0;
        return ok;
    }
    if (d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER) {
        struct delivery_public_selection *source = NULL;
        struct delivery_public_projection *resolved = NULL;
        struct delivery_private_document *document = NULL;
        d->source_next = SOURCE_PERSONAL;
        if (d->source_declined) ok = d->length == 0;
        else if (d->source_projected) {
            ok = delivery_projected_selection_parse_manifest_diagnostic(d->body,d->length,d->request_id,
                d->source_stage == SOURCE_RESOLVER ? d->url : d->source_url,
                d->selection_policy,d->wordpress_policy,
                d->source_stage == SOURCE_RESOLVER ? DELIVERY_PROJECTED_RESOLVER : DELIVERY_PROJECTED_PARENT,
                &source,&document,&resolved,&d->diagnostic_reason,d->source_frame_version);
            if (ok && resolved) {
                char *wire = delivery_public_projection_cookie(resolved,d->selection_rules);
                ok = wire && d->source_resolved_response;
                free(wire);
                if (ok && d->source_stage == SOURCE_RESOLVER) {
                    ok = delivery_source_resolver_update(d,resolved);
                    if (ok) { resolved = NULL; d->source_next = SOURCE_CAPTURE; }
                } else if (ok && !d->source_reselected) {
                    /* Only the actual visitor's resolver may issue its next
                     * public cookies. A pure source tuple is never an issuer. */
                    if (ctx->req->max_restarts > UINT_MAX-2 ||
                        !delivery_request_restarts(ctx,ctx->req->max_restarts+2)) ok = 0;
                    else {
                        d->source_reselected = 1; d->source_next = SOURCE_RESOLVER;
                    }
                } else if (ok) {
                    d->source_unstable = d->source_declined = 1;
                }
            } else if (ok) ok = source && !d->source_resolved_response &&
                delivery_public_projection_equal(source->resolved,d->projection);
        } else ok = delivery_public_source_parse_manifest_diagnostic(d->body,d->length,d->request_id,d->source_url,
            d->selection_policy,d->wordpress_policy,&source,&d->diagnostic_reason,d->source_frame_version);
        if (ok && source && !d->source_declined) {
            if (*d->warm_import && !completed_publication_warm_source_current(ctx,d,source)) {
                delivery_selection_free(source);
                delivery_private_document_free(document); delivery_public_projection_free(resolved);
                d->diagnostic_reason = "warm-import-source-binding";
                return 0;
            }
            d->source_manifest = strdup(source->manifest);
            memcpy(d->source_generation,source->parent->generation,65);
            d->source_deadline = d->prepare_response_time+(double)source->parent->fresh_remaining;
            if (d->source_retention && d->source_retention->warm_parent)
                d->source_retention->deadline = d->source_deadline;
            ok = d->source_manifest != NULL;
            /* This existing authenticated refill owner needs the public ESI
             * representation, not a personal rendering. Keep the verified
             * source in the same request-owned snapshot path as normal
             * selection; never manufacture fragments or replay source cookies. */
            if (ok && d->source_stage == SOURCE_CAPTURE && source->source_only &&
                vmod_guest_warm_public_result(ctx)) {
                if (d->warm_pair) {
                    d->warm_source = source; source = NULL;
                } else {
                    d->selection = source; source = NULL;
                    ok = public_selection_accept(ctx,d);
                    if (ok) {
                        d->warm_parent_only = 1;
                        d->source_stage = SOURCE_COMPLETE;
                        if (d->source_deadline < d->public_deadline) d->public_deadline = d->source_deadline;
                    }
                }
            }
        }
        delivery_private_document_free(document); delivery_public_projection_free(resolved);
        delivery_selection_free(source);
        free(d->body); d->body = NULL; d->length = d->capacity = 0;
        return ok;
    }
    if (d->source_frame) {
        char *original = NULL;
        size_t original_length = 0;
        unsigned present = 0;
        int ready;
        pthread_mutex_lock(&lock); ready = source_frame_adoption_ready_locked(d); pthread_mutex_unlock(&lock);
        if (!ready || !delivery_source_body_envelope_split(d->body,d->length,&original,&original_length,
            &source_proposal,&source_proposal_length)) { ok = 0; goto parsed; }
        free(d->body); d->body = original; d->length = original_length; d->capacity = original_length+1;
        original = NULL; original_length = 0;
        if (!ready || !delivery_script_projection_envelope_split(d->body,d->length,&original,&original_length,
            &d->script_projection_pending,&present,&d->script_source_complete)) { ok = 0; goto parsed; }
        d->script_projection_present = present;
        if (original) {
            free(d->body); d->body = original; d->length = original_length; d->capacity = original_length+1;
        }
        if (d->script_source_complete && !d->script_projection_pending) {
            d->diagnostic_reason = "complete-script-projection-required"; ok = 0; goto parsed;
        }
    }
    if (d->reuse_negotiated && delivery_reuse_envelope_split(d->body,d->length,
        &legacy,&legacy_length,&candidate,&candidate_length)) {
        free(d->body); d->body = legacy; d->length = legacy_length; d->capacity = legacy_length+1;
    }
    ok = d->selection_entry ? public_selection_parse(ctx,d) :
        delivery_cookie_envelope_parse(d->body,d->length,d->request_id,d->url,
            d->occurrences,(int)d->cookie_delivery,&d->fragments,&d->public_parent,&d->document);
    /* A complete fragment-source declaration cannot escape the binding owner
     * through the standalone document/compiled-guest delivery branches. */
    if (ok && d->script_source_complete && (d->document || d->guest_complete)) {
        d->diagnostic_reason = "complete-script-source-envelope"; ok = 0;
    }
    if (ok && candidate && !d->source_frame && !d->document && !d->guest_complete)
        delivery_reuse_candidate_capture(ctx,d,candidate,candidate_length);
    if (ok && source_proposal && d->script_source_complete && !d->document && !d->guest_complete)
        source_body_capture(ctx,d,source_proposal,source_proposal_length);
parsed:
    free(source_proposal);
    free(candidate);
    free(d->body); d->body = NULL; d->length = d->capacity = 0;
    return ok;
}

static void delivery_log_fallback(VRT_CTX, struct continuation *d) {
    /* The application emits this aggregate only under its existing Debug
     * setting. Log after complete validation, bound to this native request. */
    if (!d->debug_fallback) return;
    d->debug_fallback = 0;
    if (ctx->vsl) VSLb(ctx->vsl,SLT_VCL_Log,
        "UltraCache prepare degraded: contained renderer fallback");
}

static int delivery_header_name(const char *line, const char *name) {
    size_t length = strlen(name);
    return !strncasecmp(line,name,length) && line[length] == ':';
}
static int delivery_connection_field(const struct http *hp, const char *line) {
    unsigned i;
    const char *colon = strchr(line,':');
    size_t length = colon ? (size_t)(colon-line) : 0;
    if (!length) return 0;
    for (i = HTTP_HDR_FIRST; i < hp->nhd; ++i) {
        const char *p = hp->hd[i].b;
        if (!p || !delivery_header_name(p,"Connection")) continue;
        p = strchr(p,':')+1;
        while (*p) {
            const char *start, *end;
            while (*p == ' ' || *p == '\t' || *p == ',') ++p;
            start = p;
            while (*p && *p != ',') ++p;
            end = p;
            while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
            if ((size_t)(end-start) == length && !strncasecmp(start,line,length)) return 1;
        }
    }
    return 0;
}
/* Fresh prepare headers belong to this complete visitor document. Never
 * reuse validators/CSP/length from the selected public parent or JSON wire. */
static int delivery_document_headers(const struct http *hp, struct fields **output, int encoded) {
    struct fields **tail = output;
    unsigned i;
    for (i = HTTP_HDR_FIRST; i < hp->nhd; ++i) {
        const char *line = hp->hd[i].b;
        struct fields *field;
        if (!line) continue;
        if (delivery_connection_field(hp,line) ||
            delivery_header_name(line,"Set-Cookie") || delivery_header_name(line,"Set-Cookie2") ||
            delivery_header_name(line,"Content-Type") || delivery_header_name(line,"Content-Length") ||
            (!encoded && delivery_header_name(line,"Content-Encoding")) || delivery_header_name(line,"Cache-Control") ||
            delivery_header_name(line,"Surrogate-Control") || delivery_header_name(line,"Pragma") ||
            delivery_header_name(line,"Expires") || delivery_header_name(line,"ETag") ||
            delivery_header_name(line,"Last-Modified") || delivery_header_name(line,"Age") ||
            delivery_header_name(line,"Date") || delivery_header_name(line,"Connection") ||
            delivery_header_name(line,"Transfer-Encoding") || delivery_header_name(line,"Trailer") ||
            delivery_header_name(line,"Keep-Alive") || delivery_header_name(line,"Proxy-Connection") ||
            delivery_header_name(line,"TE") || delivery_header_name(line,"Upgrade") ||
            delivery_header_name(line,"Via") || delivery_header_name(line,"Server") || delivery_header_name(line,"X-Varnish") ||
            !strncasecmp(line,"X-SCP-",6) || !strncasecmp(line,"X-HVH-",6) || !strncasecmp(line,"X-WV-",5) ||
            !strncasecmp(line,"X-Cache",7) || !strncasecmp(line,"X-Hestia-Varnish",16) ||
            !strncasecmp(line,"X-Webuzo-Varnish",16) || !strncasecmp(line,"X-UltraCache-Delivery-",22) ||
            !strncasecmp(line,"X-UltraCache-ESI-",17) ||
            !strncasecmp(line,"X-UltraCache-VCL-",sizeof("X-UltraCache-VCL-")-1) ||
            !strncasecmp(line,"X-UltraCache-Public-Selection-",sizeof("X-UltraCache-Public-Selection-")-1)) continue;
        field = calloc(1,sizeof(*field));
        if (!field) return 0;
        field->line = strdup(line);
        if (!field->line) { free(field); return 0; }
        *tail = field; tail = &field->next;
    }
    return 1;
}
static int delivery_original_owner(VRT_CTX, const struct continuation *d) {
    const char *site = NULL, *host = NULL;
    return ctx->req->esi_level == 0 && d->site &&
        http_GetHdr(ctx->http_req,h_adapter_site,&site) && !strcmp(d->site,site) &&
        http_GetHdr(ctx->http_req,H_Host,&host) && !strcmp(d->host,host) &&
        !strcmp(d->url,ctx->http_req->hd[HTTP_HDR_URL].b) &&
        !strcmp("GET",ctx->http_req->hd[HTTP_HDR_METHOD].b) &&
        ctx->req->restarts == d->restart+(d->selection_entry ? 0 : 1);
}
static int delivery_append_cookies(VRT_CTX, struct continuation *d) {
    struct fields *f;
    pthread_mutex_lock(&lock);
    for (f = d->association.owner->fields; f; f = f->next) {
        const char *line = WS_Copy(ctx->ws,f->line,-1);
        if (!line || ctx->http_resp->nhd >= ctx->http_resp->shd) { d->failed = 1; break; }
        http_SetHeader(ctx->http_resp,line);
    }
    clear_fields(d->association.owner->fields); d->association.owner->fields = NULL;
    pthread_mutex_unlock(&lock);
    return !d->failed && !WS_Overflowed(ctx->ws);
}

static enum vfp_status delivery_filter_init(VRT_CTX, struct vfp_ctx *vc, struct vfp_entry *vfe) {
    struct vmod_priv *priv = VRT_priv_task_get(ctx, &filter_task_token);
    (void)vc;
    if (!priv || !priv->priv) return VFP_ERROR;
    /* Keep only an integer key: abort may destroy the owning client early. */
    vfe->priv1 = priv->priv;
    return VFP_OK;
}
static enum vfp_status delivery_filter_pull(struct vfp_ctx *vc, struct vfp_entry *vfe, void *p, ssize_t *lp) {
    enum vfp_status status = VFP_Suck(vc,p,lp);
    uint64_t key = *(const uint64_t *)vfe->priv1;
    struct handoff *entry;
    struct continuation *d;
    int failed = 0;
    size_t needed = 0, capacity = 0;
    pthread_mutex_lock(&lock);
    entry = delivery_entry(key);
    d = entry ? entry->delivery : NULL;
    if (!d) failed = 1;
    else if (status == VFP_ERROR || *lp < 0 ||
        !delivery_buffer_growth(d->length,d->capacity,(size_t)*lp,&needed,&capacity)) failed = 1;
    else {
        if (needed > d->capacity) {
            char *body = realloc(d->body,capacity);
            if (!body) failed = 1;
            else { d->body = body; d->capacity = capacity; }
        }
        if (!failed) {
            if (*lp) memcpy(d->body+d->length,p,(size_t)*lp);
            d->length += (size_t)*lp; d->body[d->length] = '\0';
            if (status == VFP_END) d->complete = 1;
        }
    }
    if (failed && d) {
        if (d->phase == D_FINALIZE) d->reuse_failed = 1;
        else d->failed = 1;
    }
    pthread_mutex_unlock(&lock);
    if (failed) return VFP_Error(vc,"UltraCache delivery capture failed");
    return status;
}
static const struct vfp delivery_filter = {
    .name = "uc_delivery_capture", .init = delivery_filter_init, .pull = delivery_filter_pull,
};

/* Quote exact ban operands for the supported std.ban interface. */
static char *delivery_ban_operand(const char *value) {
    const unsigned char *p;
    size_t n = 0;
    char *out, *at;
    if (!value) return NULL;
    for (p = (const unsigned char *)value; *p; ++p) {
        if (*p < 32 || *p == 127 || n > SIZE_MAX-2) return NULL;
        n += (*p == '"' || *p == '\\') ? 2 : 1;
    }
    if (n > SIZE_MAX-3 || !(out = malloc(n+3))) return NULL;
    at = out; *at++ = '"';
    for (p = (const unsigned char *)value; *p; ++p) {
        if (*p == '"' || *p == '\\') *at++ = '\\';
        *at++ = (char)*p;
    }
    *at++ = '"'; *at = 0; return out;
}
static char *delivery_retirement(VRT_CTX, const struct continuation *d) {
    const char *site = NULL, *host = NULL, *url = NULL, *header = NULL;
    char *qs = NULL, *qh = NULL, *qu = NULL, *qt = NULL, *result = NULL;
    const char *expression;
    if (http_CountHdr(ctx->http_resp,HDR("X-HVH-Site")) == 1 &&
        http_GetHdr(ctx->http_resp,HDR("X-HVH-Site"),&site)) header = "X-HVH-Site";
    else if (http_CountHdr(ctx->http_resp,HDR("X-WV-Site")) == 1 &&
        http_GetHdr(ctx->http_resp,HDR("X-WV-Site"),&site)) header = "X-WV-Site";
    if (!header || !site || !d->site || strcmp(site,d->site) ||
        !http_GetHdr(ctx->http_resp,HDR("X-Cache-Object-Host"),&host) || strcmp(host,d->host) ||
        !http_GetHdr(ctx->http_resp,HDR("X-Cache-Object-URL"),&url)) return NULL;
    qs = delivery_ban_operand(site); qh = delivery_ban_operand(host);
    qu = delivery_ban_operand(url); qt = delivery_ban_operand(d->target);
    if (qs && qh && qu && qt) {
        expression = WS_Printf(ctx->ws,"obj.http.%s == %s && obj.http.X-Cache-Object-Host == %s && obj.http.X-Cache-Object-URL == %s && obj.http.X-UltraCache-Delivery-Prepare == %s",header,qs,qh,qu,qt);
        if (expression) result = strdup(expression);
    }
    free(qs); free(qh); free(qu); free(qt); return result;
}
static int delivery_header_equals(const struct http *hp, hdr_t name, const char *expected) {
    const char *value;
    return expected && http_CountHdr(hp,name) == 1 && http_GetHdr(hp,name,&value) && !strcmp(value,expected);
}
/* Only the negotiated pre-bootstrap conflict can authorize another entry. */
static int guest_object_matches(VRT_CTX, const char *key, const char *manifest) {
    const char *value;
    char digest[65];
    return key && delivery_header_equals(ctx->http_resp,h_guest_object_key,key) &&
        (delivery_header_equals(ctx->http_resp,h_guest_object_complete,"1") ||
         (guest_context(ctx) && guest_context(ctx)->public_esi &&
          delivery_header_equals(ctx->http_resp,h_guest_object_kind,"public-esi-v1"))) &&
        http_CountHdr(ctx->http_resp,h_guest_object_manifest) == 1 &&
        http_GetHdr(ctx->http_resp,h_guest_object_manifest,&value) && strlen(value) == 64 &&
        strspn(value,"0123456789abcdef") == 64 &&
        (!manifest || (delivery_selection_digest((const unsigned char *)manifest,strlen(manifest),digest) &&
            !strcmp(value,digest)));
}
VCL_BOOL vmod_guest_result(VRT_CTX) {
    struct guest_request *g;
    if (ctx->req->esi_level) return 0;
    g = guest_context(ctx);
    const char *manifest;
    return g && !g->disabled && g->key && guest_object_matches(ctx,g->key,NULL) &&
        (!g->shared_candidate || (g->shared_proved &&
            http_GetHdr(ctx->http_resp,h_guest_object_manifest,&manifest) && !strcmp(manifest,g->shared_manifest)));
}

VCL_BOOL vmod_guest_public_esi(VRT_CTX) {
    const struct guest_request *g = guest_context(ctx);
    return g && g->public_esi && !g->disabled;
}
VCL_BOOL vmod_guest_composition_result(VRT_CTX) {
    return vmod_guest_result(ctx) && vmod_guest_public_esi(ctx) &&
        delivery_header_equals(ctx->http_resp,h_guest_object_kind,"public-esi-v1");
}

static int delivery_conflict(VRT_CTX, const struct continuation *d) {
    const char *reason;
    char digest[65];
    return !d->selection_entry && !d->reselect_attempted && d->sent == 1 && !d->failed &&
        d->retire_expression && d->manifest && !d->complete && !d->length && !d->fragments &&
        !d->public_parent && !d->document && !d->association.owner->fields &&
        http_GetStatus(ctx->http_beresp) == 409 &&
        !http_CountHdr(ctx->http_beresp,H_Set_Cookie) && !http_CountHdr(ctx->http_beresp,h_set_cookie2) &&
        delivery_header_equals(ctx->http_beresp,h_conflict_version,"1") &&
        http_CountHdr(ctx->http_beresp,h_conflict) == 1 && http_GetHdr(ctx->http_beresp,h_conflict,&reason) &&
        (!strcmp(reason,"publication-binding-mismatch") || !strcmp(reason,"public-publication-unavailable")) &&
        delivery_header_equals(ctx->http_beresp,h_request,d->request_id) &&
        delivery_header_equals(ctx->http_beresp,h_original,d->url) &&
        delivery_header_equals(ctx->http_beresp,H_Content_Length,"0") &&
        !http_CountHdr(ctx->http_beresp,H_Content_Encoding) &&
        !http_CountHdr(ctx->http_beresp,H_Transfer_Encoding) &&
        ctx->bo->htc && ctx->bo->htc->body_status == BS_NONE &&
        delivery_selection_digest((const unsigned char *)d->manifest,strlen(d->manifest),digest) &&
        delivery_header_equals(ctx->http_beresp,h_manifest_digest,digest);
}
VCL_BOOL vmod_delivery_conflict_response(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct handoff *entry;
    struct continuation *d;
    int valid = 0;
    if (!task || !task->key) return 0;
    pthread_mutex_lock(&lock);
    entry = delivery_entry(task->key); d = entry ? entry->delivery : NULL;
    if (d && d->phase == D_PREPARE) {
        valid = d->conflict_verified = delivery_conflict(ctx,d);
    }
    pthread_mutex_unlock(&lock);
    return valid;
}
VCL_STRING vmod_delivery_retire(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    return d && d->phase == D_RESELECT_QUEUED && d->reselect_attempted && d->retire_expression
        ? WS_Copy(ctx->ws,d->retire_expression,-1) : NULL;
}
VCL_BOOL vmod_delivery_reselect_pending(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    return !ctx->req->esi_level && d && d->phase == D_RESELECT_READY && d->reselect_attempted && !d->failed;
}

VCL_INT vmod_delivery_recv(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    const char *url;
    unsigned i;
    int encoding = copy_encode_recv(ctx);
    if (encoding) return encoding;
    if (inventory_probe_ingress(ctx) || inventory_fetch_active(ctx)) return 0;
    if (!d) return 0;
    if (d->completed_publication && d->completed_publication->phase) return completed_publication_recv(ctx,d);
    if (!ctx->req->esi_level && d->phase == D_SOURCE_BODY_OBJECT) return source_body_recv(ctx,d);
    if (!ctx->req->esi_level && d->source_retention && d->source_retention->phase == 3 &&
        !source_retention_resume(ctx,d)) return -1;
    if (!ctx->req->esi_level && d->public_seed && d->public_seed->phase > PS_IDLE && d->public_seed->phase < PS_DONE) {
        int seed = public_seed_recv(ctx,d);
        if (seed != 4) return seed;
    }
    if (!ctx->req->esi_level && d->phase == D_SOURCE_PERSONAL_QUEUED &&
        ctx->req->restarts == d->restart+1) {
        if (!delivery_restore(ctx,d)) return -1;
        http_ForceHeader(ctx->http_req,h_key,d->request_id);
        http_Unset(ctx->http_req,H_Accept_Encoding);
        for (i = 0; i < 6; ++i) http_Unset(ctx->http_req,conditional_headers[i]);
        d->restart = ctx->req->restarts; d->phase = D_PREPARE;
        d->source_stage = d->source_next ? d->source_next : SOURCE_PERSONAL;
        if (d->source_declined && d->guest_requested) {
            guest_disable(ctx); d->guest_requested = 0;
        }
        d->source_resolved_response = 0; d->sent = d->complete = 0;
        /* This no-resolver gate rejoins the original lookup namespace. A
         * changed actual tuple requires explicit resolver/reselection, not an
         * implicit manifest namespace that repeats source work on every HIT. */
        return WS_Overflowed(ctx->ws) ? -1 : 1;
    }
    if (!ctx->req->esi_level && (d->phase == D_FINALIZE_QUEUED || d->phase == D_FINALIZE_RETURN))
        return delivery_reuse_recv(ctx,d);
    if (ctx->req->esi_level > 0) {
        const struct delivery_fragment *f;
        /* A genuine non-protocol response retains ordinary ESI routing. It
         * has no prepared fragments and must not impersonate that contract. */
        if (d->phase == D_RAW_DELIVERED) return 0;
        f = public_seed_named(d,ctx->http_req->hd[HTTP_HDR_URL].b);
        if (f && !f->cache_ttl && d->phase == D_DELIVERED) return 2;
        if (d->phase != D_DELIVERED) return -1;
        url = ctx->http_req->hd[HTTP_HDR_URL].b;
        /* This signed batch already attempted the provider. Keep its exact
         * typed failure in this request, rather than retrying the same child. */
        if (public_seed_failed_named(d,url)) return 2;
        for (f = d->fragments; f; f = f->next) if (!strcmp(f->url,url)) {
            int caching;
            pthread_mutex_lock(&lock); caching = fragment_cache_allowed_locked(d->site,d->host,url); pthread_mutex_unlock(&lock);
            if (!caching) return 2;
            if (!f->cache_key || !f->cache_ttl) return 2;
            http_ForceHeader(ctx->http_req,h_private_key,f->cache_key);
            http_ForceHeader(ctx->http_req,h_key,d->request_id);
            http_Unset(ctx->http_req,H_Cookie);
            http_Unset(ctx->http_req,H_Accept_Encoding);
            return WS_Overflowed(ctx->ws) ? -1 : 3;
        }
        return 0; /* ordinary public child remains on its existing path */
    }
    if (d->phase == D_RESELECT_QUEUED && d->reselect_attempted &&
        ctx->req->restarts == d->restart+2) {
        if (!delivery_restore(ctx,d)) return -1;
        http_Unset(ctx->http_req,h_key);
        d->phase = D_RESELECT_READY;
        return 0; /* Re-run ordinary route, authorization and cookie policy. */
    }
    if ((d->phase == D_QUEUED && ctx->req->restarts == d->restart+1) ||
        (d->phase == D_RECOVERY_QUEUED && ctx->req->restarts == d->recovery_restart)) {
        int recovery = d->phase == D_RECOVERY_QUEUED;
        /* The metadata pointer is never an application request. PHP bootstrap
         * and filter_input must see the original route/query from the start. */
        delivery_request_url(ctx,d->url);
        http_ForceHeader(ctx->http_req,h_key,d->request_id);
        http_Unset(ctx->http_req,H_Accept_Encoding);
        for (i = 0; i < 6; ++i) http_Unset(ctx->http_req,conditional_headers[i]);
        d->phase = recovery ? D_RECOVERY : D_PREPARE;
        if (recovery) {
            VRT_l_req_hash_always_miss(ctx,1);
            return 0; /* normal key/variation rules, then one owned snapshot MISS */
        }
        return 1;
    }
    if (d->phase == D_RETURN && ctx->req->restarts == (d->public_seed && d->public_seed->return_restart ?
            d->public_seed->return_restart : d->restart+(d->selection_entry ? 1 : 2))) {
        struct guest_request *g = guest_context(ctx);
        if (source_retention_begin(ctx,d)) return 0;
        if (g) g->filling = 0;
        /* A verified reselection or a cold projected selection already owns
         * the current publication. Fill its authenticated snapshot directly:
         * an older ordinary parent may still exist after a guest MISS or
         * guest decline, and looking it up spends another recovery restart.
         * Pre-lookup variant selections retain their ordinary HIT lookup. */
        if (!(d->source_retention && d->source_retention->stored && !d->guest_complete) &&
            (d->reselect_attempted || (d->cold_entry && d->source_projected && d->snapshot_ready)) &&
            d->selection_entry && d->recovery_ready && !d->recovery_sent && !d->failed)
            VRT_l_req_hash_always_miss(ctx,1);
        d->phase = D_READY;
        return 0;
    }
    d->phase = D_FAILED;
    return -1; /* unrelated restart cannot repeat the provider operation */
}

VCL_BOOL vmod_delivery_guard(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    if (d && d->completed_publication && d->completed_publication->phase == 2) return 1;
    if (inventory_probe_ingress(ctx) || inventory_fetch_active(ctx)) return 0;
    /* A retained public closure cannot authorize a newly introduced private
     * child on a later guest HIT. PHP declines such closures before admission;
     * an unexpected runtime change remains an observable signed-child failure. */
    return (d && ((ctx->req->esi_level == 0 && d->phase == D_READY) ||
        (ctx->req->esi_level > 0 && d->phase == D_DELIVERED))) ||
        (ctx->req->esi_level > 0 && vmod_guest_public_esi(ctx) && guest_context(ctx)->key);
}

/* Initial ingress authorization precedes continuation creation in managed
 * VCL. Only that SAME owned top request may resume without a client gateway.
 * Read-only: this does not advance the continuation or create another grant. */
VCL_BOOL vmod_delivery_resume_authorized(VRT_CTX, struct vmod_priv *priv, VCL_STRING site) {
    const struct continuation *d = priv->priv;
    const char *host = NULL, *url, *method;
    int phase, valid;
    if (!d) {
        const struct guest_request *g = guest_context(ctx);
        return g && site && g->site && !strcmp(site,g->site) && vmod_guest_fallback_ready(ctx);
    }
    if (!d || ctx->req->esi_level != 0 || !site || !*site || !ctx->req->restarts) return 0;
    if (d->public_seed && d->public_seed->phase > PS_IDLE && d->public_seed->phase < PS_DONE) {
        const struct public_seed_context *s = d->public_seed;
        return !d->failed && !strcmp(site,d->site) && ctx->req->restarts == s->expected_restart && s->expected_url &&
            !strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,s->expected_url) &&
            delivery_header_equals(ctx->http_req,H_Host,d->host) &&
            !strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET");
    }
    if (d->fragment_batch) return d->site && !strcmp(d->site,site) && fragment_dispatch_owner(ctx,d);
    if (d->phase == D_SOURCE_BODY_OBJECT) return !strcmp(d->site,site) && source_body_resume(ctx,d);
    if (!http_GetHdr(ctx->http_req,H_Host,&host)) return 0;
    url = ctx->http_req->hd[HTTP_HDR_URL].b;
    method = ctx->http_req->hd[HTTP_HDR_METHOD].b;
    pthread_mutex_lock(&lock);
    phase = (d->phase == D_RESELECT_QUEUED && d->reselect_attempted && ctx->req->restarts == d->restart+2) ||
        (d->source_retention && d->source_retention->phase == 3 &&
            ctx->req->restarts == d->source_retention->restart+1) ||
        (d->phase == D_SOURCE_PERSONAL_QUEUED && ctx->req->restarts == d->restart+1) ||
        (d->phase == D_QUEUED && ctx->req->restarts == d->restart+1) ||
        (d->phase == D_RETURN && ctx->req->restarts == d->restart+(d->selection_entry ? 1 : 2)) ||
        ((d->phase == D_FINALIZE_QUEUED || d->phase == D_FINALIZE_RETURN) &&
            ctx->req->restarts == d->reuse_final_restart) ||
        (d->phase == D_RECOVERY_QUEUED && ctx->req->restarts == d->recovery_restart);
    valid = phase && !d->failed && method && !strcmp(method,"GET") &&
        d->site && !strcmp(d->site,site) && host && !strcmp(d->host,host) &&
        url && (!strcmp(d->url,url) ||
            (d->phase == D_FINALIZE_RETURN &&
            ((d->reuse_metadata_uri && !strcmp(d->reuse_metadata_uri,url)) || source_body_return_uri(d,url))));
    pthread_mutex_unlock(&lock);
    return valid;
}

VCL_BOOL vmod_delivery_cookie_unchanged(VRT_CTX, struct vmod_priv *priv) {
    const struct guest_request *g = guest_context(ctx);
    const struct continuation *d = priv->priv;
    const char *original, *current = NULL;
    if (ctx->req->esi_level || !g || !g->classified || http_CountHdr(ctx->http_req,H_Cookie) > 1) return 0;
    original = g->classified_cookie;
    http_GetHdr(ctx->http_req,H_Cookie,&current);
    /* The exact owned finalizer return deliberately carries no visitor Cookie.
     * delivery_recv restores d->cookie before classification is consumed. Use
     * that same original input only after the normal site/host/URI/phase proof;
     * absent, changed or duplicate Cookie on any other request is not reuse. */
    if (!current && d && d->phase == D_FINALIZE_RETURN &&
        vmod_delivery_resume_authorized(ctx,priv,d->site)) current = d->cookie;
    return (!original && !current) || (original && current && !strcmp(original,current));
}

VCL_VOID vmod_cookie_classification_snapshot(VRT_CTX) {
    struct guest_request *g = guest_context(ctx);
    char *cookie = NULL, *variant = NULL;
    if (ctx->req->esi_level || public_seed_dispatch(ctx)) return;
    if (!g || !delivery_copy_header(ctx->http_req,H_Cookie,&cookie) ||
        !delivery_copy_header(ctx->http_req,h_lookup_variant,&variant)) {
        free(cookie); free(variant);
        VRT_fail(ctx,"Cookie classification snapshot unavailable"); return;
    }
    free(g->classified_cookie); free(g->classified_variant);
    g->classified_cookie = cookie; g->classified_variant = variant; g->classified = 1;
    free(g->projected_variant); g->projected_variant = NULL;
}

VCL_VOID vmod_cookie_classification_restore(VRT_CTX) {
    const struct guest_request *g = guest_context(ctx);
    if (ctx->req->esi_level || !g || !g->classified ||
        !delivery_restore_header(ctx,h_lookup_variant,g->classified_variant))
        VRT_fail(ctx,"Cookie classification restore unavailable");
}

/* These are the same two canonical Vary carriers, not another cookie policy.
 * Keep identical single fields in place across an owned continuation. */
VCL_VOID vmod_cookie_variation_headers(VRT_CTX, VCL_STRING value, VCL_BOOL normalize) {
    const char *canonical = NULL;
    if (!value || !*value) value = NULL;
    if (!delivery_restore_header(ctx,HDR("X-SCP-Vary-Cookie"),value)) {
        VRT_fail(ctx,"Cookie variation header unavailable"); return;
    }
    if (normalize) cookie_working_header_normalize(ctx,HDR("X-SCP-Vary-Cookie"));
    http_GetHdr(ctx->http_req,HDR("X-SCP-Vary-Cookie"),&canonical);
    if (canonical && !*canonical) canonical = NULL;
    if (!delivery_restore_header(ctx,HDR("X-SCP-Vary-ESI-Cookie"),canonical))
        VRT_fail(ctx,"Cookie ESI variation header unavailable");
}

VCL_BOOL vmod_delivery_recover(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    if (!ctx->req->esi_level && source_retention_filling(d)) {
        http_ForceHeader(ctx->http_req,h_key,d->request_id);
        return !WS_Overflowed(ctx->ws);
    }
    if (!d || ctx->req->esi_level != 0 || !d->recovery_ready || d->recovery_sent ||
        (d->phase != D_READY && d->phase != D_RECOVERY)) return 0;
    /* Capability is confirmed by the authenticated prepare response, not a
     * browser/version-only declaration. Old applications retain their guard. */
    d->phase = D_RECOVERY;
    http_ForceHeader(ctx->http_req,h_key,d->request_id);
    return !WS_Overflowed(ctx->ws);
}

/* A prepared application execution returns an uncacheable typed envelope, not
 * the representation stored by the following native snapshot fetch. Keep its
 * hash/Vary inputs on the owning request and continuation; do not spend backend
 * header slots copying those four internal storage carriers into PHP. Recovery
 * and ordinary origin fetches still retain their actual Vary input headers.
 * Run before mutation/authorization stamping as well as before the envelope:
 * waiting until after stamping can already exhaust the HTTP header table. */
static void delivery_prepare_backend_scratch(VRT_CTX, const struct continuation *d) {
    if (!d || d->phase != D_PREPARE) return;
    http_Unset(ctx->http_bereq,HDR("X-SCP-Vary-Accept"));
    http_Unset(ctx->http_bereq,HDR("X-SCP-Vary-Accept-Language"));
    http_Unset(ctx->http_bereq,HDR("X-SCP-Vary-Cookie"));
    http_Unset(ctx->http_bereq,HDR("X-SCP-Vary-ESI-Cookie"));
    /* A prepare is never a stored parent/fragment object. Its exact original
     * URL already belongs to this continuation and the authenticated envelope.
     * The later recovery/object fetch keeps its own request hash carrier. */
    http_Unset(ctx->http_bereq,HDR("X-SCP-Key-URL"));
    /* Warm discovery hints are useful on ordinary application fetches, not
     * inside an already authenticated prepare. They are not the signed Warm
     * operation headers, which remain untouched. Free these slots again after
     * scp_selection_origin emits its ordinary-request capability hints. */
    http_Unset(ctx->http_bereq,HDR("X-UltraCache-VCL-Warm-Projection-Version"));
    http_Unset(ctx->http_bereq,HDR("X-UltraCache-VCL-Warm-Delivery-Version"));
}

/* Bit positions are the v1 wire contract; append only after explicit feature
 * negotiation; never reorder existing positions. This carries feature flags, never credentials or request bindings. */
static const hdr_t h_backend_features = HDR("X-UltraCache-Backend-Features");
static const hdr_t backend_features[] = {
    HDR("X-UltraCache-VCL-Public-Selection-Version"),
    HDR("X-UltraCache-VCL-Guest-Publication-Version"),
    HDR("X-UltraCache-VCL-Guest-Inputs-Version"),
    HDR("X-UltraCache-VCL-Delivery-Outcome-Version"),
    HDR("X-UltraCache-VCL-Cookie-Delivery-Version"),
    HDR("X-UltraCache-Delivery-Reuse-Candidate-Version"),
    HDR("X-UltraCache-Delivery-Version"),
    HDR("X-UltraCache-Delivery-Recovery-Version"),
    HDR("X-UltraCache-Delivery-Request-Snapshot-Version"),
    HDR("X-UltraCache-Delivery-Private-Cache-Version"),
    HDR("X-UltraCache-Delivery-Private-Document-Version"),
    HDR("X-UltraCache-Fragment-Delivery-Version"),
    HDR("X-UltraCache-Cookie-Delivery"),
    HDR("X-UltraCache-Delivery-Public-Source-Version"),
    HDR("X-UltraCache-Delivery-Public-Source-Projection-Version"),
    HDR("X-UltraCache-VCL-Publication-Reselect-Version"),
    HDR("X-UltraCache-Delivery-Public-Selection-Version"),
    HDR("X-UltraCache-Delivery-Guest-Publication-Version"),
    HDR("X-UltraCache-VCL-Guest-Public-ESI-Version"),
    HDR("X-UltraCache-VCL-Fragment-Public-Seed-Version"),
    HDR("X-UltraCache-Delivery-Personal-Version"), /* bit20, explicitly negotiated */
    HDR("X-UltraCache-Delivery-Source-Frame-Version"), /* bit21, separate JS declaration */
};
#define BACKEND_FEATURE_COUNT (sizeof(backend_features)/sizeof(backend_features[0]))
static int delivery_compact_backend_locked(const struct continuation *d);

static void delivery_backend_version(VRT_CTX, hdr_t header, int compact, unsigned *features) {
    size_t i;
    if (!compact) { http_ForceHeader(ctx->http_bereq,header,"1"); return; }
    for (i = 0; i < BACKEND_FEATURE_COUNT; ++i) {
        if (!strcmp(header->str,backend_features[i]->str)) { *features |= 1U << i; return; }
    }
    VRT_fail(ctx,"Unknown UltraCache backend feature");
}

VCL_BOOL vmod_delivery_backend(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct handoff *entry;
    struct continuation *d;
    int owned = 0, repeated = 0, association_failed = 0, header_failed = 0, compact = 0;
    unsigned features = 0;
    size_t feature;
    char wire[11];
    if (!task || !task->key) return 0;
    pthread_mutex_lock(&lock);
    entry = delivery_entry(task->key); d = entry ? entry->delivery : NULL;
    if (copy_encode_backend_locked(ctx,d,task)) { pthread_mutex_unlock(&lock); return 0; }
    if (source_retention_filling(d)) {
        int retained = source_retention_backend(ctx,d,task);
        pthread_mutex_unlock(&lock); return retained;
    }
    if (d) {
        delivery_prepare_backend_scratch(ctx,d);
        compact = delivery_compact_backend_locked(d);
        http_Unset(ctx->http_bereq,h_backend_features);
        if (compact) {
            /* Only the first six fields were stamped by this fetch's VCL and
             * mutation owner. Other flags are regenerated for the actual phase. */
            for (feature = 0; feature < BACKEND_FEATURE_COUNT; ++feature) {
                if (feature < 6 && delivery_header_equals(ctx->http_bereq,backend_features[feature],"1"))
                    features |= 1U << feature;
                http_Unset(ctx->http_bereq,backend_features[feature]);
            }
        }
        owned = 1;
        if ((d->phase != D_PREPARE && d->phase != D_RECOVERY) ||
            (d->phase == D_PREPARE ? d->sent++ : d->recovery_sent++)) d->failed = repeated = 1;
        else {
            delivery_backend_version(ctx,h_version,compact,&features);
            http_ForceHeader(ctx->http_bereq,h_phase,
                d->phase == D_PREPARE ? (d->fragment_batch ? "fragment-prepare" : d->selection_entry ? "public-select" : "prepare") : "parent-snapshot");
            delivery_backend_version(ctx,h_recovery_version,compact,&features);
            delivery_backend_version(ctx,h_request_snapshot_version,compact,&features);
            if (d->phase == D_PREPARE)
                delivery_backend_version(ctx,h_private_cache_version,compact,&features);
            else http_Unset(ctx->http_bereq,h_private_cache_version);
            if (d->phase == D_PREPARE && !d->fragment_batch) delivery_backend_version(ctx,h_private_document_version,compact,&features);
            else http_Unset(ctx->http_bereq,h_private_document_version);
            if (d->fragment_batch) {
                delivery_backend_version(ctx,HDR("X-UltraCache-Fragment-Delivery-Version"),compact,&features);
                http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Fragment-Delivery-Request-Digest"),d->fragment_batch->digest);
                http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Fragment-Caching-Enabled"),
                    fragment_cache_allowed_locked(d->site,d->host,d->url) ? "1" : "0");
            }
            if (d->public_seed) delivery_backend_version(ctx,HDR("X-UltraCache-VCL-Fragment-Public-Seed-Version"),compact,&features);
            if (d->cookie_delivery && d->phase == D_PREPARE)
                delivery_backend_version(ctx,h_cookie_delivery,compact,&features);
            else http_Unset(ctx->http_bereq,h_cookie_delivery);
            http_ForceHeader(ctx->http_bereq,h_request,d->request_id);
            /* A Warm resolver is not an inline visitor or a pure parent.
             * Its independent frame contract starts only at SOURCE_CAPTURE. */
            if (d->phase == D_PREPARE && ((d->source_frame_version == 1 &&
                (d->source_stage == SOURCE_CAPTURE || (d->source_stage == SOURCE_RESOLVER &&
                 !(d->source_retention && d->source_retention->warm_parent)))) ||
                source_frame_prepare_version_locked(d,task)))
                delivery_backend_version(ctx,HDR("X-UltraCache-Delivery-Source-Frame-Version"),compact,&features);
            else http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Source-Frame-Version"));
            if (!backend_task_header(task,ctx->http_bereq,h_original,
                d->public_seed && d->public_seed->phase == PS_BATCH ? d->public_seed->operation :
                d->source_stage == SOURCE_CAPTURE ? d->source_url : d->url))
                d->failed = header_failed = 1;
            if (d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER) {
                delivery_backend_version(ctx,HDR("X-UltraCache-Delivery-Public-Source-Version"),compact,&features);
                http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Role"),
                    d->source_stage == SOURCE_RESOLVER ? "resolver-v1" : "parent-v1");
            } else {
                http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Version"));
                http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Role"));
            }
            /* New feature stays literal: the compact v1 bit positions are a
             * frozen negotiated contract with older applications. */
            d->personal_requested = d->personal_available && d->guest_requested && d->source_projected &&
                d->source_stage == SOURCE_PERSONAL && !d->source_declined && !d->warm_pair &&
                d->phase == D_PREPARE && !d->fragment_batch && d->projection_header;
            if (d->personal_requested) delivery_backend_version(ctx,h_personal_version,compact,&features);
            else http_Unset(ctx->http_bereq,h_personal_version);
            if (d->inline_requested && d->source_stage == SOURCE_RESOLVER && d->phase == D_PREPARE)
                http_ForceHeader(ctx->http_bereq,h_inline_version,
                    d->inline_requested == INLINE_ORIGINAL_COOKIE ? "2" : "1");
            else http_Unset(ctx->http_bereq,h_inline_version);
            if (d->inline_requested && d->source_stage == SOURCE_RESOLVER && d->source_retention)
                http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Delivery-Source-Retention-Version"),"1");
            if (d->source_projected && d->phase == D_PREPARE) {
                delivery_backend_version(ctx,HDR("X-UltraCache-Delivery-Public-Source-Projection-Version"),compact,&features);
                if (d->projection_header && !d->source_declined && d->source_stage != SOURCE_RESOLVER)
                    http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Projection"),d->projection_header);
                else http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Projection"));
            } else {
                http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Projection-Version"));
                http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Projection"));
            }
            if (d->phase == D_PREPARE && d->source_declined)
                http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Fallback"),
                    d->source_unstable ? "unstable-public-projection" : "public-source-unavailable");
            else http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Public-Source-Fallback"));
            if (d->phase == D_PREPARE && !d->selection_entry && !d->reselect_attempted && !d->fragment_batch)
                delivery_backend_version(ctx,h_reselect_version,compact,&features);
            else http_Unset(ctx->http_bereq,h_reselect_version);
            const char *operation_manifest = d->public_seed && d->public_seed->phase == PS_BATCH ?
                d->public_seed->ticket : d->manifest && !d->guest_complete ? d->manifest : NULL;
            if (operation_manifest) {
                if (!backend_task_header(task,ctx->http_bereq,h_manifest,operation_manifest))
                    d->failed = header_failed = 1;
            }
            else http_Unset(ctx->http_bereq,h_manifest);
            if (d->selection_entry && !d->fragment_batch && d->phase == D_PREPARE) {
                delivery_backend_version(ctx,h_selection_version,compact,&features);
                http_ForceHeader(ctx->http_bereq,h_selection_policy,d->selection_policy);
                http_ForceHeader(ctx->http_bereq,h_wordpress_policy,d->wordpress_policy);
                http_ForceHeader(ctx->http_bereq,h_selection_actions,d->selection_actions);
                http_ForceHeader(ctx->http_bereq,h_selection_scope,d->selection_scope);
                if (d->guest_requested && ((d->source_stage != SOURCE_CAPTURE && d->source_stage != SOURCE_RESOLVER) ||
                        (d->inline_requested && d->source_stage == SOURCE_RESOLVER))) {
                    delivery_backend_version(ctx,h_guest_version,compact,&features);
                    if (d->guest_public_esi) delivery_backend_version(ctx,HDR("X-UltraCache-VCL-Guest-Public-ESI-Version"),compact,&features);
                    http_ForceHeader(ctx->http_bereq,h_guest_policy,d->guest_policy);
                    http_ForceHeader(ctx->http_bereq,HDR("X-UltraCache-Delivery-Guest-Publication-Canonical-URL"),d->guest_canonical);
                } else {
                    http_Unset(ctx->http_bereq,h_guest_version);
                    http_Unset(ctx->http_bereq,h_guest_policy);
                    http_Unset(ctx->http_bereq,HDR("X-UltraCache-Delivery-Guest-Publication-Canonical-URL"));
                }
            }
            if (d->inline_requested == INLINE_ORIGINAL_COOKIE &&
                d->source_stage == SOURCE_RESOLVER && d->phase == D_PREPARE) {
                /* The same original WordPress render owns its real Cookie and
                 * issuer response. A projected/previous resolver tuple is not
                 * the visitor input of this negotiated operation. */
                if (d->cookie) http_ForceHeader(ctx->http_bereq,H_Cookie,d->cookie);
                else http_Unset(ctx->http_bereq,H_Cookie);
            } else if ((d->source_stage == SOURCE_CAPTURE ||
                    (d->guest_requested && !d->personal_requested && d->source_projected && d->source_stage == SOURCE_PERSONAL)) &&
                    d->source_cookie && *d->source_cookie)
                http_ForceHeader(ctx->http_bereq,H_Cookie,d->source_cookie);
            else if (d->source_stage != SOURCE_CAPTURE &&
                !(d->guest_requested && !d->personal_requested && d->source_projected && d->source_stage == SOURCE_PERSONAL) &&
                ((d->resolver_cookie && *d->resolver_cookie) || (!d->resolver_cookie && d->cookie)))
                http_ForceHeader(ctx->http_bereq,H_Cookie,delivery_personal_cookie(d));
            else http_Unset(ctx->http_bereq,H_Cookie);
            if (compact) {
                snprintf(wire,sizeof(wire),"1.%08x",features);
                if (!backend_task_header(task,ctx->http_bereq,h_backend_features,wire))
                    d->failed = header_failed = 1;
            }
        }
    }
    pthread_mutex_unlock(&lock);
    if (owned && !repeated && !WS_Overflowed(ctx->ws)) {
        struct vmod_priv *filter = VRT_priv_task(ctx,&filter_task_token);
        if (!filter) association_failed = 1;
        else filter->priv = &task->key;
    }
    if (repeated) VRT_fail(ctx,"UltraCache prepare cannot be repeated");
    else if (header_failed)
        VRT_fail(ctx,"UltraCache backend protocol header allocation failed");
    else if (WS_Overflowed(ctx->ws))
        VRT_fail(ctx,"UltraCache backend header slots or workspace exhausted");
    else if (association_failed)
        VRT_fail(ctx,"UltraCache prepare capture association unavailable");
    return owned;
}

/* Run before mutation_backend_start: its context signs the ACTUAL source URI
 * and actual public input wire. Native request ownership is the only selector. */
VCL_BOOL vmod_delivery_public_source_backend(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct handoff *entry;
    struct continuation *d;
    const char *url = NULL, *cookie = NULL;
    int owned = 0, unavailable = 0;
    pthread_mutex_lock(&lock);
    entry = task && task->key ? delivery_entry(task->key) : NULL;
    d = entry ? entry->delivery : NULL;
    delivery_prepare_backend_scratch(ctx,d);
    if (d && d->phase == D_PREPARE && d->source_stage == SOURCE_CAPTURE) {
        owned = 1;
        url = WS_Copy(ctx->ws,d->source_url,-1);
        if (d->source_cookie && *d->source_cookie) cookie = WS_Copy(ctx->ws,d->source_cookie,-1);
        if (!url || (d->source_cookie && *d->source_cookie && !cookie)) d->failed = unavailable = 1;
    }
    pthread_mutex_unlock(&lock);
    if (!owned) return 0;
    if (unavailable) { VRT_fail(ctx,"Public source input unavailable"); return 0; }
    http_SetH(ctx->http_bereq,HTTP_HDR_URL,url);
    if (cookie) http_ForceHeader(ctx->http_bereq,H_Cookie,cookie);
    else http_Unset(ctx->http_bereq,H_Cookie);
    http_Unset(ctx->http_bereq,H_Authorization);
    http_Unset(ctx->http_bereq,HDR("Proxy-Authorization"));
    return !WS_Overflowed(ctx->ws);
}

VCL_BOOL vmod_delivery_recovery_response(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct handoff *entry;
    struct continuation *d;
    const char *request, *original, *recovery;
    int owned = 0, valid = 0;
    if (!task || !task->key) return 0;
    pthread_mutex_lock(&lock);
    entry = delivery_entry(task->key); d = entry ? entry->delivery : NULL;
    if (d && d->phase == D_RECOVERY) {
        owned = 1;
        valid = http_GetStatus(ctx->http_beresp) == 200 &&
            !http_CountHdr(ctx->http_beresp,H_Set_Cookie) &&
            http_GetHdr(ctx->http_beresp,h_request,&request) && !strcmp(request,d->request_id) &&
            http_GetHdr(ctx->http_beresp,h_original,&original) && !strcmp(original,d->url) &&
            http_GetHdr(ctx->http_beresp,h_recovery,&recovery) &&
            !strcmp(recovery,d->snapshot_mode ? "request-snapshot-v1" : "public-snapshot-v1");
        if (valid) d->recovery_received = 1;
        else d->failed = 1;
    }
    pthread_mutex_unlock(&lock);
    if (owned && !valid) VRT_fail(ctx,"UltraCache public snapshot recovery rejected");
    return owned;
}

VCL_BOOL vmod_delivery_capture(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct fields *first = NULL, **tail = &first;
    struct handoff *entry;
    struct vmod_priv *filter;
    struct continuation *d;
    const char *encoding, *recovery, *selection_version = NULL, *content_type = NULL, *contained = NULL, *outcome = NULL;
    unsigned i;
    int owned, valid, source_only, source_operation, inline_operation, declined;
    if (!task || !task->key) return 0;
    pthread_mutex_lock(&lock);
    entry = delivery_entry(task->key);
    d = entry ? entry->delivery : NULL;
    owned = d && d->phase == D_PREPARE;
    if (!owned) { pthread_mutex_unlock(&lock); return 0; }
    if (d->fragment_batch) {
        unsigned status = http_GetStatus(ctx->http_beresp);
        if (status == 400 || status == 404 || status == 409) d->fragment_error_status = status;
    }
    source_only = d->source_stage == SOURCE_CAPTURE;
    source_operation = source_only || d->source_stage == SOURCE_RESOLVER;
    inline_operation = d->inline_requested && d->source_stage == SOURCE_RESOLVER;
    d->inline_reply = http_CountHdr(ctx->http_beresp,h_inline_version) != 0;
    d->personal_reply = http_CountHdr(ctx->http_beresp,h_personal_version) != 0;
    declined = source_operation && http_GetStatus(ctx->http_beresp) == 409 &&
        delivery_header_equals(ctx->http_beresp,HDR("X-UltraCache-Delivery-Public-Source-Version"),"1") &&
        delivery_header_equals(ctx->http_beresp,HDR("X-UltraCache-Delivery-Public-Source-Outcome"),"unavailable") &&
        delivery_header_equals(ctx->http_beresp,H_Content_Length,"0") &&
        !http_CountHdr(ctx->http_beresp,H_Transfer_Encoding) && ctx->bo->htc && ctx->bo->htc->body_status == BS_NONE;
    if (declined) d->source_declined = d->complete = 1;
    http_GetHdr(ctx->http_beresp,H_Content_Type,&content_type);
    if (declined) valid = 1;
    else if (d->selection_entry && !d->fragment_batch) {
        http_GetHdr(ctx->http_beresp,h_selection_version,&selection_version);
        int declared = d->inline_reply || d->personal_reply || http_CountHdr(ctx->http_beresp,h_guest_version) || http_GetHdr(ctx->http_beresp,h_selection_version,&selection_version) ||
            (content_type && !strncasecmp(content_type,selection_content_type,sizeof(selection_content_type)-1));
        valid = declared ? selection_version && !strcmp(selection_version,"1") &&
            http_CountHdr(ctx->http_beresp,h_selection_version) == 1 &&
            content_type && !strncasecmp(content_type,selection_content_type,sizeof(selection_content_type)-1) &&
            (!content_type[sizeof(selection_content_type)-1] || content_type[sizeof(selection_content_type)-1] == ';') :
            http_GetStatus(ctx->http_beresp) >= 200 && http_GetStatus(ctx->http_beresp) <= 599;
        if (valid && !declared && source_operation && !inline_operation) valid = 0;
        if (inline_operation && d->inline_requested == INLINE_ORIGINAL_COOKIE &&
            declared && !d->inline_reply) valid = 0;
        if (valid && !declared) {
            /* Keep status, MIME, repeated owner cookies and the actual body
             * on this private PASS. No body copy, JSON parse or second fetch. */
            if (d->source_projected) {
                struct fields **owned_tail = &entry->fields;
                while (*owned_tail) owned_tail = &(*owned_tail)->next;
                for (i = HTTP_HDR_FIRST; i < ctx->http_beresp->nhd; ++i) {
                    struct fields *f;
                    const char *line = ctx->http_beresp->hd[i].b;
                    if (!line || (!http_IsHdr(&ctx->http_beresp->hd[i],H_Set_Cookie) &&
                        !delivery_header_name(line,"Set-Cookie2"))) continue;
                    f = calloc(1,sizeof(*f));
                    if (f) f->line = strdup(line);
                    if (!f || !f->line) {
                        free(f); d->failed = 1;
                        pthread_mutex_unlock(&lock);
                        VRT_fail(ctx,"Real visitor cookie handoff unavailable"); return 0;
                    }
                    *owned_tail = f; owned_tail = &f->next;
                }
                /* Keep resolver-to-actual response cookie chronology without
                 * copying the streaming private body or replaying sources. */
                http_Unset(ctx->http_beresp,H_Set_Cookie); http_Unset(ctx->http_beresp,h_set_cookie2);
            }
            d->phase = D_RAW_PASS;
            if (inline_operation) { d->source_declined = 1; d->source_stage = SOURCE_COMPLETE; }
            pthread_mutex_unlock(&lock); return 0;
        }
    } else if (d->fragment_batch && !d->fragment_error_status) {
        static const char mime[] = "application/vnd.ultracache.fragment-delivery+json";
        valid = content_type && !strncasecmp(content_type,mime,sizeof(mime)-1) &&
            (!content_type[sizeof(mime)-1] || content_type[sizeof(mime)-1] == ';') &&
            delivery_header_equals(ctx->http_beresp,HDR("X-UltraCache-Fragment-Delivery-Version"),"1");
    } else valid = 1;
    if (d->conflict_verified) {
        d->phase = D_CONFLICT;
        /* The native HTTP parser has completed the explicit no-body framing;
         * VFP pull is not invoked for Content-Length: 0. */
        d->complete = 1;
        filter = VRT_priv_task(ctx,&filter_task_token);
        if (filter) filter->priv = &task->key;
        else d->failed = 1;
        pthread_mutex_unlock(&lock);
        if (!filter) VRT_fail(ctx,"UltraCache conflict capture association unavailable");
        return 1;
    }
    d->guest_reply = http_CountHdr(ctx->http_beresp,h_guest_version) != 0;
    if (d->inline_reply) valid = valid && inline_operation && !declined &&
        delivery_header_equals(ctx->http_beresp,h_inline_version,
            d->inline_requested == INLINE_ORIGINAL_COOKIE ? "2" : "1") && !d->guest_reply &&
        !http_CountHdr(ctx->http_beresp,HDR("X-UltraCache-Delivery-Public-Source-Outcome"));
    if (d->personal_requested || d->personal_reply) valid = valid && d->personal_requested &&
        d->personal_reply && !source_operation && !d->inline_reply && !d->guest_reply &&
        delivery_header_equals(ctx->http_beresp,h_personal_version,"1");
    if (source_operation && d->guest_reply) valid = 0;
    if (d->guest_reply) valid = valid && d->selection_entry && d->guest_requested &&
        delivery_header_equals(ctx->http_beresp,h_guest_version,"1") &&
        !http_CountHdr(ctx->http_beresp,H_Set_Cookie) && !http_CountHdr(ctx->http_beresp,h_set_cookie2);
    valid = valid && (declined || d->fragment_error_status || http_GetStatus(ctx->http_beresp) == 200) &&
        (!http_GetHdr(ctx->http_beresp,H_Content_Encoding,&encoding) || !strcmp(encoding,"identity"));
    if (valid && d->source_projected && source_operation && !declined && !d->inline_reply) {
        d->source_resolved_response = delivery_header_equals(ctx->http_beresp,
            HDR("X-UltraCache-Delivery-Public-Source-Outcome"),"resolved");
        valid = delivery_header_equals(ctx->http_beresp,HDR("X-UltraCache-Delivery-Public-Source-Version"),"1") &&
            (d->source_resolved_response || (source_only && delivery_header_equals(ctx->http_beresp,
                HDR("X-UltraCache-Delivery-Public-Source-Outcome"),"captured")));
    }
    pthread_mutex_unlock(&lock);
    for (i = HTTP_HDR_FIRST; valid && i < ctx->http_beresp->nhd; ++i) {
        struct fields *f;
        if (source_only) continue; /* pure source cookies never belong to this visitor */
        if (!ctx->http_beresp->hd[i].b || (!http_IsHdr(&ctx->http_beresp->hd[i],H_Set_Cookie) &&
            !delivery_header_name(ctx->http_beresp->hd[i].b,"Set-Cookie2"))) continue;
        f = calloc(1,sizeof(*f));
        if (!f) { valid = 0; break; }
        f->line = strdup(ctx->http_beresp->hd[i].b);
        if (!f->line) { free(f); valid = 0; break; }
        *tail = f; tail = &f->next;
    }
    filter = VRT_priv_task(ctx,&filter_task_token);
    if (!filter) valid = 0;
    else filter->priv = &task->key; /* backend PRIV_TASK outlives its VFP */
    pthread_mutex_lock(&lock);
    entry = delivery_entry(task->key);
    d = entry ? entry->delivery : NULL;
    if (!entry || !entry->delivery) valid = 0;
    else if (!valid) entry->delivery->failed = 1;
    else {
        if (!source_only && d->source_projected) {
            struct fields **owned_tail = &entry->fields;
            while (*owned_tail) owned_tail = &(*owned_tail)->next;
            *owned_tail = first; first = NULL;
        } else if (!source_only) {
            clear_fields(entry->fields); entry->fields = first; first = NULL;
        }
        entry->delivery->debug_fallback = http_CountHdr(ctx->http_beresp,h_contained_error) == 1 &&
            http_GetHdr(ctx->http_beresp,h_contained_error,&contained) && !strcmp(contained,"1");
        entry->delivery->outcome = 0;
        if (http_CountHdr(ctx->http_beresp,h_delivery_outcome) == 1 &&
            http_GetHdr(ctx->http_beresp,h_delivery_outcome,&outcome)) {
            if (!strcmp(outcome,"degraded")) entry->delivery->outcome = 2;
            else if (!strcmp(outcome,"verified") && !entry->delivery->debug_fallback)
                entry->delivery->outcome = 1;
        }
        entry->delivery->recovery_ready = !d->fragment_batch && !d->selection_entry && http_GetHdr(ctx->http_beresp,h_recovery,&recovery) &&
            (!strcmp(recovery,"public-snapshot-v1") || !strcmp(recovery,"request-snapshot-v1"));
        entry->delivery->snapshot_ready = !d->fragment_batch && !d->selection_entry && http_GetHdr(ctx->http_beresp,h_recovery,&recovery) &&
            !strcmp(recovery,"request-snapshot-v1");
        entry->delivery->prepare_response_time = ctx->now;
    }
    if (d) source_frame_capture_locked(d,task,valid);
    pthread_mutex_unlock(&lock);
    clear_fields(first);
    http_Unset(ctx->http_beresp,H_Set_Cookie);
    http_Unset(ctx->http_beresp,h_set_cookie2);
    http_Unset(ctx->http_beresp,h_contained_error);
    http_Unset(ctx->http_beresp,h_delivery_outcome);
    if (!valid) VRT_fail(ctx,"UltraCache prepare response rejected");
    return 1;
}

VCL_BOOL vmod_selection_raw(VRT_CTX, struct vmod_priv *priv) {
    struct task *task = priv->priv;
    struct handoff *entry;
    int raw = 0;
    (void)ctx;
    if (!task || !task->key) return 0;
    pthread_mutex_lock(&lock); entry = delivery_entry(task->key);
    if (entry && entry->delivery) raw = entry->delivery->phase == D_RAW_PASS && !entry->delivery->failed;
    pthread_mutex_unlock(&lock); return raw;
}

static int delivery_cookie_marker(const struct http *hp) {
    const char *value;
    if (!http_GetHdr(hp,h_cookie_delivery,&value)) return 0;
    return http_CountHdr(hp,h_cookie_delivery) == 1 && !strcmp(value,"1") ? 1 : -1;
}
VCL_INT vmod_delivery_deliver(VRT_CTX, struct vmod_priv *priv, struct vmod_priv *vcl_priv, VCL_STRING target,
    VCL_INT occurrences, VCL_BOOL begin) {
    struct continuation *d = priv->priv;
    unsigned i;
    if (ctx->req->esi_level > 0) return 0;
    if (d && *d->warm_import) {
        int current;
        pthread_mutex_lock(&lock); current = completed_publication_warm_current_locked(d); pthread_mutex_unlock(&lock);
        if (!current) { d->phase = D_FAILED; return -1; }
    }
    if (source_retention_filling(d)) return source_retention_finish(ctx,d);
    if (!d) {
        int seed = public_seed_hot(ctx,priv);
        if (seed) return seed;
        d = priv->priv;
    }
    if (d && d->public_seed && d->public_seed->hot && d->public_seed->phase == PS_DONE && d->phase == D_DELIVERED) {
        if (!guest_object_matches(ctx,d->guest_key,NULL) ||
            !delivery_header_equals(ctx->http_resp,h_guest_object_manifest,d->public_seed->parent_manifest)) return -1;
        if (!public_seed_commit(d)) return public_seed_restart_current(ctx,d);
        return 0;
    }
    if (d && d->phase == D_FINALIZE) return delivery_reuse_finish(ctx,d);
    if (d && d->phase == D_SOURCE_BODY_OBJECT) return source_body_deliver(ctx,d);
    if (!d) {
        struct handoff *entry;
        const struct guest_request *g = guest_context(ctx);
        int cookie_delivery, reuse_result;
        if (!begin && vmod_guest_warm_public_result(ctx) && target && delivery_relative(target) &&
            http_GetStatus(ctx->http_resp) == 200 && !VRT_r_obj_uncacheable(ctx) && VRT_r_obj_ttl(ctx) > 0 &&
            (delivery_header_equals(ctx->http_resp,HDR("X-UltraCache-ESI-Shared-Parent"),"1") || occurrences == 0) &&
            occurrences >= 0) {
            guest_context(ctx)->warm_delivered = 1;
            return 0; /* Authenticated parent HIT: no personal continuation. */
        }
        if (!begin || !target || !*target) return 0;
        cookie_delivery = delivery_cookie_marker(ctx->http_resp);
        if (cookie_delivery < 0 || !delivery_relative(target) || occurrences < 0 ||
            (!occurrences && !cookie_delivery) ||
            ctx->req->restarts+2 > ctx->req->max_restarts) return -1;
        d = calloc(1,sizeof(*d));
        if (!d) return -1;
        priv->priv = d; priv->methods = &delivery_methods;
        d->phase = D_FAILED;
        d->url = strdup(ctx->http_req->hd[HTTP_HDR_URL].b);
        d->target = strdup(target);
        d->manifest = delivery_manifest_token(target);
        /* A public lookup may have canonicalized policy-owned Variant pairs.
         * Bind that same lookup input before the private continuation restarts;
         * its return must not hash the classifier's different pair order. */
        if (g && g->projected_variant && g->projected_variant_restart == ctx->req->restarts) {
            d->lookup_variant = strdup(g->projected_variant);
            if (!d->lookup_variant) return -1;
        }
        if (!d->url || !d->target || !d->manifest || !delivery_copy_header(ctx->http_req,H_Host,&d->host) || !d->host ||
            !delivery_copy_header(ctx->http_req,h_adapter_site,&d->site) ||
            !delivery_copy_header(ctx->http_req,H_Cookie,&d->cookie) ||
            !delivery_copy_header(ctx->http_req,H_Accept_Encoding,&d->encoding)) return -1;
        for (i = 0; i < 6; ++i)
            if (!delivery_copy_header(ctx->http_req,conditional_headers[i],&d->conditional[i])) return -1;
        if (!delivery_snapshot_headers(ctx,d)) return -1;
        d->retire_expression = delivery_retirement(ctx,d);
        entry = calloc(1,sizeof(*entry));
        if (!entry) return -1;
        pthread_mutex_lock(&lock);
        if (serial == UINT64_MAX) { pthread_mutex_unlock(&lock); free(entry); return -1; }
        entry->key = ++serial; entry->delivery = d;
        entry->next = buckets[entry->key % BUCKETS]; buckets[entry->key % BUCKETS] = entry; ++live;
        d->association.key = entry->key; d->association.owner = entry;
        pthread_mutex_unlock(&lock);
        snprintf(d->request_id,sizeof(d->request_id),"%" PRIu64,entry->key);
        d->restart = ctx->req->restarts; d->occurrences = (uint64_t)occurrences;
        d->cookie_delivery = (unsigned)cookie_delivery;
        d->parent = ctx->req->objcore;
        (void)delivery_reuse_capture_parent(ctx,d);
        reuse_result = delivery_reuse_try_hit(ctx,priv,d);
        if (reuse_result == REUSE_PLAN_HIT) {
            d->phase = D_DELIVERED; d->outcome = 1; return 0;
        }
        /* Genuine reuse remains unchanged. Only a fresh actual prepare may
         * bind this separately registered initial-source frame. */
        if (source_composition_prepare(ctx,d) < 0) { d->phase = D_FAILED; return -1; }
        d->phase = D_QUEUED;
        return 1;
    }
    if (d->phase == D_RAW_PASS) {
        if (d->failed || !delivery_restore(ctx,d) || !delivery_original_owner(ctx,d)) {
            d->phase = D_FAILED; return -1;
        }
        if (d->public_seed) {
            int current;
            pthread_mutex_lock(&lock); current = public_seed_current(d); pthread_mutex_unlock(&lock);
            if (!current) return public_seed_restart_current(ctx,d);
        }
        if (d->source_projected && !delivery_append_cookies(ctx,d)) { d->phase = D_FAILED; return -1; }
        d->phase = D_RAW_DELIVERED;
        return 0; /* Native streaming delivery, never a synthetic full-body copy. */
    }
    if (d->phase == D_CONFLICT) {
        if (d->failed || !d->complete || d->length || d->reselect_attempted ||
            http_GetStatus(ctx->http_resp) != 409 || ctx->req->restarts != d->restart+1 ||
            ctx->req->restarts+2 > ctx->req->max_restarts || !delivery_restore(ctx,d) ||
            !delivery_original_owner(ctx,d)) { d->phase = D_FAILED; return -1; }
        d->reselect_attempted = 1;
        d->phase = D_RESELECT_QUEUED;
        return 3; /* Retire exact A, then enter current-policy selection once. */
    }
    if (d->phase == D_PREPARE) {
        const char *reason = NULL;
        int complete, failed;
        pthread_mutex_lock(&lock);
        complete = d->complete; failed = d->failed;
        pthread_mutex_unlock(&lock);
        if (!complete) reason = "capture-incomplete";
        else if (failed) reason = "capture-failed";
        else if (http_GetStatus(ctx->http_resp) !=
                ((d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER) && d->source_declined ? 409 : 200))
            reason = "response-status";
        else if (!delivery_parse(ctx,d)) reason = d->diagnostic_reason ? d->diagnostic_reason : "envelope-parse";
        else if (!delivery_restore(ctx,d)) reason = "request-restore-workspace";
        if (reason) {
            const char *role = d->source_stage == SOURCE_RESOLVER ? "resolver" :
                d->source_stage == SOURCE_CAPTURE ? "parent" : d->guest_reply ? "guest" :
                d->selection_entry ? "selection" : "legacy";
            if (ctx->vsl) VSLb(ctx->vsl,SLT_VCL_Log,
                "UltraCache delivery rejected: stage=prepare role=%s reason=%s",role,reason);
            d->phase = D_FAILED; return -1;
        }
        if (*d->warm_import && (d->source_declined || d->source_unstable)) {
            d->diagnostic_reason = "warm-import-source-unavailable";
            d->phase = D_FAILED; return -1;
        }
        /* A real application purge can retire its source claim and return a
         * legitimate declined/ordinary result instead of the optional public
         * seed envelope. Fence the captured native revision before that old
         * operation can escape into serial uncached ESI. This does not infer a
         * purge from TTL0, missing optional fields or an application refusal. */
        if (d->public_seed) {
            int current;
            pthread_mutex_lock(&lock); current = public_seed_current(d); pthread_mutex_unlock(&lock);
            if (!current) return public_seed_restart_current(ctx,d);
        }
        if (d->source_stage == SOURCE_CAPTURE || d->source_stage == SOURCE_RESOLVER || d->guest_declined) {
            if (ctx->req->restarts+1 > ctx->req->max_restarts) { d->phase = D_FAILED; return -1; }
            d->guest_declined = 0;
            d->phase = D_SOURCE_PERSONAL_QUEUED;
            return 1; /* Only the next real personal prepare can complete delivery. */
        }
        if (d->document) {
            if (d->recovery_ready || !delivery_original_owner(ctx,d) ||
                !delivery_document_headers(ctx->http_resp,&d->document_headers,0)) {
                d->phase = D_FAILED; return -1;
            }
            d->phase = D_DOCUMENT;
            delivery_log_fallback(ctx,d);
            return 2; /* private synth now, never another parent lookup/store */
        }
        if (d->snapshot_ready) {
            double application_deadline;
            if (!d->public_parent) { d->phase = D_FAILED; return -1; }
            application_deadline = d->prepare_response_time+(double)d->public_parent->fresh_remaining;
            if (application_deadline < d->public_deadline) d->public_deadline = application_deadline;
        }
        if (d->warm_pair && d->guest_complete && d->warm_source) {
            /* Store the genuine compiled guest under its existing namespace.
             * The verified raw source remains owned here for the parent fill. */
            guest_context(ctx)->warm_guest_filling = 1;
            d->phase = D_RECOVERY_QUEUED;
            d->recovery_restart = ctx->req->restarts+1;
            return 1;
        }
        d->phase = D_RETURN;
        if (d->public_seed && d->public_seed->plan) {
            int seed = public_seed_start(ctx,d);
            if (seed) return seed;
        }
        delivery_log_fallback(ctx,d);
        return 1;
    }
    if (d->guest_complete && (d->phase == D_READY || d->phase == D_RECOVERY)) {
        if (http_GetStatus(ctx->http_resp) != 200 || !guest_object_matches(ctx,d->guest_key,d->manifest)) {
            if (d->phase == D_READY && d->recovery_ready && !d->recovery_sent && ctx->req->restarts < ctx->req->max_restarts) {
                d->phase = D_RECOVERY_QUEUED; d->recovery_restart = ctx->req->restarts+1; return 1;
            }
            d->phase = D_FAILED; return -1;
        }
        const char *site = NULL, *host = NULL;
        if (d->failed || (d->phase == D_RECOVERY && !d->recovery_received) || !delivery_restore(ctx,d) ||
            !http_GetHdr(ctx->http_req,h_adapter_site,&site) || !d->site || strcmp(site,d->site) ||
            !http_GetHdr(ctx->http_req,H_Host,&host) || strcmp(host,d->host) ||
            strcmp(d->url,ctx->http_req->hd[HTTP_HDR_URL].b) || strcmp("GET",ctx->http_req->hd[HTTP_HDR_METHOD].b) ||
            ctx->req->restarts != (d->recovery_restart ? d->recovery_restart :
                d->public_seed && d->public_seed->return_restart ? d->public_seed->return_restart : d->restart+1)) {
            d->phase = D_FAILED; return -1;
        }
        if (d->warm_pair) {
            if (d->public_seed && d->public_seed->parsed && !public_seed_commit(d)) return public_seed_restart_current(ctx,d);
            if (!vmod_guest_warm_public_result(ctx) || VRT_r_obj_uncacheable(ctx) || VRT_r_obj_ttl(ctx) <= 0 ||
                !warm_parent_select(ctx,d)) { d->phase = D_FAILED; return -1; }
            guest_context(ctx)->warm_guest_populated = 1;
            d->phase = D_RECOVERY_QUEUED;
            d->recovery_restart = ctx->req->restarts+1;
            return 1; /* Same snapshot backend, now the ordinary ESI parent. */
        }
        if (d->public_seed && d->public_seed->parsed && !public_seed_commit(d)) return public_seed_restart_current(ctx,d);
        if (!delivery_append_cookies(ctx,d)) { d->phase = D_FAILED; return -1; }
        d->phase = D_DELIVERED;
        return 0; /* Complete guest bytes: no provider cookies or private batch. */
    }
    if (d->phase == D_READY || d->phase == D_RECOVERY) {
        if (http_GetStatus(ctx->http_resp) != 200 ||
            (d->phase == D_READY && ctx->req->objcore != d->parent && !d->recovery_ready) ||
            !target || strcmp(target,d->target) ||
            delivery_cookie_marker(ctx->http_resp) != (int)d->cookie_delivery ||
            occurrences < ((d->selection_entry || d->cookie_delivery) ? 0 : 1) ||
            (uint64_t)occurrences != d->occurrences) {
            if (d->phase == D_READY && d->recovery_ready && !d->recovery_sent &&
                ctx->req->restarts < ctx->req->max_restarts) {
                d->phase = D_RECOVERY_QUEUED;
                d->recovery_restart = ctx->req->restarts+1;
                return 1;
            }
            d->phase = D_FAILED; return -1;
        }
        /* A same-manifest replacement has the same signed publication/context.
         * A recovered fetch additionally requires the bound snapshot response. */
        if (d->failed || (d->phase == D_RECOVERY && !d->recovery_received) ||
            !delivery_restore(ctx,d)) { d->phase = D_FAILED; return -1; }
        if (d->warm_parent_only) {
            if (!vmod_guest_warm_public_result(ctx)) { d->phase = D_FAILED; return -1; }
            source_retention_warm_finish(ctx,d);
            d->phase = D_DELIVERED;
            guest_context(ctx)->warm_delivered = 1;
            return 0; /* Actual stored parent, no private admission/cookie replay. */
        }
        /* The authenticated snapshot has now completed the parent fetch.
         * Its original fragment producer can settle on this response just as
         * on an ordinary parent HIT; do not defer admission to another visit. */
        if (d->phase == D_RECOVERY) d->phase = D_READY;
        /* Before the first ESI child runs, append authentic provider headers. */
        if (d->phase == D_READY) {
            int admission = source_body_schedule(ctx,priv,d);
            if (admission) return admission;
        }
        if (d->phase == D_READY && !d->source_frame && !d->reuse_done && delivery_reuse_schedule(ctx,priv,d)) return 1;
        if (!delivery_append_cookies(ctx,d)) { d->phase = D_FAILED; return -1; }
        d->phase = D_DELIVERED;
        {
            int composed = source_composition_finish(ctx,d,vcl_priv);
            if (composed < 0) { d->phase = D_FAILED; return composed == -406 ? -406 : -1; }
        }
        return 0;
    }
    return -1;
}

VCL_BOOL vmod_delivery_warm_parent_result(VRT_CTX) {
    const struct guest_request *g = guest_context(ctx);
    return vmod_guest_warm_public_result(ctx) && g->warm_delivered;
}

VCL_BOOL vmod_delivery_warm_guest_result(VRT_CTX) {
    const struct guest_request *g = guest_context(ctx);
    return vmod_delivery_warm_parent_result(ctx) && g->warm_guest_populated;
}

VCL_STRING vmod_delivery_public_source_outcome(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    if (!d || ctx->req->esi_level || d->source_stage == SOURCE_NONE) return NULL;
    if (d->failed || d->phase == D_FAILED) return "protocol-error";
    if (d->source_unstable) return "unstable-public-projection";
    if (d->source_declined) return "unavailable";
    return d->source_stage == SOURCE_COMPLETE ? "parent-v1" : NULL;
}
VCL_STRING vmod_delivery_outcome(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    if (vmod_delivery_warm_parent_result(ctx)) return "not-executed";
    /* Capture is provisional. Only complete, bound, final delivery may report
     * its outcome; ordinary late ESI and failed/raw responses stay unknown. */
    if (ctx->req->esi_level || !d || d->failed || d->guest_complete ||
        (d->phase != D_DELIVERED && d->phase != D_DOCUMENT_SENT)) return "unverified";
    if (d->outcome == 1) return "verified";
    if (d->outcome == 2) return "degraded";
    return "unverified";
}

VCL_STRING vmod_delivery_cache_outcome(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    if (vmod_delivery_warm_parent_result(ctx)) return "NOT-APPLICABLE";
    if (ctx->req->esi_level || !d || d->guest_complete) return "NOT-APPLICABLE";
    if (d->failed || d->phase != D_DELIVERED) return "UNVERIFIED";
    return d->reuse_fast ? "HIT" : "FILL";
}

VCL_BOOL vmod_delivery_synth(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    const struct delivery_fragment *f;
    struct vrt_blob body;
    const char *url;
    if (d && d->phase == D_DOCUMENT && d->document && delivery_original_owner(ctx,d)) {
        struct fields *field;
        http_PutResponse(ctx->http_resp,"HTTP/1.1",(uint16_t)d->document->status,
            http_Status2Reason(d->document->status,NULL));
        for (field = d->document_headers; field; field = field->next) {
            const char *line = WS_Copy(ctx->ws,field->line,-1);
            if (!line || ctx->http_resp->nhd >= ctx->http_resp->shd) {
                VRT_fail(ctx,"Private document header workspace unavailable"); return 1;
            }
            http_SetHeader(ctx->http_resp,line);
        }
        if (d->cookie_delivery) http_ForceHeader(ctx->http_resp,h_cookie_delivery,"1");
        else http_Unset(ctx->http_resp,h_cookie_delivery);
        http_ForceHeader(ctx->http_resp,H_Cache_Control,"private, no-store");
        http_ForceHeader(ctx->http_resp,h_surrogate_control,"no-store");
        if (*d->document->content_type) http_ForceHeader(ctx->http_resp,H_Content_Type,d->document->content_type);
        else http_Unset(ctx->http_resp,H_Content_Type);
        if (!delivery_append_cookies(ctx,d)) { VRT_fail(ctx,"Private document cookies unavailable"); return 1; }
        INIT_OBJ(&body,VRT_BLOB_MAGIC);
        body.blob = d->document->body; body.len = d->document->length;
        if (d->document->status == 204 || d->document->status == 304) { body.blob = ""; body.len = 0; }
        VRT_l_resp_body(ctx,LBODY_SET_BLOB,NULL,&body);
        d->phase = D_DOCUMENT_SENT;
        return 1;
    }
    if (!d || ctx->req->esi_level == 0 || d->phase != D_DELIVERED) return 0;
    url = ctx->http_req->hd[HTTP_HDR_URL].b;
    const struct delivery_fragment_failure *failure = public_seed_failed_named(d,url);
    if (failure) {
        /* Status and code came from the authenticated batch's strict codec.
         * Never include arbitrary error text, source HTML or provider cookies. */
        const char *component = WS_Printf(ctx->ws,
            "<span role=alert data-ultracache-fragment-http-error=%u "
            "data-ultracache-fragment-error-code=%s>"
            "Page component unavailable (HTTP %u).</span>",
            failure->status,failure->code,failure->status);
        if (!component) { VRT_fail(ctx,"Public fragment failure workspace unavailable"); return 1; }
        http_PutResponse(ctx->http_resp,"HTTP/1.1",(uint16_t)failure->status,
            http_Status2Reason(failure->status,NULL));
        http_ForceHeader(ctx->http_resp,H_Cache_Control,"private, no-store");
        http_ForceHeader(ctx->http_resp,h_surrogate_control,"no-store");
        http_ForceHeader(ctx->http_resp,H_Content_Type,"text/html; charset=UTF-8");
        http_ForceHeader(ctx->http_resp,HDR("X-UltraCache-ESI-Error-Contained"),"1");
        http_ForceHeader(ctx->http_resp,HDR("X-Cache"),"PASS");
        INIT_OBJ(&body,VRT_BLOB_MAGIC); body.blob = component; body.len = strlen(component);
        VRT_l_resp_body(ctx,LBODY_SET_BLOB,NULL,&body);
        VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache retained public fragment failure: status=%u code=%s",
            failure->status,failure->code);
        return 1;
    }
    f = public_seed_named(d,url);
    /* D_DELIVERED already selected these immutable bytes for this TOP owner.
     * Later storage retirement cannot abort that response or authorize another
     * lookup. Rows below remain request-local and are always sent no-store. */
    if (!f) for (f = d->fragments; f; f = f->next) if (!strcmp(url,f->url)) break;
    if (!f) return 0;
    http_ForceHeader(ctx->http_resp,H_Cache_Control,"private, no-store");
    http_ForceHeader(ctx->http_resp,H_Content_Type,"text/html; charset=UTF-8");
    INIT_OBJ(&body,VRT_BLOB_MAGIC); body.blob = f->html; body.len = f->length;
    VRT_l_resp_body(ctx,LBODY_SET_BLOB,NULL,&body);
    return 1;
}

#include "delivery_reuse.c"
#include "delivery_request_stash.c"
#include "delivery_snapshot_backend.c"

int vmod_delivery_event(VRT_CTX, struct vmod_priv *priv, enum vcl_event_e event) {
    const char *error;
    if (event == VCL_EVENT_LOAD) {
        error = VRT_AddFilter(ctx,&delivery_filter,NULL);
        if (error) { VRT_fail(ctx,"UltraCache capture filter registration failed"); return -1; }
        if (!delivery_snapshot_load(ctx,priv)) {
            VRT_RemoveFilter(ctx,&delivery_filter,NULL);
            VRT_fail(ctx,"UltraCache request snapshot backend registration failed");
            return -1;
        }
        if (!public_selection_vcl_event(event)) {
            delivery_snapshot_unload(ctx,priv);
            VRT_RemoveFilter(ctx,&delivery_filter,NULL);
            VRT_fail(ctx,"UltraCache registry epoch initialization failed");
            return -1;
        }
#ifdef UC_NATIVE_PUBLIC_PROBE
        error = VRT_AddFilter(ctx,NULL,&delivery_copy_filter);
        if (error) {
            public_selection_vcl_event(VCL_EVENT_DISCARD);
            delivery_snapshot_unload(ctx,priv); VRT_RemoveFilter(ctx,&delivery_filter,NULL);
            VRT_fail(ctx,"COPY output filter registration failed"); return -1;
        }
        error = VRT_AddFilter(ctx,&delivery_copy_source,NULL);
        if (error) {
            VRT_RemoveFilter(ctx,NULL,&delivery_copy_filter); public_selection_vcl_event(VCL_EVENT_DISCARD);
            delivery_snapshot_unload(ctx,priv); VRT_RemoveFilter(ctx,&delivery_filter,NULL);
            VRT_fail(ctx,"COPY virtual source registration failed"); return -1;
        }
#endif
    } else if (event == VCL_EVENT_DISCARD) {
#ifdef UC_NATIVE_PUBLIC_PROBE
        VRT_RemoveFilter(ctx,&delivery_copy_source,NULL);
        VRT_RemoveFilter(ctx,NULL,&delivery_copy_filter);
#endif
        public_selection_vcl_event(event);
        delivery_snapshot_unload(ctx,priv);
        VRT_RemoveFilter(ctx,&delivery_filter,NULL);
    }
    return 0;
}

#include "public_selection_registry.c"
#include "reuse_authority.c"
#include "mutation_backend.c"
#include "delivery_reuse_runtime.c"
#include "delivery_fragments_runtime.c"
#include "delivery_fragments_reuse.c"
#include "delivery_public_seed_runtime.c"
#include "delivery_source_retention.c"
#include "completed_publication.c"
#include "delivery_public_inventory_runtime.c"
#include "delivery_public_probe.c"
#include "delivery_public_manifest.c"
#include "delivery_public_fetch.c"
#include "delivery_copy_runtime.c"
#include "delivery_copy_encoding.c"
#include "delivery_source_frame.c"
#include "delivery_source_manifest_runtime.c"
#include "delivery_source_composition.c"
#include "delivery_script_projection_runtime.c"
#include "delivery_source_body_runtime.c"
