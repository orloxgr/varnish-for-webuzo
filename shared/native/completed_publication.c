/* SPDX-License-Identifier: GPL-3.0-or-later
 * Authenticated completed public-parent import. Included after source retention.
 * Reserve owns metadata, commit owns its body, ordinary Varnish owns stored HTML.
 * No provider execution, origin fallback, guest grant or private reuse admission.
 */
#include <float.h>

#define CP_HEADER(name) HDR("X-UltraCache-Completed-Publication-" name)
static int completed_publication_header_digest(const struct http *hp, const char *name,
    const char *override, int overridden, char digest[65]) {
    struct vsb *frame = VSB_new_auto();
    unsigned count = 0;
    int valid = 0;
    if (!frame) return 0;
    if (overridden) {
        if (override && *override) { VSB_printf(frame,"%zu:",strlen(override)); VSB_cat(frame,override); ++count; }
    } else for (unsigned i = HTTP_HDR_FIRST; i < hp->nhd; ++i) {
        const char *line = hp->hd[i].b;
        if (!line || !delivery_header_name(line,name)) continue;
        const char *value = strchr(line,':')+1;
        while (*value == ' ' || *value == '\t') ++value;
        VSB_printf(frame,"%zu:",strlen(value)); VSB_cat(frame,value); ++count;
    }
    if (!count) VSB_cat(frame,"absent");
    if (!VSB_finish(frame)) valid = delivery_selection_digest(
        (const unsigned char *)VSB_data(frame),(size_t)VSB_len(frame),digest);
    VSB_destroy(&frame); return valid;
}
static int completed_publication_bind_header(struct completed_publication_record *r,
    const struct http *hp, const char *name, const char *override, int overridden) {
    for (struct completed_publication_header *h = r->headers; h; h = h->next)
        if (!strcasecmp(h->name,name)) return 1;
    struct completed_publication_header *h = calloc(1,sizeof(*h));
    if (!h || !(h->name = strdup(name)) ||
        !completed_publication_header_digest(hp,name,override,overridden,h->digest)) {
        if (h) { free(h->name); free(h); } return 0;
    }
    h->next = r->headers; r->headers = h; return 1;
}
static int completed_publication_bind_headers(struct completed_publication_record *r,
    const struct http *hp, const struct delivery_public_projection *projection, const char *rules) {
    char *cookie = delivery_public_projection_cookie(projection,rules);
    if (!cookie) return 0;
    int valid = completed_publication_bind_header(r,hp,"Cookie",cookie,1);
    free(cookie);
    /* Upload fields are transport, not canonical GET inputs. Everything else
     * is bound, but only names actually declared in public Vary are compared. */
    for (unsigned i = HTTP_HDR_FIRST; valid && i < hp->nhd; ++i) {
        const char *line = hp->hd[i].b, *colon = line ? strchr(line,':') : NULL;
        if (!colon) continue;
        char *name = malloc((size_t)(colon-line)+1);
        if (!name) return 0;
        memcpy(name,line,(size_t)(colon-line)); name[colon-line] = 0;
        int transport = !strcasecmp(name,"Content-Type") || !strcasecmp(name,"Content-Length") ||
            !strcasecmp(name,"Transfer-Encoding");
        valid = completed_publication_bind_header(r,hp,name,NULL,transport);
        free(name);
    }
    return valid;
}
static int completed_publication_vary_matches(const struct http *hp,
    struct completed_publication_record *r, const struct delivery_public_selection *source,
    const char original_accept_encoding[65]) {
    for (const struct delivery_header *field = source->headers; field; field = field->next) {
        if (!delivery_header_name(field->line,"Vary")) continue;
        const char *at = strchr(field->line,':')+1;
        while (*at) {
            while (*at == ' ' || *at == '\t' || *at == ',') ++at;
            const char *end = at;
            while (*end && *end != ',' && *end != ' ' && *end != '\t') ++end;
            size_t length = (size_t)(end-at);
            if (!length) break;
            char *name = malloc(length+1); char expected[65], actual[65];
            if (!name) return 0;
            memcpy(name,at,length); name[length] = 0;
            if (!strcmp(name,"*") || !strncasecmp(name,"X-UltraCache-Completed-Publication-",
                sizeof("X-UltraCache-Completed-Publication-")-1)) { free(name); return 0; }
            /* cnt_recv normalizes A-E even on return(restart), and a backend
             * may select its own encoding. Bind the exact committing input
             * retained by this TOP owner, including duplicates/absence; never
             * compare those transport rewrites to the original reservation. */
            if (!strcasecmp(name,"Accept-Encoding")) memcpy(actual,original_accept_encoding,65);
            else if (!completed_publication_header_digest(hp,name,NULL,0,actual)) { free(name); return 0; }
            struct completed_publication_header *h = r->headers;
            while (h && strcasecmp(h->name,name)) h = h->next;
            if (h) memcpy(expected,h->digest,65);
            else if (!delivery_selection_digest((const unsigned char *)"absent",6,expected)) { free(name); return 0; }
            if (strcmp(expected,actual)) { free(name); return 0; }
            if (!h) {
                if (!completed_publication_bind_header(r,hp,name,NULL,0)) { free(name); return 0; }
                h = r->headers;
            }
            h->varied = 1;
            free(name);
            at = end;
        }
    }
    return 1;
}
/* A repeated receipt acknowledges the same past store, never a different
 * Vary representation under an otherwise identical URL/projection. */
static int completed_publication_stored_vary_matches(const struct http *hp,
    const struct completed_publication_record *r, const struct delivery_public_projection *projection,
    const char *rules) {
    char *cookie = delivery_public_projection_cookie(projection,rules);
    char actual[65];
    int valid = cookie != NULL;
    for (const struct completed_publication_header *h = r->headers; valid && h; h = h->next) {
        if (!h->varied) continue;
        int is_cookie = !strcasecmp(h->name,"Cookie");
        int upload = !strcasecmp(h->name,"Content-Type") || !strcasecmp(h->name,"Content-Length") ||
            !strcasecmp(h->name,"Transfer-Encoding");
        valid = completed_publication_header_digest(hp,h->name,is_cookie ? cookie : NULL,
            is_cookie || upload,actual) && !strcmp(h->digest,actual);
    }
    free(cookie); return valid;
}
static struct completed_publication_record *completed_publication_find(
    const struct public_declaration *p, const char *token) {
    struct completed_publication_record *r;
    for (r = p ? p->completed_publications : NULL; r; r = r->next)
        if (!strcmp(r->token,token)) return r;
    return NULL;
}
/* Same signed Warm owner; only actual absent-cookie completed sources opt in.
 * Metadata binds the source, while HTML stays in native/WordPress storage. */
static void completed_publication_warm_capture(VRT_CTX, struct guest_request *g,
    const struct public_declaration *p, const char *policy) {
    if (!p || !p->public_source || !p->public_projection || !g->eligible) return;
    const char *url = ctx->http_req->hd[HTTP_HDR_URL].b;
    for (const struct completed_publication_record *r = p->completed_publications; r; r = r->next) {
        if (r->state != CP_STORED || !r->url || strcmp(r->url,url) || !isfinite(r->stored_deadline) ||
            r->stored_deadline <= VTIM_real() || !completed_publication_record_current(r,VTIM_real(),
                public_registry_epoch,policy,p->wordpress_policy,p->identity,p->public_fill_revision)) continue;
        int valid = 1;
        for (const struct completed_publication_header *h = r->headers; valid && h; h = h->next) {
            if (!h->varied && strcasecmp(h->name,"Accept") && strcasecmp(h->name,"X-Forwarded-Proto")) continue;
            char actual[65];
            if (!strcasecmp(h->name,"Accept-Encoding")) memcpy(actual,g->warm_accept_encoding,65);
            else if (!completed_publication_header_digest(ctx->http_req,h->name,NULL,0,actual)) { valid = 0; break; }
            valid = !strcmp(actual,h->digest);
        }
        if (!valid) continue;
        memcpy(g->warm_import,r->token,65); memcpy(g->warm_generation,r->generation,65);
        g->warm_deadline = fmin(r->deadline,r->stored_deadline);
        return;
    }
}
static int completed_publication_warm_probe_current_locked(const struct guest_request *g) {
    const struct public_declaration *p = g && g->site && g->host && g->scope ? public_declaration(g->site,g->host,g->scope) : NULL;
    const struct completed_publication_record *r = p ? completed_publication_find(p,g->warm_import) : NULL;
    return p && r && p->parent_enabled && fragment_cache_allowed_locked(g->site,g->host,g->url) &&
        public_declaration_for_url(g->site,g->host,g->url) == p &&
        !strcmp(p->guest_policy,g->policy) &&
        completed_publication_warm_record_current(r,VTIM_real(),public_registry_epoch,g->native_policy,
            p->wordpress_policy,p->identity,p->public_fill_revision,g->warm_import,g->warm_generation,g->url);
}
static int completed_publication_warm_current_locked(const struct continuation *d) {
    if (!d || !*d->warm_import) return 1;
    const struct public_declaration *p = public_declaration(d->site,d->host,d->selection_scope);
    const struct completed_publication_record *r = p ? completed_publication_find(p,d->warm_import) : NULL;
    return p && r && p->parent_enabled && fragment_cache_allowed_locked(d->site,d->host,d->url) &&
        public_declaration_for_url(d->site,d->host,d->url) == p &&
        !strcmp(p->guest_policy,d->guest_policy) &&
        completed_publication_warm_record_current(r,VTIM_real(),public_registry_epoch,d->selection_policy,
            d->wordpress_policy,p->identity,p->public_fill_revision,d->warm_import,d->warm_generation,d->url);
}
static void completed_publication_revoke(struct public_declaration *p,
    const struct completed_publication_record *r) {
    for (struct public_fill_receipt *f = p ? p->public_fills : NULL; f; f = f->next)
        if (!strcmp(f->token,r->token)) { f->state = 2; break; }
}
static int completed_publication_enabled(const struct public_declaration *p) {
#ifdef UC_NATIVE_REQUEST_STASH
    return p && p->parent_enabled && p->source_retention && p->public_source && p->public_projection;
#else
    (void)p; return 0;
#endif
}
VCL_BOOL vmod_completed_publication_available(VRT_CTX, VCL_STRING site, VCL_STRING host, VCL_STRING scope) {
    int available;
    (void)ctx;
    pthread_mutex_lock(&lock);
    available = site && host && scope && completed_publication_enabled(public_declaration(site,host,scope));
    pthread_mutex_unlock(&lock); return available;
}
static int completed_publication_current_locked(const struct continuation *d) {
    const struct public_declaration *p = d && d->site && d->host && d->selection_scope
        ? public_declaration(d->site,d->host,d->selection_scope) : NULL;
    const struct completed_publication_record *r = d && d->completed_publication
        ? completed_publication_find(p,d->completed_publication->token) : NULL;
    return completed_publication_enabled(p) && r && r->state == CP_ACTIVE &&
        public_declaration_for_url(d->site,d->host,d->url) == p &&
        completed_publication_record_current(r,VTIM_real(),public_registry_epoch,
            d->selection_policy,p->wordpress_policy,p->identity,p->public_fill_revision);
}
static int completed_publication_vary_current_locked(VRT_CTX, const struct continuation *d) {
    const struct public_declaration *p = public_declaration(d->site,d->host,d->selection_scope);
    struct completed_publication_record *r = completed_publication_find(p,d->completed_publication->token);
    const struct http *hp = ctx->method == VCL_MET_BACKEND_RESPONSE ? ctx->http_bereq : ctx->http_req;
    return hp && r && d->source_retention && d->source_retention->source &&
        completed_publication_vary_matches(hp,r,d->source_retention->source,
            d->completed_publication->original_accept_encoding);
}
static int completed_publication_reply(struct continuation *d, unsigned status, const char *state,
    const char *reason, const struct completed_publication_record *r) {
    struct vsb *json = VSB_new_auto();
    struct completed_publication_operation *op = d->completed_publication;
    if (!json) return 503;
    VSB_printf(json,"{\"schemaVersion\":1,\"status\":\"%s\"",state);
    /* All interpolated values below are generated IDs or fixed literals. */
    if (reason) VSB_printf(json,",\"reason\":\"%s\"",reason);
    if (r) {
        VSB_printf(json,",\"reservation\":\"%s\",\"requestId\":\"%s\",\"deadline\":%.6f",
            r->token,r->request_id,r->state == CP_STORED ? r->stored_deadline : r->deadline);
        VSB_printf(json,",\"epoch\":\"%s\",\"nativePolicy\":\"%s\",\"wordpressPolicy\":\"%s\"",
            r->epoch,r->native_policy,r->wordpress_policy);
        if (r->state == CP_STORED) VSB_printf(json,",\"generation\":\"%s\",\"storedNow\":%s",
            r->generation,op->stored_now ? "true" : "false");
    }
    VSB_cat(json,"}");
    if (VSB_finish(json)) { VSB_destroy(&json); return 503; }
    char *copy = strdup(VSB_data(json));
    if (!copy) { VSB_destroy(&json); return 503; }
    free(op->reply); op->reply = copy; op->reply_length = (size_t)VSB_len(json); op->status = status;
    VSB_destroy(&json); return (int)status;
}
static void completed_publication_free(struct continuation *d) {
    struct completed_publication_operation *op = d->completed_publication;
    if (!op) return;
    /* TOP abort, cancellation or partial upload cannot leave an active grant. */
    pthread_mutex_lock(&lock);
    struct public_declaration *p = op->control_site && op->control_host && op->control_scope
        ? public_declaration(op->control_site,op->control_host,op->control_scope) : NULL;
    struct completed_publication_record *r = completed_publication_find(p,op->token);
    if (r && r->state == CP_ACTIVE) { completed_publication_revoke(p,r); r->state = CP_CANCELLED; }
    pthread_mutex_unlock(&lock);
    free(op->reply); free(op->scheme); free(op->accept);
    free(op->control_site); free(op->control_host); free(op->control_scope);
    free(op); d->completed_publication = NULL;
}
static struct continuation *completed_publication_owner(struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    if (d) return NULL; /* Never alias an unrelated visitor or restarted control. */
    d = calloc(1,sizeof(*d));
    if (!d) return NULL;
    d->completed_publication = calloc(1,sizeof(*d->completed_publication));
    if (!d->completed_publication) { free(d); return NULL; }
    d->phase = D_FAILED; priv->priv = d; priv->methods = &delivery_methods;
    return d;
}
static int completed_publication_context(const char *url, const char *scheme, const char *accept,
    const struct delivery_public_projection *projection, char digest[65]) {
    char *encoded = delivery_public_projection_header(projection);
    struct vsb *frame = VSB_new_auto();
    int valid = 0;
    if (!encoded || !frame) goto done;
    VSB_printf(frame,"completed-publication-v1\n%s\n%s\n%s\n%s",url,scheme,accept,encoded);
    if (!VSB_finish(frame)) valid = delivery_selection_digest(
        (const unsigned char *)VSB_data(frame),(size_t)VSB_len(frame),digest);
done:
    if (frame) VSB_destroy(&frame);
    free(encoded); return valid;
}
struct completed_publication_upload { char *bytes; size_t length; };
static int completed_publication_warm_source_current(VRT_CTX, const struct continuation *d,
    const struct delivery_public_selection *source) {
    const char *scheme = NULL, *accept = "";
    char context[65];
    if (!source || !source->source_only || !source->parent ||
        strcmp(source->parent->generation,d->warm_generation) ||
        !http_GetHdr(ctx->http_req,HDR("X-Forwarded-Proto"),&scheme)) return 0;
    http_GetHdr(ctx->http_req,HDR("Accept"),&accept);
    if (!completed_publication_context(d->url,scheme,accept ? accept : "",source->resolved,context)) return 0;
    pthread_mutex_lock(&lock);
    const struct public_declaration *p = public_declaration(d->site,d->host,d->selection_scope);
    const struct completed_publication_record *r = p ? completed_publication_find(p,d->warm_import) : NULL;
    int current = completed_publication_warm_current_locked(d) && r && !strcmp(r->context,context);
    pthread_mutex_unlock(&lock);
    return current;
}
static int completed_publication_upload(void *priv, unsigned flush, const void *bytes, ssize_t length) {
    struct completed_publication_upload *body = priv;
    char *grown;
    (void)flush;
    if (length < 0 || (size_t)length > SIZE_MAX-body->length-1) return -1;
    if (!length) return 0;
    grown = realloc(body->bytes,body->length+(size_t)length+1);
    if (!grown) return -1;
    body->bytes = grown; memcpy(grown+body->length,bytes,(size_t)length);
    body->length += (size_t)length; grown[body->length] = 0; return 0;
}
static int completed_publication_arm(VRT_CTX, struct continuation *d,
    const struct completed_publication_record *r, const char *site, const char *host, const char *scope,
    const char *native, const char *rules, const char *url, const char *scheme, const char *accept,
    struct delivery_public_selection *source) {
    struct source_retention *s = calloc(1,sizeof(*s));
    struct handoff *entry = calloc(1,sizeof(*entry));
    struct completed_publication_operation *op = d->completed_publication;
    if (!s || !entry || !completed_publication_header_digest(ctx->http_req,"Accept-Encoding",NULL,0,
        op->original_accept_encoding)) { free(s); free(entry); delivery_selection_free(source); return 0; }
    d->source_retention = s; s->source = source;
    s->declaration_identity = r->declaration_identity; s->revision = r->revision;
    memcpy(s->epoch,r->epoch,65); memcpy(s->receipt,r->token,65);
    s->deadline = fmin(r->deadline,VTIM_real()+(double)source->parent->fresh_remaining);
    s->phase = 2; s->restart = ctx->req->restarts;
    d->site = strdup(site); d->host = strdup(host); d->selection_scope = strdup(scope); d->url = strdup(url);
    d->wordpress_policy = strdup(r->wordpress_policy); d->selection_policy = strdup(native);
    d->selection_rules = strdup(rules); d->lookup_variant = delivery_public_projection_cookie(source->resolved,rules);
    op->scheme = strdup(scheme); op->accept = strdup(accept);
    if (!d->site || !d->host || !d->selection_scope || !d->url || !d->wordpress_policy ||
        !d->selection_policy || !d->selection_rules || !d->lookup_variant || !op->scheme || !op->accept) {
        free(entry); return 0;
    }
    /* The envelope is already parsed. Match the existing retained-source
     * snapshot phase, never the application prepare/capture response path. */
    d->cookie = strdup(d->lookup_variant); d->phase = D_READY;
    if (!d->cookie) { free(entry); return 0; }
    memcpy(d->request_id,r->request_id,sizeof(d->request_id));
    d->source_frame_version = source->source_manifest ? 1 : 0;
    memcpy(op->token,r->token,65); memcpy(op->id,r->id,65); memcpy(op->context,r->context,65);
    entry->key = strtoull(r->request_id,NULL,10); entry->delivery = d;
    entry->next = buckets[entry->key%BUCKETS]; buckets[entry->key%BUCKETS] = entry; ++live;
    d->association.key = entry->key; d->association.owner = entry;
    op->phase = 1;
    return 1;
}
VCL_INT vmod_completed_publication_control(VRT_CTX, struct vmod_priv *priv,
    VCL_STRING site, VCL_STRING native, VCL_STRING rules) {
    if (ctx->method != VCL_MET_RECV) return 503;
    struct continuation *d = completed_publication_owner(priv);
    struct delivery_public_projection *projection = NULL, *resolved = NULL;
    struct delivery_public_selection *source = NULL;
    struct delivery_private_document *document = NULL;
    struct completed_publication_upload body = {NULL,0};
    struct public_declaration *p;
    struct completed_publication_record *r = NULL;
    const char *operation, *scope, *host, *id, *url, *expiry, *encoded, *token, *scheme, *accept;
    const char *reason = "invalid-publication";
    char context[65], *end;
    double deadline;
    int status = 400, locked = 0, armed = 0;
    if (!d) return 503;
    operation = reuse_single(ctx->http_req,HDR("X-UltraCache-Operation"));
    if (operation && (!strcmp(operation,"completed-publication-reserve") ||
        !strcmp(operation,"completed-publication-commit") || !strcmp(operation,"completed-publication-cancel")))
        d->completed_publication->operation = !strcmp(operation,"completed-publication-reserve")
            ? "completed-publication-reserve" : !strcmp(operation,"completed-publication-commit")
            ? "completed-publication-commit" : "completed-publication-cancel";
    scope = reuse_single(ctx->http_req,HDR("X-UltraCache-Public-Selection-Scope"));
    host = reuse_single(ctx->http_req,H_Host);
    id = reuse_single(ctx->http_req,CP_HEADER("Id")); url = reuse_single(ctx->http_req,CP_HEADER("URL"));
    expiry = reuse_single(ctx->http_req,CP_HEADER("Deadline")); encoded = reuse_single(ctx->http_req,CP_HEADER("Projection"));
    token = reuse_single(ctx->http_req,CP_HEADER("Reservation"));
    scheme = reuse_single(ctx->http_req,HDR("X-Forwarded-Proto")); accept = reuse_single(ctx->http_req,H_Accept);
    if (!operation || !site || !*site || !public_policy(native) || !rules || !host || !scope ||
        ctx->req->esi_level || ctx->req->restarts || strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"PURGE") ||
        strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,"/__ultracache-vcl-contract-v2") ||
        !delivery_header_equals(ctx->http_req,HDR("X-UltraCache-Contract"),"2") ||
        !delivery_header_equals(ctx->http_req,HDR("X-SCP-Profile"),"ultracache") ||
        !delivery_header_equals(ctx->http_req,h_adapter_site,site) ||
        !delivery_header_equals(ctx->http_req,CP_HEADER("Version"),"1") ||
        !public_policy(id) || !url || !delivery_relative(url) ||
        !delivery_selection_scope_matches(scope,url) || !expiry || !*expiry ||
        !scheme || (strcmp(scheme,"http") && strcmp(scheme,"https")) || !accept || !*accept ||
        http_CountHdr(ctx->http_req,H_Cookie) || http_CountHdr(ctx->http_req,H_Authorization) ||
        !encoded || !delivery_public_projection_header_parse(encoded,strlen(encoded),&projection) ||
        strcmp(projection->bucket,"html")) goto done;
    errno = 0; deadline = strtod(expiry,&end);
    if (errno || *end || !isfinite(deadline) ||
        !completed_publication_context(url,scheme,accept,projection,context)) goto done;
    if (deadline <= VTIM_real()) { status = 409; reason = "publication-expired"; goto done; }
    pthread_mutex_lock(&lock); locked = 1;
    p = public_declaration(site,host,scope);
    if (!completed_publication_enabled(p) || public_declaration_for_url(site,host,url) != p) {
        status = 409; reason = "publication-unavailable"; goto done;
    }
    /* Expired detached reservations also retire their pending native receipts.
     * No body is retained here; active operations find missing metadata by ID. */
    for (struct completed_publication_record *old = p->completed_publications; old; old = old->next) {
        if (old->deadline > VTIM_real()) continue;
        struct public_fill_receipt **at = &p->public_fills;
        while (*at) {
            struct public_fill_receipt *f = *at;
            if (!strcmp(f->token,old->token)) { *at = f->next; public_fill_receipt_free(f); break; }
            at = &f->next;
        }
    }
    completed_publication_records_prune(&p->completed_publications,VTIM_real());
    if (!strcmp(operation,"completed-publication-reserve")) {
        if (token) goto done;
        for (r = p->completed_publications; r; r = r->next)
            if (!strcmp(r->context,context) && !strcmp(r->id,id)) break;
        if (r) {
            if (r->deadline != deadline || !completed_publication_record_current(r,VTIM_real(),
                public_registry_epoch,native,p->wordpress_policy,p->identity,p->public_fill_revision)) {
                r = NULL; status = 409; reason = "reservation-changed"; goto done;
            }
            if (r->state == CP_ACTIVE) { r = NULL; status = 409; reason = "publication-active"; goto done; }
            if (r->state == CP_STORED && !completed_publication_stored_vary_matches(ctx->http_req,r,projection,rules)) {
                r = NULL; status = 409; reason = "publication-vary-changed"; goto done;
            }
            status = completed_publication_reply(d,200,r->state == CP_STORED ? "stored" : "reserved",NULL,r); goto finished;
        }
        struct public_fill_receipt *fill = calloc(1,sizeof(*fill));
        r = calloc(1,sizeof(*r));
        if (!r || !fill || !(r->url = strdup(url)) || serial == UINT64_MAX || !reuse_random_id(r->token) ||
            !completed_publication_bind_headers(r,ctx->http_req,projection,rules)) {
            if (r) completed_publication_record_free(r);
            free(fill); r = NULL; status = 503; reason = "publication-allocation"; goto done;
        }
        memcpy(r->id,id,65); memcpy(r->context,context,65); memcpy(r->epoch,public_registry_epoch,65);
        memcpy(r->native_policy,native,65); memcpy(r->wordpress_policy,p->wordpress_policy,65);
        snprintf(r->request_id,sizeof(r->request_id),"%" PRIu64,++serial);
        r->declaration_identity = p->identity; r->revision = p->public_fill_revision; r->deadline = deadline;
        memcpy(fill->token,r->token,65); fill->raw_source = 1; fill->revision = r->revision; fill->deadline = deadline;
        fill->next = p->public_fills; p->public_fills = fill;
        for (struct completed_publication_record *old = p->completed_publications; old; old = old->next)
            if (!strcmp(old->context,r->context) && old->state != CP_STORED) completed_publication_revoke(p,old);
        completed_publication_record_insert(&p->completed_publications,r);
        status = completed_publication_reply(d,200,"reserved",NULL,r); goto finished;
    }
    r = token && public_policy(token) ? completed_publication_find(p,token) : NULL;
    if (!r || strcmp(r->id,id) || strcmp(r->context,context) || r->deadline != deadline ||
        !completed_publication_record_current(r,VTIM_real(),public_registry_epoch,native,
            p->wordpress_policy,p->identity,p->public_fill_revision)) {
        r = NULL; status = 409; reason = "reservation-changed"; goto done;
    }
    if (!strcmp(operation,"completed-publication-cancel")) {
        if (r->state == CP_STORED) { r = NULL; status = 409; reason = "publication-already-stored"; goto done; }
        completed_publication_revoke(p,r); r->state = CP_CANCELLED;
        status = completed_publication_reply(d,200,"cancelled",NULL,r); goto finished;
    }
    if (strcmp(operation,"completed-publication-commit")) { r = NULL; goto done; }
    if (r->state == CP_STORED) {
        if (!completed_publication_stored_vary_matches(ctx->http_req,r,projection,rules)) {
            r = NULL; status = 409; reason = "publication-vary-changed"; goto done;
        }
        status = completed_publication_reply(d,200,"stored",NULL,r); goto finished;
    }
    if (r->state != CP_RESERVED) { r = NULL; status = 409; reason = "publication-active"; goto done; }
    if (!delivery_header_equals(ctx->http_req,H_Content_Type,"application/json")) { r = NULL; goto done; }
    if (ctx->req->restarts >= ctx->req->max_restarts) { r = NULL; status = 503; reason = "restart-budget"; goto done; }
    r->state = CP_ACTIVE;
    memcpy(d->completed_publication->token,r->token,65);
    d->completed_publication->control_site = strdup(site);
    d->completed_publication->control_host = strdup(host);
    d->completed_publication->control_scope = strdup(scope);
    if (!d->completed_publication->control_site || !d->completed_publication->control_host ||
        !d->completed_publication->control_scope) {
        r->state = CP_CANCELLED; status = 503; reason = "publication-allocation"; r = NULL; goto done;
    }
    /* Body I/O must not hold the registry/invalidation lock. Native request
     * transport/admin timeouts apply; no plugin upload length/depth/lease cap. */
    char request_id[32], wordpress[65];
    memcpy(request_id,r->request_id,sizeof(request_id)); memcpy(wordpress,r->wordpress_policy,65);
    pthread_mutex_unlock(&lock); locked = 0;
    if (VRB_Iterate(ctx->req->wrk,ctx->req->vsl,ctx->req,completed_publication_upload,&body) < 0) {
        status = 503; reason = "publication-upload"; r = NULL; goto done;
    }
    if (!delivery_projected_selection_parse_manifest_diagnostic(body.bytes,body.length,request_id,url,
        native,wordpress,DELIVERY_PROJECTED_PARENT,&source,&document,&resolved,&reason,1) || !source ||
        document || resolved || !source->source_only || !source->parent->fresh_remaining ||
        !delivery_public_projection_equal(source->resolved,projection)) {
        status = 400; reason = "publication-source-binding"; r = NULL; goto done;
    }
    pthread_mutex_lock(&lock); locked = 1;
    p = public_declaration(site,host,scope); r = completed_publication_find(p,d->completed_publication->token);
    if (!completed_publication_enabled(p) || public_declaration_for_url(site,host,url) != p ||
        !r || r->state != CP_ACTIVE || !completed_publication_record_current(r,VTIM_real(),
        public_registry_epoch,native,p->wordpress_policy,p->identity,p->public_fill_revision)) {
        status = 409; reason = "reservation-changed"; r = NULL; goto done;
    }
    armed = completed_publication_arm(ctx,d,r,site,host,scope,native,rules,url,scheme,accept,source);
    source = NULL; /* arm consumes source, including failure cleanup */
    if (!armed) { status = 503; reason = "publication-allocation"; r = NULL; goto done; }
    pthread_mutex_unlock(&lock); locked = 0;
    http_SetH(ctx->http_req,HTTP_HDR_METHOD,"GET"); delivery_request_url(ctx,d->url);
    http_Unset(ctx->http_req,H_Content_Length); http_Unset(ctx->http_req,H_Content_Type);
    http_Unset(ctx->http_req,H_Transfer_Encoding);
    http_Unset(ctx->http_req,HDR("X-UltraCache-Operation")); http_Unset(ctx->http_req,HDR("X-UltraCache-Contract"));
    if (!delivery_restore_header(ctx,H_Cookie,*d->cookie ? d->cookie : NULL)) {
        status = 503; reason = "publication-workspace"; r = NULL; goto done;
    }
    status = -1; goto finished; /* Exactly one canonical receive/hash/store. */
done:
    status = completed_publication_reply(d,(unsigned)status,"rejected",reason,NULL);
finished:
    if (locked) pthread_mutex_unlock(&lock);
    free(body.bytes); delivery_public_projection_free(projection); delivery_public_projection_free(resolved);
    delivery_private_document_free(document); delivery_selection_free(source);
    return status;
}
VCL_BOOL vmod_completed_publication_active(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    int active = !ctx->req->esi_level && d && d->completed_publication &&
        (d->completed_publication->phase == 1 || d->completed_publication->phase == 2);
    if (active && ctx->method == VCL_MET_PIPE) {
        VRT_fail(ctx,"Completed publication cannot pipe to origin"); return 0;
    }
    return active;
}
VCL_STRING vmod_completed_publication_operation(VRT_CTX, struct vmod_priv *priv) {
    const struct continuation *d = priv->priv;
    return !ctx->req->esi_level && d && d->completed_publication
        ? d->completed_publication->operation : NULL;
}
static int completed_publication_recv(VRT_CTX, struct continuation *d) {
    struct completed_publication_operation *op = d->completed_publication;
    int valid;
    pthread_mutex_lock(&lock);
    valid = completed_publication_current_locked(d) && completed_publication_vary_current_locked(ctx,d);
    pthread_mutex_unlock(&lock);
    if (!valid || op->phase != 1 || ctx->req->esi_level ||
        ctx->req->restarts != d->source_retention->restart+1 ||
        strcmp(ctx->http_req->hd[HTTP_HDR_METHOD].b,"GET") ||
        strcmp(ctx->http_req->hd[HTTP_HDR_URL].b,d->url) ||
        !delivery_header_equals(ctx->http_req,H_Host,d->host) ||
        !delivery_header_equals(ctx->http_req,HDR("X-SCP-Site"),d->site) ||
        !delivery_header_equals(ctx->http_req,HDR("X-SCP-Profile"),"ultracache") ||
        !delivery_header_equals(ctx->http_req,HDR("X-Forwarded-Proto"),op->scheme) ||
        !delivery_header_equals(ctx->http_req,H_Accept,op->accept)) {
        completed_publication_reply(d,409,"rejected","publication-context-changed",NULL);
        op->phase = 3;
        return -1;
    }
    op->phase = 2; VRT_l_req_hash_always_miss(ctx,1);
    http_ForceHeader(ctx->http_req,h_key,d->request_id);
    return WS_Overflowed(ctx->ws) ? -1 : 0;
}
VCL_INT vmod_completed_publication_deliver(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    if (!vmod_completed_publication_active(ctx,priv)) return 0;
    int status = 503;
    if (d->completed_publication->phase == 2 && source_retention_finish(ctx,d) && d->source_retention->stored) {
        pthread_mutex_lock(&lock);
        struct public_declaration *p = public_declaration(d->site,d->host,d->selection_scope);
        struct completed_publication_record *r = completed_publication_find(p,d->completed_publication->token);
        if (r && completed_publication_current_locked(d)) {
            r->state = CP_STORED;
            r->stored_deadline = fmin(d->source_retention->deadline,ctx->now+VRT_r_obj_ttl(ctx));
            memcpy(r->generation,d->source_retention->source->parent->generation,65);
            d->completed_publication->stored_now = 1;
            status = completed_publication_reply(d,200,"stored",NULL,r);
        }
        pthread_mutex_unlock(&lock);
    }
    if (status != 200) {
        pthread_mutex_lock(&lock);
        status = completed_publication_current_locked(d) ? 503 : 409;
        pthread_mutex_unlock(&lock);
        completed_publication_reply(d,(unsigned)status,"rejected",
            status == 409 ? "publication-not-current" : "publication-store-failed",NULL);
    }
    d->completed_publication->phase = 3;
    return status;
}
VCL_BOOL vmod_completed_publication_synth(VRT_CTX, struct vmod_priv *priv) {
    struct continuation *d = priv->priv;
    struct vrt_blob body;
    if (!d || !d->completed_publication) return 0;
    struct completed_publication_operation *op = d->completed_publication;
    if (op->phase == 1 || op->phase == 2 || !op->reply)
        completed_publication_reply(d,http_GetStatus(ctx->http_resp) == 409 ? 409 : 503,
            "rejected","publication-not-stored",NULL);
    if (!op->reply) return 0;
    http_PutResponse(ctx->http_resp,"HTTP/1.1",(uint16_t)op->status,"Completed publication");
    http_ForceHeader(ctx->http_resp,H_Content_Type,"application/json");
    http_ForceHeader(ctx->http_resp,H_Cache_Control,"private, no-store");
    http_ForceHeader(ctx->http_resp,HDR("Surrogate-Control"),"no-store");
    http_Unset(ctx->http_resp,H_Set_Cookie); http_Unset(ctx->http_resp,HDR("Set-Cookie2"));
    http_Unset(ctx->http_resp,HDR("X-SCP-Public-Fill"));
    http_ForceHeader(ctx->http_resp,CP_HEADER("Version"),"1");
    http_ForceHeader(ctx->http_resp,HDR("X-UltraCache-VCL-Contract"),"2");
    http_ForceHeader(ctx->http_resp,HDR("X-UltraCache-VCL-Result"),op->status == 200 ? "ok" : "error");
    INIT_OBJ(&body,VRT_BLOB_MAGIC); body.blob = op->reply; body.len = op->reply_length;
    VRT_l_resp_body(ctx,LBODY_SET_BLOB,NULL,&body); return 1;
}
#undef CP_HEADER
