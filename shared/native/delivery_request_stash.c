/* SPDX-License-Identifier: GPL-3.0-or-later
 * Request-owned capacity for finite authenticated restart sequences.
 *
 * Only the exact source/layout-qualified engine and the generated managed VCL
 * opt in. Its std/purge/header/cookie_handoff TASK finalizers do not read HTTP
 * header bytes borrowed from this stash. Arbitrary external VMOD finalizers are
 * outside that contract. No workspace pointers, live objcore or stale_oc move.
 */
#ifdef UC_NATIVE_REQUEST_STASH
#include "uc_engine_req_stash.h"
#include <ctype.h>

static const char request_stash_task_token;
struct request_url_fields {
    struct request_url_fields *next;
    char *url, *query, *key, *raw_key;
};
struct request_cms_fields {
    struct request_cms_fields *next;
    char *url, *input, *raw_path, *raw_query, *path, *query;
    unsigned ready;
};
struct request_stable_header {
    struct request_stable_header *next;
    char *name, *line;
};
struct request_representation_fields {
    struct request_representation_fields *next;
    char *accept, *language, *vary_accept, *vary_language;
};
struct request_stash_task {
    struct req *request;
    struct ocstash *embedded, *heap;
    unsigned original_restarts;
    struct request_url_fields *urls;
    struct request_representation_fields *representations;
    struct request_cms_fields *cms;
    struct request_stable_header *headers;
};

/* Engine DONE and Req_Rollback both leave TOP, then TASK, before clearing the
 * stash. This dedicated TASK is never reset/discarded by cookie classification.
 * Keep the original embedded array empty, restore it before freeing the heap:
 * HTTP/1 keepalive can reuse this same Req after workspace rollback to zero.
 * Other managed TASK finalizers need no bytes from the held object references;
 * this callback therefore does not depend on their address-ordered traversal.
 */
static void request_stash_fini(VRT_CTX, void *value) {
    struct request_stash_task *task = value;
    struct ocstash *stash = task->heap;
    if (stash) {
        assert(ctx->req == task->request && ctx->req->wrk);
        assert(task->request->stash == stash);
        CHECK_OBJ_NOTNULL(stash,OCSTASH_MAGIC);
        CHECK_OBJ_NOTNULL(task->embedded,OCSTASH_MAGIC);
        assert(task->embedded->n == 0 && stash->n <= stash->l);
        for (unsigned i = 0; i < stash->n; ++i)
            (void)HSH_DerefObjCore(ctx->req->wrk,&stash->ocs[i]);
        stash->n = 0;
        task->request->stash = task->embedded;
        free(stash);
    }
    /* Req_Rollback also retains the Req: never leave a raised restart limit
     * paired with the original smaller embedded storage after TASK teardown. */
    assert(ctx->req == task->request);
    task->request->max_restarts = task->original_restarts < task->request->restarts
        ? task->request->restarts : task->original_restarts;
    while (task->urls) {
        struct request_url_fields *row = task->urls;
        task->urls = row->next;
        free(row->url); free(row->query); free(row->key); free(row->raw_key); free(row);
    }
    while (task->representations) {
        struct request_representation_fields *row = task->representations;
        task->representations = row->next;
        free(row->accept); free(row->language); free(row->vary_accept); free(row->vary_language); free(row);
    }
    while (task->cms) {
        struct request_cms_fields *row = task->cms;
        task->cms = row->next;
        free(row->url); free(row->input); free(row->raw_path); free(row->raw_query); free(row->path); free(row->query); free(row);
    }
    while (task->headers) {
        struct request_stable_header *row = task->headers;
        task->headers = row->next;
        free(row->name); free(row->line); free(row);
    }
    free(task);
}
static const struct vmod_priv_methods request_stash_methods = {
    .magic = VMOD_PRIV_METHODS_MAGIC,
    .type = "ultracache-managed-request-storage",
    .fini = request_stash_fini,
};

/* A keepalive Req keeps its original embedded allocation even if an operator
 * changes the global restart parameter. Clamp its fresh allowance before any
 * host/profile/early-return handling. Restarts with a live TASK remain intact.
 */
VCL_VOID vmod_request_storage_ingress(VRT_CTX) {
    struct vmod_priv *priv;
    unsigned capacity;
    if (inventory_probe_ingress(ctx) || inventory_fetch_active(ctx)) return;
    if (!ctx->req || ctx->req->esi_level || ctx->req->restarts) return;
    priv = VRT_priv_task_get(ctx,&request_stash_task_token);
    if (priv && priv->priv) return;
    if (!ctx->req->stash || ctx->req->stash->magic != OCSTASH_MAGIC || !ctx->req->stash->l) return;
    capacity = (ctx->req->stash->l-1u)/2u;
    if (ctx->req->max_restarts > capacity) ctx->req->max_restarts = capacity;
}

/* Explicit generated-VCL opt-in, after host/profile classification. This is
 * not a browser header, and the supported local-rule parser cannot add imports
 * or VMOD calls. Unknown engines never create this state or extend restarts.
 */
VCL_VOID vmod_request_storage_managed(VRT_CTX) {
    struct vmod_priv *priv;
    struct request_stash_task *task;
    if (!ctx->req || ctx->req->esi_level) return;
    priv = VRT_priv_task(ctx,&request_stash_task_token);
    if (!priv || priv->priv) return;
    if (!ctx->req->stash || ctx->req->stash->magic != OCSTASH_MAGIC || !ctx->req->stash->l) return;
    task = calloc(1,sizeof(*task));
    if (!task) return;
    task->request = ctx->req;
    task->original_restarts = (ctx->req->stash->l-1u)/2u;
    if (ctx->req->max_restarts < task->original_restarts) task->original_restarts = ctx->req->max_restarts;
    priv->priv = task; priv->methods = &request_stash_methods;
}

/* URI/query strings and the already-normalized key survive all owned restarts
 * on this TASK. VCL still computes the canonical key and all hash/Vary inputs;
 * only exact same-URI copies are reused. Backend bereq copies its headers home
 * before detaching, and these strings outlive TOP/delivery cleanup. */
static struct request_url_fields *request_url_fields(VRT_CTX, const char *url) {
    struct vmod_priv *priv;
    struct request_stash_task *task;
    struct request_url_fields *row;
    const char *query;
    size_t length;
    static const char prefix[] = "X-SCP-Query: ";
    if (!ctx->req || ctx->req->esi_level || !url) return NULL;
    priv = VRT_priv_task_get(ctx,&request_stash_task_token);
    task = priv ? priv->priv : NULL;
    if (!task || task->request != ctx->req) return NULL;
    for (row = task->urls; row; row = row->next) if (!strcmp(row->url,url)) return row;
    row = calloc(1,sizeof(*row));
    if (!row) return NULL;
    row->url = strdup(url);
    query = strchr(url,'?');
    if (query) {
        ++query; length = strlen(query);
        if (length > SIZE_MAX-sizeof(prefix) || !(row->query = malloc(sizeof(prefix)+length))) goto failed;
        memcpy(row->query,prefix,sizeof(prefix)-1); memcpy(row->query+sizeof(prefix)-1,query,length+1);
    }
    if (!row->url) goto failed;
    row->next = task->urls; task->urls = row; return row;
failed:
    free(row->url); free(row->query); free(row); return NULL;
}
static int request_field_attach(struct http *http, hdr_t name, const char *line) {
    http_Unset(http,name);
    if (!line) return 1;
    if (http->nhd >= http->shd) return 0;
    http_SetHeader(http,line); return 1;
}
static int request_header_copy(VRT_CTX, hdr_t name, const char *prefix, char **output) {
    const char *value = NULL;
    size_t before = strlen(prefix), length;
    *output = NULL;
    if (!http_GetHdr(ctx->http_req,name,&value)) return 1;
    length = strlen(value);
    if (length > SIZE_MAX-before-1 || !(*output = malloc(before+length+1))) return 0;
    memcpy(*output,prefix,before); memcpy(*output+before,value,length+1); return 1;
}
static struct request_stash_task *request_fields_task(VRT_CTX) {
    struct vmod_priv *priv;
    struct request_stash_task *task;
    if (!ctx->req || ctx->req->esi_level) return NULL;
    priv = VRT_priv_task_get(ctx,&request_stash_task_token);
    task = priv ? priv->priv : NULL;
    return task && task->request == ctx->req ? task : NULL;
}
static int request_same_field(const char *saved, const char *current) {
    return saved && current ? !strcmp(saved,current) : saved == current;
}
static char *request_line(const char *prefix, const char *value, size_t length) {
    size_t before = strlen(prefix);
    char *line;
    if (length > SIZE_MAX-before-1 || !(line = malloc(before+length+1))) return NULL;
    memcpy(line,prefix,before); memcpy(line+before,value,length); line[before+length] = 0;
    return line;
}
/* Generated VCL still chooses every value on every dispatch. Intern just the
 * resulting immutable header bytes, rather than copying the same site/policy
 * fields into the finite client workspace for each probe and fill. */
VCL_BOOL vmod_request_header(VRT_CTX, VCL_STRING name, VCL_STRING value) {
    struct request_stash_task *task = request_fields_task(ctx);
    struct request_stable_header *row;
    size_t n, v;
    if (!task || !name || !value || !(n = strlen(name)) || n > 254 || strchr(value,'\r') || strchr(value,'\n')) return 0;
    for (size_t i = 0; i < n; ++i)
        if (!isalnum((unsigned char)name[i]) && !strchr("!#$%&'*+-.^_`|~",name[i])) return 0;
    for (row = task->headers; row; row = row->next)
        if (strlen(row->name+1) == n+1 && !memcmp(row->name+1,name,n) && !strcmp(row->line+n+2,value))
            return request_field_attach(ctx->http_req,(hdr_t)(void *)row->name,row->line);
    v = strlen(value);
    if (v > SIZE_MAX-n-3 || !(row = calloc(1,sizeof(*row)))) return 0;
    row->name = malloc(n+3); row->line = malloc(n+v+3);
    if (!row->name || !row->line) { free(row->name); free(row->line); free(row); return 0; }
    row->name[0] = (unsigned char)(n+1); memcpy(row->name+1,name,n); row->name[n+1] = ':'; row->name[n+2] = 0;
    memcpy(row->line,name,n); row->line[n] = ':'; row->line[n+1] = ' '; memcpy(row->line+n+2,value,v+1);
    row->next = task->headers; task->headers = row;
    return request_field_attach(ctx->http_req,(hdr_t)(void *)row->name,row->line);
}
/* CMS matching still uses the generated VCL's existing one-pass decoder.
 * Cache only its exact URI/raw-query inputs and immutable resulting headers. */
static struct request_cms_fields *request_cms_entry(VRT_CTX, int create) {
    struct request_stash_task *task = request_fields_task(ctx);
    struct request_cms_fields *row;
    const char *uri = ctx->http_req->hd[HTTP_HDR_URL].b, *query = NULL, *end;
    if (!task || !uri) return NULL;
    http_GetHdr(ctx->http_req,HDR("X-SCP-Query"),&query);
    for (row = task->cms; row; row = row->next)
        if (!strcmp(row->url,uri) && request_same_field(row->input,query)) return row;
    if (!create || !(row = calloc(1,sizeof(*row)))) return NULL;
    row->url = strdup(uri); end = strchr(uri,'?');
    row->raw_path = request_line("X-SCP-CMS-Path: ",uri,end ? (size_t)(end-uri) : strlen(uri));
    if (!row->url || !row->raw_path || !request_header_copy(ctx,HDR("X-SCP-Query"),"",&row->input) ||
        !request_header_copy(ctx,HDR("X-SCP-Query"),"X-SCP-CMS-Query: ",&row->raw_query)) {
        free(row->url); free(row->input); free(row->raw_path); free(row->raw_query); free(row); return NULL;
    }
    row->next = task->cms; task->cms = row; return row;
}
VCL_BOOL vmod_request_cms_restore(VRT_CTX) {
    struct request_cms_fields *row = request_cms_entry(ctx,0);
    return row && row->ready && request_field_attach(ctx->http_req,HDR("X-SCP-CMS-Path"),row->path) &&
        request_field_attach(ctx->http_req,HDR("X-SCP-CMS-Query"),row->query);
}
VCL_BOOL vmod_request_cms_input(VRT_CTX) {
    struct request_cms_fields *row = request_cms_entry(ctx,1);
    return row && request_field_attach(ctx->http_req,HDR("X-SCP-CMS-Path"),row->raw_path) &&
        request_field_attach(ctx->http_req,HDR("X-SCP-CMS-Query"),row->raw_query);
}
VCL_VOID vmod_request_cms_capture(VRT_CTX) {
    struct request_cms_fields *row = request_cms_entry(ctx,0);
    char *path = NULL, *query = NULL;
    if (!row || row->ready) return;
    if (!request_header_copy(ctx,HDR("X-SCP-CMS-Path"),"X-SCP-CMS-Path: ",&path) ||
        !request_header_copy(ctx,HDR("X-SCP-CMS-Query"),"X-SCP-CMS-Query: ",&query)) {
        free(path); free(query); return;
    }
    row->path = path; row->query = query; row->ready = 1;
}
/* Preserve the existing VCL's complete negotiation result, keyed by its exact
 * collected inputs. These immutable bytes outlive all owned dispatch restarts
 * and TOP cleanup; a changed/absent/empty header must perform normalization. */
static struct request_representation_fields *request_representations_find(VRT_CTX, struct request_stash_task *task) {
    struct request_representation_fields *row;
    const char *accept = NULL, *language = NULL;
    http_GetHdr(ctx->http_req,HDR("Accept"),&accept);
    http_GetHdr(ctx->http_req,HDR("Accept-Language"),&language);
    for (row = task->representations; row; row = row->next)
        if (request_same_field(row->accept,accept) && request_same_field(row->language,language)) return row;
    return NULL;
}
VCL_BOOL vmod_request_representations_restore(VRT_CTX) {
    struct request_stash_task *task = request_fields_task(ctx);
    struct request_representation_fields *row = task ? request_representations_find(ctx,task) : NULL;
    return row && request_field_attach(ctx->http_req,HDR("X-SCP-Vary-Accept"),row->vary_accept) &&
        request_field_attach(ctx->http_req,HDR("X-SCP-Vary-Accept-Language"),row->vary_language);
}
VCL_VOID vmod_request_representations_capture(VRT_CTX) {
    struct request_stash_task *task = request_fields_task(ctx);
    struct request_representation_fields *row;
    if (!task || request_representations_find(ctx,task)) return;
    row = calloc(1,sizeof(*row));
    if (!row) return;
    if (!request_header_copy(ctx,HDR("Accept"),"",&row->accept) ||
        !request_header_copy(ctx,HDR("Accept-Language"),"",&row->language) ||
        !request_header_copy(ctx,HDR("X-SCP-Vary-Accept"),"X-SCP-Vary-Accept: ",&row->vary_accept) ||
        !request_header_copy(ctx,HDR("X-SCP-Vary-Accept-Language"),"X-SCP-Vary-Accept-Language: ",&row->vary_language)) {
        free(row->accept); free(row->language); free(row->vary_accept); free(row->vary_language); free(row); return;
    }
    row->next = task->representations; task->representations = row;
}
static void delivery_request_url(VRT_CTX, const char *url) {
    const struct request_url_fields *row = request_url_fields(ctx,url);
    if (row) http_SetH(ctx->http_req,HTTP_HDR_URL,row->url);
    else VRT_l_req_url(ctx,NULL,TOSTRAND(url));
}
VCL_BOOL vmod_request_query(VRT_CTX) {
    const struct request_url_fields *row = request_url_fields(ctx,ctx->http_req->hd[HTTP_HDR_URL].b);
    return row && request_field_attach(ctx->http_req,HDR("X-SCP-Query"),row->query);
}
VCL_BOOL vmod_request_key_restore(VRT_CTX) {
    if (inventory_probe_ingress(ctx) || inventory_fetch_active(ctx)) return 0;
    const struct request_url_fields *row = request_url_fields(ctx,ctx->http_req->hd[HTTP_HDR_URL].b);
    return row && row->key && request_field_attach(ctx->http_req,HDR("X-SCP-Key-URL"),row->key);
}
VCL_BOOL vmod_request_key_input(VRT_CTX) {
    struct request_url_fields *row = request_url_fields(ctx,ctx->http_req->hd[HTTP_HDR_URL].b);
    if (!row) return 0;
    if (!row->raw_key) row->raw_key = request_line("X-SCP-Key-URL: ",row->url,strlen(row->url));
    return row->raw_key && request_field_attach(ctx->http_req,HDR("X-SCP-Key-URL"),row->raw_key);
}
VCL_VOID vmod_request_key_capture(VRT_CTX) {
    struct request_url_fields *row = request_url_fields(ctx,ctx->http_req->hd[HTTP_HDR_URL].b);
    const char *key;
    size_t length;
    static const char prefix[] = "X-SCP-Key-URL: ";
    if (!row || row->key || !http_GetHdr(ctx->http_req,HDR("X-SCP-Key-URL"),&key)) return;
    length = strlen(key);
    if (length > SIZE_MAX-sizeof(prefix) || !(row->key = malloc(sizeof(prefix)+length))) {
        VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache request key reuse allocation failed"); return;
    }
    memcpy(row->key,prefix,sizeof(prefix)-1); memcpy(row->key+sizeof(prefix)-1,key,length+1);
}

static int delivery_request_restarts(VRT_CTX, unsigned target) {
    struct vmod_priv *priv;
    struct request_stash_task *task;
    struct ocstash *old, *grown;
    size_t remaining, capacity, bytes;
    if (!ctx->req || ctx->req->esi_level || target < ctx->req->restarts) return 0;
    priv = VRT_priv_task_get(ctx,&request_stash_task_token);
    task = priv ? priv->priv : NULL;
    if (!task || task->request != ctx->req) goto unavailable;
    old = ctx->req->stash;
    if (!old || old->magic != OCSTASH_MAGIC || old->n > old->l ||
        (task->heap && task->heap != old)) goto unavailable;
    if (target < ctx->req->max_restarts) target = ctx->req->max_restarts;
    remaining = (size_t)target-ctx->req->restarts;
    /* The engine may hold both a lookup object and stale object per restart,
     * plus the final current object. Match its own 2*max_restarts+1 bound.
     * uint16_t is the proven engine layout, not a product descriptor limit.
     */
    if (old->n >= UINT16_MAX || remaining > (UINT16_MAX-1u-old->n)/2u) goto unavailable;
    capacity = (size_t)old->n+2*remaining+1;
    if (capacity <= old->l) {
        ctx->req->max_restarts = target;
        return 1;
    }
    if (capacity > (SIZE_MAX-sizeof(*grown))/sizeof(*grown->ocs)) goto unavailable;
    bytes = sizeof(*grown)+capacity*sizeof(*grown->ocs);
    grown = calloc(1,bytes);
    if (!grown) goto unavailable;
    grown->magic = OCSTASH_MAGIC; grown->l = (uint16_t)capacity; grown->n = old->n;
    memcpy(grown->ocs,old->ocs,(size_t)old->n*sizeof(*old->ocs));
    /* Transfer the engine's references without acquiring/dropping any. Every
     * operation that can fail finished above; no partial pointer/max mutation.
     */
    memset(old->ocs,0,(size_t)old->n*sizeof(*old->ocs)); old->n = 0;
    if (!task->embedded) task->embedded = old;
    ctx->req->stash = grown;
    free(task->heap); task->heap = grown;
    ctx->req->max_restarts = target;
    return 1;
unavailable:
    VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache request storage unavailable: retain request-local delivery");
    return 0;
}
#else
static void delivery_request_url(VRT_CTX, const char *url) { VRT_l_req_url(ctx,NULL,TOSTRAND(url)); }
VCL_BOOL vmod_request_query(VRT_CTX) { (void)ctx; return 0; }
VCL_BOOL vmod_request_key_restore(VRT_CTX) { (void)ctx; return 0; }
VCL_BOOL vmod_request_key_input(VRT_CTX) { (void)ctx; return 0; }
VCL_VOID vmod_request_key_capture(VRT_CTX) { (void)ctx; }
VCL_BOOL vmod_request_representations_restore(VRT_CTX) { (void)ctx; return 0; }
VCL_VOID vmod_request_representations_capture(VRT_CTX) { (void)ctx; }
VCL_BOOL vmod_request_cms_restore(VRT_CTX) { (void)ctx; return 0; }
VCL_BOOL vmod_request_cms_input(VRT_CTX) { (void)ctx; return 0; }
VCL_VOID vmod_request_cms_capture(VRT_CTX) { (void)ctx; }
VCL_BOOL vmod_request_header(VRT_CTX, VCL_STRING name, VCL_STRING value) { (void)ctx; (void)name; (void)value; return 0; }
VCL_VOID vmod_request_storage_ingress(VRT_CTX) { (void)ctx; }
VCL_VOID vmod_request_storage_managed(VRT_CTX) { (void)ctx; }
static int delivery_request_restarts(VRT_CTX, unsigned target) {
    if (!ctx->req || target > ctx->req->max_restarts) {
        VSLb(ctx->vsl,SLT_VCL_Log,"UltraCache request storage unavailable: retain request-local delivery");
        return 0;
    }
    return 1;
}
#endif
