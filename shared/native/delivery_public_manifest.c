/* SPDX-License-Identifier: GPL-3.0-or-later
 * Private boundary references from the EXISTING selected-publication discovery
 * owner. No private metadata/body lookup, Cookie projection, or reuse grant.
 */
#ifdef UC_NATIVE_PRIVATE_REUSE
enum inventory_manifest_authority { INVENTORY_REUSE_DISCOVERY, INVENTORY_SOURCE_RECEIPT };
struct inventory_boundary_descriptor {
    struct inventory_boundary_descriptor *next;
    char descriptor[65];
    char *url;
    uint64_t occurrences;
};
struct inventory_manifest {
    enum inventory_manifest_authority authority_kind;
    struct delivery_reuse_recipe *recipe;
    struct delivery_source_manifest *source_manifest;
    struct inventory_boundary_descriptor *boundaries;
    char declaration_digest[65], source_receipt[65], source_generation[65], source_representation[65];
    char *scope, *host;
    char epoch[65], incarnation[65], revision[65], discovery_revision[65];
    char native_policy[65], wordpress_policy[65], reuse_policy[65];
    char javascript_policy[65];
    char publication[65], representation[65];
    uint64_t declaration_identity;
    double deadline;
};
static void inventory_manifest_free(struct inventory_manifest *m) {
    struct inventory_boundary_descriptor *row;
    if (!m) return;
    while ((row = m->boundaries)) { m->boundaries = row->next; free(row->url); free(row); }
    delivery_source_manifest_free(m->source_manifest);
    delivery_reuse_recipe_free(m->recipe); free(m->scope); free(m->host); free(m);
}
static int inventory_manifest_add_boundary(struct inventory_manifest *m, const char *descriptor, const char *url, uint64_t occurrences) {
    struct inventory_boundary_descriptor *row = calloc(1,sizeof(*row));
    if (!row) return 0;
    row->url = strdup(url); if (!row->url) { free(row); return 0; }
    memcpy(row->descriptor,descriptor,65); row->occurrences = occurrences;
    row->next = m->boundaries; m->boundaries = row; return 1;
}
/* Caller holds the same registration/public-discovery actor lock. */
static int inventory_manifest_current_locked(const struct continuation *d) {
    const struct inventory_manifest *m = d ? d->inventory_manifest : NULL;
    const struct public_declaration *p = m ? public_declaration_for_url(d->site,d->host,d->url) : NULL;
    struct reuse_scope *scope = p ? reuse_scope_find(d->site,d->host,p->scope) : NULL;
    const struct reuse_discovery *discovery;
    if (!m || !p || !p->parent_enabled || p->identity != m->declaration_identity ||
        strcmp(p->scope,m->scope) || strcmp(d->host,m->host) || strcmp(public_registry_epoch,m->epoch) ||
        !reuse_scope_ready(scope) || strcmp(scope->incarnation,m->incarnation) ||
        strcmp(scope->revision,m->revision) || strcmp(scope->native_policy,m->native_policy) ||
        strcmp(scope->wordpress_policy,m->wordpress_policy) || strcmp(scope->policy,m->reuse_policy) ||
        strcmp(p->wordpress_policy,m->wordpress_policy) || m->deadline <= VTIM_real() ||
        strcmp(p->javascript_policy,m->javascript_policy) ||
        strcmp(d->reuse_publication,m->publication) || strcmp(d->reuse_representation,m->representation)) return 0;
    if (m->authority_kind == INVENTORY_SOURCE_RECEIPT) {
        const struct public_fill_receipt *r;
        const struct delivery_inventory_source *source = d->public_inventory && d->public_inventory->count ? d->public_inventory->nodes[0].source : NULL;
        for (r = p->public_fills; r && strcmp(r->token,m->source_receipt); r = r->next) {}
        return r && r->raw_source && r->state == 1 && r->revision == p->public_fill_revision &&
            !r->source_manifest_declined && r->deadline > VTIM_real() &&
            r->source_manifest && source && !strcmp(r->source_manifest->identity,m->declaration_digest) &&
            !strcmp(r->source_generation,m->source_generation) && !strcmp(r->source_representation,m->source_representation) &&
            !strcmp(source->generation,m->source_generation) && !strcmp(source->representation,m->source_representation) &&
            r->source_manifest->occurrences == d->occurrences;
    }
    discovery = delivery_reuse_discovery(scope,d);
    return discovery && !strcmp(discovery->revision,m->discovery_revision) &&
        !strcmp(discovery->recipe->digest,m->recipe->digest) && discovery->recipe->occurrences == d->occurrences;
}
static inline int delivery_inventory_manifest_capture(VRT_CTX, struct continuation *d) {
    struct inventory_manifest *m;
    struct public_declaration *p;
    struct reuse_scope *scope;
    const struct reuse_discovery *discovery;
    const struct public_fill_receipt *receipt = NULL;
    const struct delivery_inventory_source *root;
    const struct inventory_native_pin *pin;
    const char *native = reuse_single(ctx->http_req,HDR("X-SCP-Selection-Native-Policy"));
    int current = 0;
    if (!d || d->inventory_manifest || !*d->reuse_publication || !*d->reuse_representation || !native) return 0;
    m = calloc(1,sizeof(*m)); if (!m) return 0;
    pthread_mutex_lock(&lock);
    p = public_declaration_for_url(d->site,d->host,d->url);
    scope = p ? reuse_scope_find(d->site,d->host,p->scope) : NULL;
    if (!p || !p->parent_enabled || !reuse_scope_ready(scope) ||
        strcmp(native,scope->native_policy) || strcmp(p->wordpress_policy,scope->wordpress_policy)) goto done;
    root = d->public_inventory && d->public_inventory->count ? d->public_inventory->nodes[0].source : NULL;
    pin = root ? root->pin : NULL;
    for (receipt = pin ? p->public_fills : NULL; receipt && strcmp(receipt->token,pin->receipt); receipt = receipt->next) {}
    if (receipt && receipt->source_manifest_declined) goto done;
    if (receipt && receipt->source_manifest) {
        const struct delivery_source_descriptor *row;
        if (!receipt->raw_source || receipt->state != 1 || receipt->revision != p->public_fill_revision || receipt->deadline <= VTIM_real() ||
            !root || strcmp(receipt->source_generation,root->generation) ||
            strcmp(receipt->source_representation,root->representation) ||
            receipt->source_manifest->occurrences != d->occurrences ||
            strcmp(receipt->source_manifest->manifest_identity,d->reuse_publication)) goto done;
        m->source_manifest = delivery_source_manifest_clone(receipt->source_manifest);
        if (!m->source_manifest) goto done;
        m->authority_kind = INVENTORY_SOURCE_RECEIPT;
        memcpy(m->declaration_digest,receipt->source_manifest->identity,65);
        memcpy(m->source_receipt,receipt->token,65); memcpy(m->source_generation,root->generation,65);
        memcpy(m->source_representation,root->representation,65);
        m->deadline = fmin(receipt->deadline,fmin(root->deadline,d->public_deadline));
        for (row = m->source_manifest->fragments; row; row = row->next)
            if (!inventory_manifest_add_boundary(m,row->descriptor,row->url,row->occurrences)) goto done;
    } else {
        discovery = delivery_reuse_discovery(scope,d);
        if (!discovery) {
            /* Existing genuine guest/source input declaration remains its own
             * authority kind; source metadata never fabricates this recipe. */
            delivery_reuse_source_discovery(ctx,d,p,scope);
            discovery = delivery_reuse_discovery(scope,d);
        }
        if (!discovery || discovery->recipe->occurrences != d->occurrences) goto done;
        m->recipe = delivery_reuse_recipe_clone(discovery->recipe);
        if (!m->recipe) goto done;
        memcpy(m->declaration_digest,m->recipe->digest,65);
        memcpy(m->discovery_revision,discovery->revision,65);
        m->deadline = fmin(discovery->deadline,d->public_deadline);
        const struct delivery_reuse_descriptor *row;
        for (row = m->recipe->fragments; row; row = row->next)
            if (!inventory_manifest_add_boundary(m,row->descriptor,row->url,row->occurrences)) goto done;
    }
    m->scope = strdup(p->scope); m->host = strdup(p->host);
    if (!m->scope || !m->host) goto done;
    memcpy(m->epoch,public_registry_epoch,65); memcpy(m->incarnation,scope->incarnation,65);
    memcpy(m->revision,scope->revision,65);
    memcpy(m->native_policy,scope->native_policy,65); memcpy(m->wordpress_policy,scope->wordpress_policy,65);
    memcpy(m->javascript_policy,p->javascript_policy,65);
    memcpy(m->reuse_policy,scope->policy,65); memcpy(m->publication,d->reuse_publication,65);
    memcpy(m->representation,d->reuse_representation,65);
    m->declaration_identity = p->identity;
    d->inventory_manifest = m;
    current = inventory_manifest_current_locked(d);
done:
    pthread_mutex_unlock(&lock);
    if (current && m->authority_kind == INVENTORY_SOURCE_RECEIPT) {
        struct delivery_public_view *view = NULL;
        current = delivery_inventory_public_view(d->public_inventory,0,&view) &&
            !strcmp(view->body_sha256,m->source_manifest->source_generation);
        delivery_public_view_free(view);
        if (current) { pthread_mutex_lock(&lock); current = inventory_manifest_current_locked(d); pthread_mutex_unlock(&lock); }
    }
    if (!current) { d->inventory_manifest = NULL; inventory_manifest_free(m); }
    return current;
}
static int inventory_manifest_reference(const struct inventory_manifest *m,
    const struct inventory_boundary_descriptor *descriptor, char digest[65]) {
    struct VSHA256Context hash;
    VSHA256_Init(&hash);
    const char *domain = m->authority_kind == INVENTORY_SOURCE_RECEIPT ? "uc-private-boundary-source-reference-internal-v1" : "uc-private-boundary-reference-internal-v1";
    reuse_hash_lp(&hash,domain,strlen(domain));
    reuse_hash_lp(&hash,m->epoch,64); reuse_hash_lp(&hash,m->incarnation,64);
    reuse_hash_lp(&hash,m->host,strlen(m->host)); reuse_hash_lp(&hash,m->scope,strlen(m->scope));
    reuse_hash_lp(&hash,m->revision,64); reuse_hash_lp(&hash,m->publication,64);
    reuse_hash_lp(&hash,m->representation,64); reuse_hash_lp(&hash,m->declaration_digest,64);
    reuse_hash_lp(&hash,descriptor->descriptor,64);
    inventory_native_hex(&hash,digest); return 1;
}
static inline int delivery_inventory_manifest_boundary(struct continuation *d, size_t index) {
    const struct inventory_manifest *m = d ? d->inventory_manifest : NULL;
    const struct inventory_boundary_descriptor *descriptor;
    char reference[65]; int current;
    if (!m || !d->public_inventory || !index || index >= d->public_inventory->count ||
        strcmp(d->public_inventory->nodes[index].host,m->host)) return 0;
    pthread_mutex_lock(&lock); current = inventory_manifest_current_locked(d); pthread_mutex_unlock(&lock);
    if (!current) return 0;
    for (descriptor = m->boundaries; descriptor; descriptor = descriptor->next)
        if (!strcmp(descriptor->url,d->public_inventory->nodes[index].url))
            return inventory_manifest_reference(m,descriptor,reference) &&
                delivery_inventory_boundary(d->public_inventory,index,reference);
    return 0; /* unknown is not a private boundary or a public permission */
}
static int inventory_manifest_boundary_current(void *context, const struct delivery_inventory_occurrence *o) {
    struct continuation *d = context;
    const struct inventory_manifest *m = d ? d->inventory_manifest : NULL;
    const struct inventory_boundary_descriptor *descriptor;
    char expected[65]; int current;
    if (!m || o->kind != INVENTORY_PRIVATE_BOUNDARY || !o->boundary || strcmp(o->host,m->host)) return 0;
    pthread_mutex_lock(&lock); current = inventory_manifest_current_locked(d); pthread_mutex_unlock(&lock);
    if (!current) return 0;
    for (descriptor = m->boundaries; descriptor; descriptor = descriptor->next)
        if (!strcmp(descriptor->url,o->url))
            return inventory_manifest_reference(m,descriptor,expected) && !strcmp(expected,o->boundary);
    return 0;
}
static inline int delivery_inventory_manifest_context(VRT_CTX, struct continuation *d, char digest[65]) {
    const struct inventory_boundary_descriptor *descriptor;
    size_t i;
    if (!d || !d->inventory_manifest || !d->public_inventory) return 0;
    for (descriptor = d->inventory_manifest->boundaries; descriptor; descriptor = descriptor->next) {
        uint64_t count = 0;
        for (i = 1; i < d->public_inventory->count; ++i) {
            const struct delivery_inventory_occurrence *o = &d->public_inventory->nodes[i];
            if (o->kind == INVENTORY_PRIVATE_BOUNDARY && !strcmp(o->host,d->inventory_manifest->host) &&
                !strcmp(o->url,descriptor->url)) {
                if (count == UINT64_MAX) return 0;
                ++count;
            }
        }
        if (count != descriptor->occurrences) return 0;
    }
    return delivery_inventory_native_context(ctx,d,inventory_manifest_boundary_current,d,digest);
}
#else
static void inventory_manifest_free(struct inventory_manifest *m) { (void)m; }
#endif
