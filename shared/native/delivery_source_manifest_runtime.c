/* SPDX-License-Identifier: GPL-3.0-or-later
 * Separate descriptor authority on the actual committed raw-source receipt.
 * No guest publication, cookie inputs, private recipe or body retention grant.
 */
#ifdef UC_NATIVE_PRIVATE_REUSE
/* Caller holds the publication/association lock at the actual native source
 * object's deliver boundary. Optional allocation failure leaves old service. */
static int source_manifest_receipt_capture(VRT_CTX, struct continuation *d, struct public_fill_receipt *r) {
    const struct source_retention *s = d ? d->source_retention : NULL;
    const struct delivery_public_selection *source = s ? (s->warm_parent ? d->selection : s->source) : NULL;
    const struct delivery_public_parent *parent = s && s->warm_parent ? d->public_parent : source ? source->parent : NULL;
    struct delivery_source_manifest *owned;
    char representation[65], generation[65];
    if (!source || !parent || !r) return 0;
    r->source_manifest_declined = source->source_manifest_declined;
    if (!source->source_manifest) return 1;
    r->source_manifest_declined = 1;
    if (d->source_frame_version != 1 || !source_retention_current(d) || !r || !r->raw_source ||
        !delivery_source_manifest_matches(source->source_manifest,parent->generation,source->manifest,source->occurrences) ||
        !inventory_native_object_identity(ctx,ctx->req->objcore,ctx->req->digest,s->epoch,representation,generation) ||
        !(owned = delivery_source_manifest_clone(source->source_manifest))) return 0;
    delivery_source_manifest_free(r->source_manifest); r->source_manifest = owned;
    r->source_manifest_declined = 0;
    memcpy(r->source_generation,generation,65); memcpy(r->source_representation,representation,65);
    return 1;
}
#else
static int source_manifest_receipt_capture(VRT_CTX, struct continuation *d, struct public_fill_receipt *r) { (void)ctx; (void)d; (void)r; return 0; }
#endif
