/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_PUBLIC_INVENTORY_H
#define UC_DELIVERY_PUBLIC_INVENTORY_H
#include <stddef.h>
#include <stdint.h>

/* Internal acquisition state, NOT a wire grammar or a private reuse grant.
 * One node per actual placement, even when URLs/objects repeat. An unresolved
 * node cannot be included in a completed public context. */
enum delivery_inventory_kind { INVENTORY_UNRESOLVED, INVENTORY_PUBLIC, INVENTORY_PRIVATE_BOUNDARY };
struct delivery_inventory_extent {
    size_t offset, length, vector_offset;
    unsigned output; /* zero is a native transport omission, not a JS decision */
};
struct delivery_inventory_source {
    void *pin; /* independently owned native reference */
    void (*release)(void *, void *);
    void *release_context;
    unsigned char *body, *esi;
    size_t body_length, esi_length;
    char generation[65], representation[65], authority[65];
    char *encoding;
    char *selected_host, *selected_url; /* actual post-receive selection, not include identity */
    double deadline;
    unsigned request_local; /* live TOP source only; never a retained reuse grant */
    struct delivery_inventory_extent *extents;
    size_t extent_count;
    uint64_t gzip_start, gzip_last, gzip_stop; /* actual native OA_GZIPBITS */
};
struct delivery_inventory_occurrence {
    enum delivery_inventory_kind kind;
    size_t parent, ordinal, vector_offset, stored_offset;
    unsigned opcode; /* native IA/IC, not an inferred browser execution mode */
    char *host, *url, *boundary;
    struct delivery_inventory_source *source;
};
struct delivery_public_inventory {
    struct delivery_inventory_occurrence *nodes;
    size_t count;
    char *site, *entry_mode, *javascript_policy;
    unsigned failed;
};
struct delivery_public_inventory *delivery_inventory_new(const char *, const char *, const char *, const char *, const char *);
void delivery_inventory_free(struct delivery_public_inventory *);
/* Takes source ownership on success OR failure. The caller must independently
 * establish public authority and actual canonical lookup/Vary before attachment.
 * Native bytes/ESI are immutable copies, never application-rendered substitutes. */
int delivery_inventory_attach(struct delivery_public_inventory *, size_t, struct delivery_inventory_source *);
/* Opaque reference comes from authenticated boundary ownership, never a URL
 * pattern or a cookie heuristic. No private body/subtree is accepted here. */
int delivery_inventory_boundary(struct delivery_public_inventory *, size_t, const char *);
void delivery_inventory_source_free(struct delivery_inventory_source *);
typedef int delivery_inventory_current_f(void *, const struct delivery_inventory_occurrence *);
/* No digest until every PUBLIC object and private boundary is resolved/current.
 * Missing, busy, stale and unknown authority are unavailable acquisition. */
int delivery_inventory_context(const struct delivery_public_inventory *, double,
    delivery_inventory_current_f *, void *, char digest[65]);
#endif
