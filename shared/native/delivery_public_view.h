/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_PUBLIC_VIEW_H
#define UC_DELIVERY_PUBLIC_VIEW_H
#include "delivery_public_inventory.h"
struct delivery_view_extent {
    size_t offset, length, vector_offset;
    unsigned output;
    char sha256[65];
};
struct delivery_view_event {
    size_t occurrence, offset, order, vector_offset;
};
struct delivery_public_view {
    unsigned char *body;
    size_t length;
    char generation[65], body_sha256[65];
    struct delivery_view_extent *extents;
    size_t extent_count;
    struct delivery_view_event *events;
    size_t event_count;
};
/* Internal decoded representation, not an application/wire authorization.
 * It reads only already pinned public bytes and the actual native ESI vector.
 * Caller retains final native current/authority/deadline validation ownership. */
int delivery_inventory_public_view(const struct delivery_public_inventory *, size_t,
    struct delivery_public_view **);
void delivery_public_view_free(struct delivery_public_view *);
#endif
