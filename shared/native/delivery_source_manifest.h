/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_SOURCE_MANIFEST_H
#define UC_DELIVERY_SOURCE_MANIFEST_H
#include <stddef.h>
#include <stdint.h>
/* Descriptor metadata from an approved pure-source response. No cookie inputs,
 * private body, cache lifetime, identity claim or private reuse permission. */
struct delivery_source_descriptor {
    struct delivery_source_descriptor *next;
    char descriptor[65];
    char *url, *provider;
    uint64_t occurrences;
};
struct delivery_source_manifest {
    char source_generation[65], manifest_identity[65], rows_digest[65], identity[65];
    uint64_t occurrences;
    size_t count;
    struct delivery_source_descriptor *fragments;
};
int delivery_source_manifest_parse(const char *, size_t, struct delivery_source_manifest **);
int delivery_source_manifest_matches(const struct delivery_source_manifest *, const char *, const char *, uint64_t);
struct delivery_source_manifest *delivery_source_manifest_clone(const struct delivery_source_manifest *);
void delivery_source_manifest_free(struct delivery_source_manifest *);
#endif
