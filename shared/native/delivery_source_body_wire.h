/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_SOURCE_BODY_WIRE_H
#define UC_DELIVERY_SOURCE_BODY_WIRE_H
#include "delivery_reuse_wire.h"
#define DELIVERY_SOURCE_BODY_ROLE "source-body-admission-v1"
#define DELIVERY_SOURCE_BODY_FORMAT "complete-private-script-source-v1"
struct delivery_source_body_context {
    char javascript_policy[65], public_context[65], publication[65], representation[65];
};
struct delivery_source_body_candidate {
    struct delivery_source_body_context context;
    struct delivery_reuse_candidate *candidate;
};
int delivery_source_body_representation(const char *, const char *, const char *, char [65]);
int delivery_source_body_context_equal(const struct delivery_source_body_context *, const struct delivery_source_body_context *);
int delivery_source_body_candidate_parse(const char *, size_t, struct delivery_source_body_candidate **);
void delivery_source_body_candidate_free(struct delivery_source_body_candidate *);
int delivery_source_body_envelope_split(const char *, size_t, char **, size_t *, char **, size_t *);
int delivery_source_body_record_parse(const char *, size_t, struct delivery_source_body_context *, struct delivery_reuse_record **);
#endif
