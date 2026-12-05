/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_SCRIPT_PROJECTION_H
#define UC_DELIVERY_SCRIPT_PROJECTION_H
#include <stddef.h>
#include <stdint.h>
struct delivery_script_span {
    struct delivery_script_span *next;
    char *unit, *occurrence;
    char generation[65], body_sha256[65], sha256[65];
    uint64_t offset, length;
    unsigned private_unit;
};
struct delivery_script_derived {
    struct delivery_script_derived *next;
    char *unit;
    char generation[65], body_sha256[65], origin_sha256[65];
    unsigned char *body;
    size_t length, origin_count;
    struct delivery_script_span *origin;
};
struct delivery_script_projection {
    char frame_id[65], context[65], javascript_policy[65], manifest[65];
    char source_sha256[65], sha256[65], digest[65];
    char *entry_mode, *application_scope;
    size_t segment_count, derived_count;
    struct delivery_script_span *segments;
    struct delivery_script_derived *derived;
};
/* Portable grammar/canonical digest only. Success grants no native source,
 * range provenance, current prepare, output or private-cache authority. */
int delivery_script_projection_parse(const char *, size_t, struct delivery_script_projection **);
int delivery_script_projection_frame(const struct delivery_script_projection *, unsigned char **, size_t *);
void delivery_script_projection_free(struct delivery_script_projection *);
void delivery_script_projection_frame_free(unsigned char *, size_t);
/* Explicit optional-envelope extraction. Invalid optional plan data is declined
 * while valid original members survive; malformed JSON/duplicate plan fails.
 * Complete source format is recognized independently: its plan is mandatory
 * at the actual native owner. Absence of both extensions returns present=0,
 * complete_source=0 and no original allocation. No runtime grant is created. */
int delivery_script_projection_envelope_split(const char *, size_t, char **, size_t *,
    struct delivery_script_projection **, unsigned *, unsigned *complete_source);
void delivery_script_projection_envelope_free(char *, size_t);
#endif
