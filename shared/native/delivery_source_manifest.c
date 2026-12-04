/* SPDX-License-Identifier: GPL-3.0-or-later
 * Included after the portable JSON reader and canonical descriptor helpers.
 * The declaration is data; the native approved source receipt is its authority.
 */
#include "delivery_source_manifest.h"
void delivery_source_manifest_free(struct delivery_source_manifest *m) {
    struct delivery_source_descriptor *row;
    if (!m) return;
    while ((row = m->fragments)) { m->fragments = row->next; free(row->url); free(row->provider); free(row); }
    free(m);
}
static int source_manifest_rows(struct reader *r, struct delivery_source_manifest *m) {
    struct delivery_source_descriptor **tail = &m->fragments, *previous = NULL;
    if (!take(r,'[')) return 0;
    if (take(r,']')) return 1;
    for (;;) {
        struct delivery_source_descriptor *row = calloc(1,sizeof(*row)), *other;
        unsigned seen = 0;
        char expected[65];
        if (!row || !take(r,'{')) { free(row); return 0; }
        *tail = row; tail = &row->next;
        for (;;) {
            struct text key, value;
            unsigned bit;
            if (!string(r,&key) || !take(r,':')) return 0;
            if (equal(key,"descriptor")) bit = 1;
            else if (equal(key,"url")) bit = 2;
            else if (equal(key,"provider")) bit = 4;
            else if (equal(key,"occurrences")) bit = 8;
            else return 0;
            if (seen & bit) return 0;
            seen |= bit;
            if (bit == 8) { if (!number(r,&row->occurrences) || !row->occurrences) return 0; }
            else {
                if (!string(r,&value) || strlen(value.data) != value.length) return 0;
                if (bit == 1) { if (!reuse_hex64(value)) return 0; memcpy(row->descriptor,value.data,64); }
                else if (bit == 2) { if (!(row->url = copy(value)) || !delivery_relative(row->url)) return 0; }
                else if (!(row->provider = copy(value)) || !*row->provider) return 0;
            }
            if (take(r,'}')) break;
            if (!take(r,',')) return 0;
        }
        if (seen != 15 || !delivery_reuse_descriptor_digest(row->url,row->provider,expected) ||
            strcmp(expected,row->descriptor) || (previous && strcmp(previous->descriptor,row->descriptor) >= 0) ||
            m->occurrences > UINT64_MAX-row->occurrences || m->count == UINT32_MAX) return 0;
        for (other = m->fragments; other != row; other = other->next)
            if (!strcmp(other->url,row->url)) return 0;
        m->occurrences += row->occurrences; ++m->count; previous = row;
        if (take(r,']')) return 1;
        if (!take(r,',')) return 0;
    }
}
static int source_manifest_identity(struct delivery_source_manifest *m) {
    struct reuse_frame frame = {NULL,0,0};
    const struct delivery_source_descriptor *row;
    char expected[65];
    int valid = 0;
    if (!reuse_lp_string(&frame,"ultracache-source-manifest-rows-v1") || !reuse_u32(&frame,m->count)) goto done;
    for (row = m->fragments; row; row = row->next)
        if (!reuse_lp_string(&frame,row->descriptor) || !reuse_lp_string(&frame,row->url) ||
            !reuse_lp_string(&frame,row->provider) || !reuse_u64(&frame,row->occurrences)) goto done;
    if (!delivery_selection_digest(frame.bytes,frame.length,expected) || strcmp(m->rows_digest,expected)) goto done;
    frame.length = 0;
    if (reuse_lp_string(&frame,"ultracache-source-manifest-v1") &&
        reuse_lp_string(&frame,m->manifest_identity) && reuse_lp_string(&frame,m->source_generation) &&
        reuse_lp_string(&frame,m->rows_digest) && reuse_u64(&frame,m->occurrences))
        valid = delivery_selection_digest(frame.bytes,frame.length,m->identity);
done:
    delivery_reuse_frame_free(frame.bytes,frame.length); return valid;
}
static int source_manifest_read(struct reader *r, struct delivery_source_manifest **output) {
    struct delivery_source_manifest *m = calloc(1,sizeof(*m));
    unsigned seen = 0;
    uint64_t declared = 0;
    if (!m || !take(r,'{')) goto failed;
    for (;;) {
        struct text key, value;
        uint64_t version;
        unsigned bit;
        if (!string(r,&key) || !take(r,':')) goto failed;
        if (equal(key,"version")) bit = 1;
        else if (equal(key,"sourceGeneration")) bit = 2;
        else if (equal(key,"manifestIdentity")) bit = 4;
        else if (equal(key,"rowsDigest")) bit = 8;
        else if (equal(key,"occurrences")) bit = 16;
        else if (equal(key,"fragments")) bit = 32;
        else goto failed;
        if (seen & bit) goto failed;
        seen |= bit;
        if (bit == 1) { if (!number(r,&version) || version != 1) goto failed; }
        else if (bit == 16) { if (!number(r,&declared)) goto failed; }
        else if (bit == 32) { if (!source_manifest_rows(r,m)) goto failed; }
        else {
            if (!string(r,&value) || !reuse_hex64(value)) goto failed;
            memcpy(bit == 2 ? m->source_generation : bit == 4 ? m->manifest_identity : m->rows_digest,value.data,64);
        }
        if (take(r,'}')) break;
        if (!take(r,',')) goto failed;
    }
    if (seen != 63 || declared != m->occurrences || !source_manifest_identity(m)) goto failed;
    *output = m; return 1;
failed:
    delivery_source_manifest_free(m); return 0;
}
int delivery_source_manifest_parse(const char *json, size_t length, struct delivery_source_manifest **output) {
    struct reader r;
    int valid;
    if (!output) return 0;
    *output = NULL;
    if (!reuse_reader(json,length,&r)) return 0;
    valid = source_manifest_read(&r,output);
    whitespace(&r); valid = valid && r.offset == r.length;
    free(r.buffer);
    if (!valid) { delivery_source_manifest_free(*output); *output = NULL; }
    return valid;
}
int delivery_source_manifest_matches(const struct delivery_source_manifest *m,
    const char *generation, const char *locator, uint64_t occurrences) {
    char manifest[65];
    return m && generation && locator && !strcmp(generation,m->source_generation) && occurrences == m->occurrences &&
        delivery_selection_digest((const unsigned char *)locator,strlen(locator),manifest) && !strcmp(manifest,m->manifest_identity);
}
struct delivery_source_manifest *delivery_source_manifest_clone(const struct delivery_source_manifest *m) {
    struct delivery_source_manifest *cloned;
    struct delivery_source_descriptor **tail;
    const struct delivery_source_descriptor *row;
    if (!m || !(cloned = calloc(1,sizeof(*cloned)))) return NULL;
    *cloned = *m; cloned->fragments = NULL; tail = &cloned->fragments;
    for (row = m->fragments; row; row = row->next) {
        struct delivery_source_descriptor *next = calloc(1,sizeof(*next));
        if (!next) goto failed;
        *next = *row; next->next = NULL; next->url = next->provider = NULL; *tail = next; tail = &next->next;
        if (!(next->url = copy((struct text){row->url,strlen(row->url)})) ||
            !(next->provider = copy((struct text){row->provider,strlen(row->provider)}))) goto failed;
    }
    return cloned;
failed:
    delivery_source_manifest_free(cloned); return NULL;
}
