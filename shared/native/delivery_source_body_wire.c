/* SPDX-License-Identifier: GPL-3.0-or-later
 * Portable declarations only. No body, cookie, native source or admission grant.
 * Included after the strict original reuse codecs.
 */
#include "delivery_source_body_wire.h"
int delivery_source_body_representation(const char *javascript_policy, const char *public_context,
    const char *native_representation, char result[65]) {
    struct reuse_frame frame = {NULL,0,0};
    int ok = 0;
    if (!mutation_hex(javascript_policy,64) || !mutation_hex(public_context,64) ||
        !mutation_hex(native_representation,64) || !result) return 0;
    if (reuse_lp_string(&frame,"ultracache-source-body-admission-v1") &&
        reuse_lp_string(&frame,DELIVERY_SOURCE_BODY_FORMAT) && reuse_lp_string(&frame,javascript_policy) &&
        reuse_lp_string(&frame,public_context) && reuse_lp_string(&frame,native_representation))
        ok = delivery_selection_digest(frame.bytes,frame.length,result);
    delivery_reuse_frame_free(frame.bytes,frame.length); return ok;
}
int delivery_source_body_context_equal(const struct delivery_source_body_context *a,
    const struct delivery_source_body_context *b) {
    return a && b && !strcmp(a->javascript_policy,b->javascript_policy) &&
        !strcmp(a->public_context,b->public_context) && !strcmp(a->publication,b->publication) &&
        !strcmp(a->representation,b->representation);
}
static int source_body_context_read(struct reader *r, struct delivery_source_body_context *c) {
    unsigned seen = 0;
    if (!take(r,'{')) return 0;
    for (;;) {
        struct text key, value;
        unsigned bit;
        char *to = NULL;
        if (!string(r,&key) || !take(r,':')) return 0;
        if (equal(key,"version")) bit = 1;
        else if (equal(key,"role")) bit = 2;
        else if (equal(key,"scriptSourceFormat")) bit = 4;
        else if (equal(key,"javascriptPolicy")) { bit = 8; to = c->javascript_policy; }
        else if (equal(key,"publicSourceContext")) { bit = 16; to = c->public_context; }
        else if (equal(key,"publicationDigest")) { bit = 32; to = c->publication; }
        else if (equal(key,"representation")) { bit = 64; to = c->representation; }
        else return 0;
        if (seen & bit) return 0;
        seen |= bit;
        if (bit == 1) { uint64_t version; if (!number(r,&version) || version != 1) return 0; }
        else {
            if (!string(r,&value)) return 0;
            if (to) { if (!reuse_hex64(value)) return 0; memcpy(to,value.data,64); }
            else if (!equal(value,bit == 2 ? DELIVERY_SOURCE_BODY_ROLE : DELIVERY_SOURCE_BODY_FORMAT)) return 0;
        }
        if (take(r,'}')) break;
        if (!take(r,',')) return 0;
    }
    return seen == 127;
}
void delivery_source_body_candidate_free(struct delivery_source_body_candidate *p) {
    if (!p) return;
    delivery_reuse_candidate_free(p->candidate); free(p);
}
int delivery_source_body_candidate_parse(const char *body, size_t length,
    struct delivery_source_body_candidate **out) {
    struct reader r;
    struct delivery_source_body_candidate *p;
    unsigned seen = 0;
    int ok = 0;
    if (!out) return 0;
    *out = NULL;
    if (!reuse_reader(body,length,&r)) return 0;
    p = calloc(1,sizeof(*p));
    if (!p || !take(&r,'{')) goto done;
    for (;;) {
        struct text key;
        unsigned bit;
        if (!string(&r,&key) || !take(&r,':')) goto done;
        if (equal(key,"version")) bit = 1;
        else if (equal(key,"context")) bit = 2;
        else if (equal(key,"candidate")) bit = 4;
        else goto done;
        if (seen & bit) goto done;
        seen |= bit;
        if (bit == 1) { uint64_t version; if (!number(&r,&version) || version != 1) goto done; }
        else if (bit == 2) { if (!source_body_context_read(&r,&p->context)) goto done; }
        else {
            size_t start;
            whitespace(&r); start = r.offset;
            if (!reuse_skip_value(&r) || !reuse_candidate_parse(body+start,r.offset-start,NULL,&p->candidate) ||
                !p->candidate->recipe->occurrences) goto done;
        }
        if (take(&r,'}')) break;
        if (!take(&r,',')) goto done;
    }
    whitespace(&r);
    if (seen != 7 || r.offset != length) goto done;
    *out = p; p = NULL; ok = 1;
done:
    delivery_source_body_candidate_free(p); free(r.buffer); return ok;
}
int delivery_source_body_envelope_split(const char *body, size_t length, char **original,
    size_t *original_length, char **candidate, size_t *candidate_length) {
    return delivery_optional_envelope_split(body,length,original,original_length,candidate,candidate_length,"sourceBodyAdmission");
}
static int source_body_record_read(struct reader *r, const char *body,
    struct delivery_source_body_context *context, struct reuse_frame *record) {
    unsigned seen = 0;
    if (!take(r,'{')) return 0;
    for (;;) {
        struct text key;
        unsigned bit;
        if (!string(r,&key) || !take(r,':')) return 0;
        if (equal(key,"version")) bit = 1;
        else if (equal(key,"context")) bit = 2;
        else if (equal(key,"reuse")) bit = 4;
        else return 0;
        if (seen & bit) return 0;
        seen |= bit;
        if (bit == 1) { uint64_t version; if (!number(r,&version) || version != 1) return 0; }
        else if (bit == 2) { if (!source_body_context_read(r,context)) return 0; }
        else {
            size_t start;
            whitespace(r); start = r->offset;
            if (!reuse_skip_value(r) || !reuse_append(record,",\"reuse\":",9) ||
                !reuse_append(record,body+start,r->offset-start)) return 0;
        }
        if (take(r,'}')) break;
        if (!take(r,',')) return 0;
    }
    return seen == 7;
}
int delivery_source_body_record_parse(const char *body, size_t length,
    struct delivery_source_body_context *context, struct delivery_reuse_record **out) {
    struct reader r;
    struct reuse_frame record = {NULL,0,0};
    unsigned seen = 0;
    int ok = 0;
    if (!out || !context) return 0;
    *out = NULL; memset(context,0,sizeof(*context));
    if (!reuse_reader(body,length,&r)) return 0;
    if (!take(&r,'{') || !reuse_append(&record,"{\"schemaVersion\":1",18)) goto done;
    for (;;) {
        struct text key;
        unsigned bit;
        size_t start;
        whitespace(&r); start = r.offset;
        if (!string(&r,&key) || !take(&r,':')) goto done;
        if (equal(key,"schemaVersion")) bit = 1;
        else if (equal(key,"requestId")) bit = 2;
        else if (equal(key,"originalUrl")) bit = 4;
        else if (equal(key,"sourceBodyAdmission")) bit = 8;
        else goto done;
        if (seen & bit) goto done;
        seen |= bit;
        if (bit == 1) { uint64_t version; if (!number(&r,&version) || version != 1) goto done; }
        else if (bit == 8) { if (!source_body_record_read(&r,body,context,&record)) goto done; }
        else if (!reuse_skip_value(&r) || !reuse_append(&record,",",1) ||
            !reuse_append(&record,body+start,r.offset-start)) goto done;
        if (take(&r,'}')) break;
        if (!take(&r,',')) goto done;
    }
    whitespace(&r);
    if (seen != 15 || r.offset != length || !reuse_append(&record,"}",1)) goto done;
    ok = reuse_record_parse_purpose((const char *)record.bytes,record.length,out,1);
    if (ok && (strcmp((*out)->context[9],context->publication) || strcmp((*out)->context[10],context->representation))) {
        delivery_reuse_record_free(*out); *out = NULL; ok = 0;
    }
done:
    free(r.buffer); delivery_reuse_frame_free(record.bytes,record.length);
    if (!ok) memset(context,0,sizeof(*context));
    return ok;
}
