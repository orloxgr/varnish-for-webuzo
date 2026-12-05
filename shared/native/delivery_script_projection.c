/* SPDX-License-Identifier: GPL-3.0-or-later
 * Portable optional plan grammar/digest, included after the existing reader and
 * length-prefixed framing helpers. No runtime binding or envelope activation.
 */
#include "delivery_script_projection.h"
static void script_spans_free(struct delivery_script_span *s) {
    while (s) { struct delivery_script_span *next = s->next; free(s->unit); free(s->occurrence); free(s); s = next; }
}
void delivery_script_projection_free(struct delivery_script_projection *p) {
    struct delivery_script_derived *d;
    if (!p) return;
    script_spans_free(p->segments);
    while ((d = p->derived)) {
        p->derived = d->next; script_spans_free(d->origin); free(d->unit);
        delivery_reuse_frame_free(d->body,d->length); free(d);
    }
    free(p->entry_mode); free(p->application_scope); free(p);
}
void delivery_script_projection_frame_free(unsigned char *bytes, size_t length) {
    delivery_reuse_frame_free(bytes,length);
}
void delivery_script_projection_envelope_free(char *bytes, size_t length) {
    delivery_reuse_frame_free((unsigned char *)bytes,length);
}
static int script_text(struct reader *r, char **output) {
    struct text value;
    return string(r,&value) && value.length && value.length <= UINT32_MAX &&
        strlen(value.data) == value.length && (*output = copy(value)) != NULL;
}
static int script_digest(struct reader *r, char output[65]) {
    struct text value;
    if (!string(r,&value) || !reuse_hex64(value)) return 0;
    memcpy(output,value.data,64); return 1;
}
static int script_spans_read(struct reader *r, struct delivery_script_span **output, size_t *count) {
    struct delivery_script_span **tail = output;
    if (!take(r,'[')) return 0;
    if (take(r,']')) return 1;
    for (;;) {
        struct delivery_script_span *s = calloc(1,sizeof(*s));
        unsigned seen = 0;
        if (!s || *count == UINT32_MAX) { free(s); return 0; }
        *tail = s; tail = &s->next; ++*count;
        if (!take(r,'{')) return 0;
        for (;;) {
            struct text key, scope;
            unsigned bit;
            if (!string(r,&key) || !take(r,':')) return 0;
            if (equal(key,"unit")) bit = 1;
            else if (equal(key,"occurrence")) bit = 2;
            else if (equal(key,"generation")) bit = 4;
            else if (equal(key,"scope")) bit = 8;
            else if (equal(key,"offset")) bit = 16;
            else if (equal(key,"length")) bit = 32;
            else if (equal(key,"bodySha256")) bit = 64;
            else if (equal(key,"sha256")) bit = 128;
            else return 0;
            if (seen & bit) return 0;
            seen |= bit;
            if (bit == 1) { if (!script_text(r,&s->unit)) return 0; }
            else if (bit == 2) { if (!script_text(r,&s->occurrence)) return 0; }
            else if (bit == 8) {
                if (!string(r,&scope) || (!equal(scope,"public") && !equal(scope,"private"))) return 0;
                s->private_unit = equal(scope,"private");
            } else if (bit == 16 || bit == 32) {
                if (!number(r,bit == 16 ? &s->offset : &s->length)) return 0;
            } else if (!script_digest(r,bit == 4 ? s->generation : bit == 64 ? s->body_sha256 : s->sha256)) return 0;
            if (take(r,'}')) break;
            if (!take(r,',')) return 0;
        }
        if (seen != 255 || !s->length || s->offset > UINT64_MAX-s->length ||
            s->offset > SIZE_MAX || s->length > SIZE_MAX) return 0;
        if (take(r,']')) return 1;
        if (!take(r,',')) return 0;
    }
}
static int script_origin_read(struct reader *r, struct delivery_script_derived *d) {
    unsigned seen = 0;
    if (!take(r,'{')) return 0;
    for (;;) {
        struct text key;
        unsigned bit;
        if (!string(r,&key) || !take(r,':')) return 0;
        if (equal(key,"sha256")) bit = 1;
        else if (equal(key,"spans")) bit = 2;
        else return 0;
        if (seen & bit) return 0;
        seen |= bit;
        if (bit == 1) { if (!script_digest(r,d->origin_sha256)) return 0; }
        else if (!script_spans_read(r,&d->origin,&d->origin_count)) return 0;
        if (take(r,'}')) break;
        if (!take(r,',')) return 0;
    }
    return seen == 3 && d->origin_count;
}
static int script_derived_read(struct reader *r, struct delivery_script_projection *p) {
    struct delivery_script_derived **tail = &p->derived, *previous = NULL;
    if (!take(r,'[')) return 0;
    if (take(r,']')) return 1;
    for (;;) {
        struct delivery_script_derived *d = calloc(1,sizeof(*d));
        uint64_t declared_length = 0;
        unsigned seen = 0;
        char hash[65];
        if (!d || p->derived_count == UINT32_MAX) { free(d); return 0; }
        *tail = d; tail = &d->next; ++p->derived_count;
        if (!take(r,'{')) return 0;
        for (;;) {
            struct text key, value;
            unsigned bit;
            if (!string(r,&key) || !take(r,':')) return 0;
            if (equal(key,"unit")) bit = 1;
            else if (equal(key,"scope")) bit = 2;
            else if (equal(key,"generation")) bit = 4;
            else if (equal(key,"bodySha256")) bit = 8;
            else if (equal(key,"byteLength")) bit = 16;
            else if (equal(key,"bodyBase64")) bit = 32;
            else if (equal(key,"origin")) bit = 64;
            else return 0;
            if (seen & bit) return 0;
            seen |= bit;
            if (bit == 1) { if (!script_text(r,&d->unit)) return 0; }
            else if (bit == 2) { if (!string(r,&value) || !equal(value,"private")) return 0; }
            else if (bit == 4 || bit == 8) { if (!script_digest(r,bit == 4 ? d->generation : d->body_sha256)) return 0; }
            else if (bit == 16) { if (!number(r,&declared_length)) return 0; }
            else if (bit == 32) { if (!string(r,&value) || !base64_body(value,&d->body,&d->length)) return 0; }
            else if (!script_origin_read(r,d)) return 0;
            if (take(r,'}')) break;
            if (!take(r,',')) return 0;
        }
        if (seen != 127 || !d->length || declared_length != d->length ||
            (previous && strcmp(previous->unit,d->unit) >= 0) ||
            !delivery_selection_digest(d->body,d->length,hash) || strcmp(hash,d->body_sha256)) return 0;
        previous = d;
        if (take(r,']')) return 1;
        if (!take(r,',')) return 0;
    }
}
static int script_span_frame(struct reuse_frame *f, const struct delivery_script_span *s) {
    return reuse_lp_string(f,s->unit) && reuse_lp_string(f,s->occurrence) && reuse_lp_string(f,s->generation) &&
        reuse_lp_string(f,s->private_unit ? "private" : "public") && reuse_u64(f,s->offset) &&
        reuse_u64(f,s->length) && reuse_lp_string(f,s->body_sha256) && reuse_lp_string(f,s->sha256);
}
int delivery_script_projection_frame(const struct delivery_script_projection *p, unsigned char **output, size_t *length) {
    struct reuse_frame f = {NULL,0,0};
    const struct delivery_script_span *s;
    const struct delivery_script_derived *d;
    if (!output || !length) return 0;
    *output = NULL; *length = 0;
    if (!p || !reuse_lp_string(&f,"ultracache-script-projection-v1") || !reuse_u32(&f,1) ||
        !reuse_lp_string(&f,p->frame_id) || !reuse_lp_string(&f,p->context) || !reuse_lp_string(&f,p->entry_mode) ||
        !reuse_lp_string(&f,p->javascript_policy) || !reuse_lp_string(&f,p->application_scope) ||
        !reuse_lp_string(&f,p->manifest) || !reuse_lp_string(&f,p->source_sha256) ||
        !reuse_lp_string(&f,p->sha256) || !reuse_u32(&f,p->segment_count)) goto failed;
    for (s = p->segments; s; s = s->next) if (!script_span_frame(&f,s)) goto failed;
    if (!reuse_u32(&f,p->derived_count)) goto failed;
    for (d = p->derived; d; d = d->next) {
        if (!reuse_lp_string(&f,d->unit) || !reuse_lp_string(&f,"private") || !reuse_lp_string(&f,d->generation) ||
            !reuse_lp_string(&f,d->body_sha256) || !reuse_u64(&f,d->length) || !reuse_lp(&f,d->body,d->length) ||
            !reuse_lp_string(&f,d->origin_sha256) || !reuse_u32(&f,d->origin_count)) goto failed;
        for (s = d->origin; s; s = s->next) if (!script_span_frame(&f,s)) goto failed;
    }
    *output = f.bytes; *length = f.length; return 1;
failed:
    delivery_reuse_frame_free(f.bytes,f.length); return 0;
}
/* Internal derived references must be whole private bodies. Actual native
 * source reference collisions/ranges/full output hashes need the live owner. */
static int script_derived_references(const struct delivery_script_projection *p) {
    const struct delivery_script_derived *d, *other;
    const struct delivery_script_span *s;
    for (d = p->derived; d; d = d->next) {
        unsigned used = 0;
        for (s = p->segments; s; s = s->next) {
            if (strcmp(s->unit,d->unit)) {
                if (!strcmp(s->occurrence,d->unit)) return 0;
                continue;
            }
            if (strcmp(s->occurrence,d->unit) || !s->private_unit || s->offset || s->length != d->length ||
                strcmp(s->generation,d->generation) || strcmp(s->body_sha256,d->body_sha256) || strcmp(s->sha256,d->body_sha256)) return 0;
            used = 1;
        }
        if (!used) return 0;
        for (s = d->origin; s; s = s->next)
            for (other = p->derived; other; other = other->next)
                if (!strcmp(s->unit,other->unit) || !strcmp(s->occurrence,other->unit)) return 0;
    }
    return 1;
}
int delivery_script_projection_parse(const char *json, size_t length, struct delivery_script_projection **output) {
    struct delivery_script_projection *p;
    struct reader r;
    unsigned seen = 0;
    unsigned char *frame = NULL;
    size_t frame_length = 0;
    char digest[65];
    if (!output) return 0;
    *output = NULL;
    if (!reuse_reader(json,length,&r)) return 0;
    p = calloc(1,sizeof(*p));
    if (!p || !take(&r,'{')) goto failed;
    for (;;) {
        struct text key;
        unsigned bit;
        uint64_t version;
        if (!string(&r,&key) || !take(&r,':')) goto failed;
        if (equal(key,"version")) bit = 1;
        else if (equal(key,"frameId")) bit = 2;
        else if (equal(key,"publicSourceContext")) bit = 4;
        else if (equal(key,"entryMode")) bit = 8;
        else if (equal(key,"javascriptPolicy")) bit = 16;
        else if (equal(key,"applicationScope")) bit = 32;
        else if (equal(key,"manifestIdentity")) bit = 64;
        else if (equal(key,"sourceSha256")) bit = 128;
        else if (equal(key,"sha256")) bit = 256;
        else if (equal(key,"segments")) bit = 512;
        else if (equal(key,"derivedUnits")) bit = 1024;
        else if (equal(key,"planDigest")) bit = 2048;
        else goto failed;
        if (seen & bit) goto failed;
        seen |= bit;
        if (bit == 1) { if (!number(&r,&version) || version != 1) goto failed; }
        else if (bit == 8) {
            if (!script_text(&r,&p->entry_mode) || strcmp(p->entry_mode,"initial-document")) goto failed;
        } else if (bit == 32) {
            if (!script_text(&r,&p->application_scope) || !delivery_selection_scope_valid(p->application_scope)) goto failed;
        } else if (bit == 512) { if (!script_spans_read(&r,&p->segments,&p->segment_count)) goto failed; }
        else if (bit == 1024) { if (!script_derived_read(&r,p)) goto failed; }
        else if (!script_digest(&r,bit == 2 ? p->frame_id : bit == 4 ? p->context : bit == 16 ? p->javascript_policy :
            bit == 64 ? p->manifest : bit == 128 ? p->source_sha256 : bit == 256 ? p->sha256 : p->digest)) goto failed;
        if (take(&r,'}')) break;
        if (!take(&r,',')) goto failed;
    }
    whitespace(&r);
    if (seen != 4095 || r.offset != r.length || !script_derived_references(p) ||
        !delivery_script_projection_frame(p,&frame,&frame_length) ||
        !delivery_selection_digest(frame,frame_length,digest) || strcmp(digest,p->digest)) goto failed;
    delivery_reuse_frame_free(frame,frame_length); delivery_reuse_frame_free((unsigned char *)r.buffer,r.length);
    *output = p; return 1;
failed:
    delivery_reuse_frame_free(frame,frame_length); delivery_reuse_frame_free((unsigned char *)r.buffer,r.length);
    delivery_script_projection_free(p); return 0;
}
int delivery_script_projection_envelope_split(const char *body, size_t length,
    char **original, size_t *original_length, struct delivery_script_projection **projection, unsigned *present,
    unsigned *complete_source) {
    struct reader r;
    struct reuse_frame wire = {NULL,0,0};
    size_t fields = 0, start = 0, plan_length = 0;
    unsigned plans = 0, sources = 0;
    int valid = 0;
    if (!original || !original_length || !projection || !present || !complete_source) return 0;
    *original = NULL; *original_length = 0; *projection = NULL; *present = 0;
    *complete_source = 0;
    if (!body || !length || !reuse_reader(body,length,&r)) return 0;
    if (!take(&r,'{') || !reuse_append(&wire,"{",1)) goto done;
    if (!take(&r,'}')) for (;;) {
        struct text key;
        size_t member, value;
        whitespace(&r); member = r.offset;
        if (!string(&r,&key) || !take(&r,':')) goto done;
        /* string() owns its mutable scan buffer; never hand that decoded JSON
         * to the independent parser or to the original envelope owner. */
        int is_plan = equal(key,"scriptProjection"), is_source = equal(key,"scriptSourceFormat");
        whitespace(&r); value = r.offset;
        if (is_source) {
            struct text format;
            if (++sources != 1 || !string(&r,&format) || !equal(format,"complete-private-script-source-v1")) goto done;
        } else if (!reuse_skip_value(&r)) goto done;
        if (is_plan) {
            if (++plans != 1) goto done;
            start = value; plan_length = r.offset-value;
        } else if (!is_source) {
            if ((fields && !reuse_append(&wire,",",1)) || !reuse_append(&wire,body+member,r.offset-member)) goto done;
            ++fields;
        }
        if (take(&r,'}')) break;
        if (!take(&r,',')) goto done;
    }
    whitespace(&r);
    if (r.offset != length || !reuse_append(&wire,"}",1)) goto done;
    if (plans || sources) {
        /* Optional semantic/parser/allocation refusal does not invalidate the
         * independently valid original envelope. Its owner still validates it. */
        if (plans) (void)delivery_script_projection_parse(body+start,plan_length,projection);
        *original_length = wire.length;
        if (!reuse_append(&wire,"",1)) goto done;
        *original = (char *)wire.bytes; wire.bytes = NULL; wire.length = 0;
        *present = plans;
        *complete_source = sources;
    }
    valid = 1;
done:
    delivery_reuse_frame_free(wire.bytes,wire.length);
    delivery_reuse_frame_free((unsigned char *)r.buffer,r.length);
    if (!valid) {
        delivery_script_projection_envelope_free(*original,*original_length); *original = NULL; *original_length = 0;
        delivery_script_projection_free(*projection); *projection = NULL; *present = 0;
        *complete_source = 0;
    }
    return valid;
}
