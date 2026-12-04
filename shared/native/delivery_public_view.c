/* SPDX-License-Identifier: GPL-3.0-or-later
 * Decode actual stored bytes and translate native run-boundary coordinates.
 * No ESI tag parser, provider invocation, JS interpretation or guessed spans. */
#include "delivery_public_view.h"
#include "delivery_envelope.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <zlib.h>

void delivery_public_view_free(struct delivery_public_view *v) {
    if (!v) return;
    free(v->body); free(v->extents); free(v->events); free(v);
}
static int view_append(struct delivery_public_view *v, size_t *capacity,
    const unsigned char *bytes, size_t n) {
    size_t next;
    unsigned char *grown;
    if (n > SIZE_MAX-v->length) return 0;
    if (n > *capacity-v->length) {
        next = *capacity ? *capacity : 16384;
        while (next < v->length+n) {
            if (next > SIZE_MAX/2) { next = v->length+n; break; }
            next *= 2;
        }
        grown = realloc(v->body,next);
        if (!grown) return 0;
        v->body = grown; *capacity = next;
    }
    if (n) memcpy(v->body+v->length,bytes,n);
    v->length += n; return 1;
}
static int view_inflate(z_stream *stream, struct delivery_public_view *v,
    size_t *capacity, const unsigned char *bytes, size_t n, unsigned *ended) {
    unsigned char output[16384];
    if (*ended) return !n;
    while (n) {
        uInt chunk = n > UINT_MAX ? UINT_MAX : (uInt)n;
        stream->next_in = (Bytef *)(void *)bytes; stream->avail_in = chunk;
        do {
            int result;
            uInt before = stream->avail_in;
            stream->next_out = output; stream->avail_out = sizeof(output);
            result = inflate(stream,Z_NO_FLUSH);
            if (!view_append(v,capacity,output,sizeof(output)-stream->avail_out)) return 0;
            if (result == Z_STREAM_END) {
                *ended = 1;
                return !stream->avail_in && n == chunk;
            }
            if (result != Z_OK && result != Z_BUF_ERROR) return 0;
            if (before == stream->avail_in && stream->avail_out == sizeof(output)) {
                if (stream->avail_in) return 0;
                break;
            }
        } while (stream->avail_in || !stream->avail_out);
        bytes += chunk; n -= chunk;
    }
    return 1;
}
static int view_length(const unsigned char *vector, size_t length, size_t *at,
    unsigned family, uint64_t *value) {
    unsigned width, i;
    if (*at >= length || (vector[*at]&0xf0) != family) return 0;
    width = vector[(*at)++]&15;
    if ((width != 1 && width != 2 && width != 8) || width > length-*at) return 0;
    *value = 0;
    for (i = 0; i < width; ++i) *value = (*value<<8)|vector[(*at)++];
    return *value != 0;
}
static int view_run_proof(const struct delivery_inventory_source *source,
    const struct delivery_inventory_extent *stored, const struct delivery_public_view *view,
    const struct delivery_view_extent *decoded) {
    size_t at = stored->vector_offset;
    uint64_t n, plain;
    uint32_t expected = 0;
    uLong actual;
    unsigned i;
    if (at == SIZE_MAX || at == source->esi_length) return 1; /* no ESI / verified gzip tail */
    if (!view_length(source->esi,source->esi_length,&at,stored->output ? 0x40 : 0x60,&n) ||
        n != stored->length) return 0;
    if (!stored->output || !source->esi_length || source->esi[0] != 0x21) return 1;
    if (!view_length(source->esi,source->esi_length,&at,0x50,&plain) || plain != decoded->length ||
        source->esi_length-at < 4) return 0;
    for (i = 0; i < 4; ++i) expected = (expected<<8)|source->esi[at+i];
    actual = crc32(0L,Z_NULL,0);
    size_t offset = decoded->offset, remaining = decoded->length;
    while (remaining) {
        uInt chunk = remaining > UINT_MAX ? UINT_MAX : (uInt)remaining;
        actual = crc32(actual,view->body+offset,chunk); offset += chunk; remaining -= chunk;
    }
    return actual == expected;
}
int delivery_inventory_public_view(const struct delivery_public_inventory *p, size_t index,
    struct delivery_public_view **out) {
    const struct delivery_inventory_source *source;
    struct delivery_public_view *v = NULL;
    z_stream stream;
    size_t capacity = 0, cursor = 0, i, j;
    unsigned compressed, initialized = 0, ended = 0;
    int valid = 0;
    if (!out) return 0;
    *out = NULL;
    memset(&stream,0,sizeof(stream));
    if (!p || p->failed || index >= p->count || p->nodes[index].kind != INVENTORY_PUBLIC ||
        !(source = p->nodes[index].source) || !source->encoding) return 0;
    compressed = !strcmp(source->encoding,"gzip");
    if ((!compressed && strcmp(source->encoding,"identity")) ||
        (source->esi_length && (source->esi[0] == 0x21) != !!compressed) ||
        !(v = calloc(1,sizeof(*v)))) goto done;
    memcpy(v->generation,source->generation,65);
    if (compressed) {
        if (inflateInit2(&stream,15+16) != Z_OK) goto done;
        initialized = 1;
    }
    if (source->extent_count > SIZE_MAX/sizeof(*v->extents) ||
        (source->extent_count && !(v->extents = calloc(source->extent_count,sizeof(*v->extents))))) goto done;
    v->extent_count = source->extent_count;
    for (i = 0; i < source->extent_count; ++i) {
        const struct delivery_inventory_extent *stored = &source->extents[i];
        struct delivery_view_extent *decoded = &v->extents[i];
        if (stored->offset != cursor || stored->length > source->body_length-cursor) goto done;
        decoded->offset = v->length; decoded->vector_offset = stored->vector_offset;
        decoded->output = stored->output;
        if (compressed) {
            if (!view_inflate(&stream,v,&capacity,source->body+cursor,stored->length,&ended)) goto done;
        } else if (!view_append(v,&capacity,source->body+cursor,stored->length)) goto done;
        cursor += stored->length; decoded->length = v->length-decoded->offset;
        if (!view_run_proof(source,stored,v,decoded) ||
            !delivery_selection_digest(v->body ? v->body+decoded->offset : NULL,decoded->length,decoded->sha256)) goto done;
    }
    if (cursor != source->body_length || (compressed && !ended) ||
        !delivery_selection_digest(v->body,v->length,v->body_sha256)) goto done;
    for (i = 1; i < p->count; ++i) if (p->nodes[i].parent == index) {
        const struct delivery_inventory_occurrence *o = &p->nodes[i];
        struct delivery_view_event *grown;
        size_t offset = SIZE_MAX;
        /* Native include events occur at run boundaries; never interpolate
         * a byte offset inside a compressed block or split a skipped run. */
        for (j = 0; j < source->extent_count; ++j) {
            const struct delivery_inventory_extent *s = &source->extents[j];
            const struct delivery_view_extent *d = &v->extents[j];
            if (o->stored_offset == s->offset) { offset = d->offset; break; }
            if (o->stored_offset == s->offset+s->length) offset = d->offset+d->length;
        }
        if (!o->stored_offset && offset == SIZE_MAX) offset = 0;
        if (offset == SIZE_MAX || v->event_count >= SIZE_MAX/sizeof(*grown) ||
            !(grown = realloc(v->events,(v->event_count+1)*sizeof(*grown)))) goto done;
        v->events = grown;
        grown[v->event_count++] = (struct delivery_view_event){i,offset,o->ordinal,o->vector_offset};
    }
    *out = v; v = NULL; valid = 1;
done:
    if (initialized) inflateEnd(&stream);
    delivery_public_view_free(v); return valid;
}
