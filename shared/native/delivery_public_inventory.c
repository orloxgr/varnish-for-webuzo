/* SPDX-License-Identifier: GPL-3.0-or-later
 * Request-owned public acquisition/occurrence inventory. No HTTP, source
 * renderer, persistent registry, private lookup or JavaScript interpretation. */
#include "delivery_public_inventory.h"
#include "delivery_envelope.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

static char *inventory_string(const char *s) {
    size_t n;
    char *copy;
    if (!s || (n = strlen(s)) == SIZE_MAX || !(copy = malloc(n+1))) return NULL;
    memcpy(copy,s,n+1); return copy;
}
static int inventory_digest(const char *s) {
    size_t i;
    for (i = 0; i < 64; ++i) if (!s[i] || !strchr("0123456789abcdef",s[i])) return 0;
    return !s[64];
}
static int inventory_url(const char *url) {
    const unsigned char *p = (const unsigned char *)url;
    if (!p || p[0] != '/' || p[1] == '/') return 0;
    for (; *p; ++p) if (*p <= 32 || *p == 127 || *p == '\\' || *p == '#') return 0;
    return 1;
}
void delivery_inventory_source_free(struct delivery_inventory_source *s) {
    if (!s) return;
    if (s->pin && s->release) s->release(s->release_context,s->pin);
    free(s->body); free(s->esi); free(s->encoding); free(s->selected_host); free(s->selected_url); free(s->extents); free(s);
}
void delivery_inventory_free(struct delivery_public_inventory *p) {
    size_t i;
    if (!p) return;
    for (i = 0; i < p->count; ++i) {
        free(p->nodes[i].host); free(p->nodes[i].url); free(p->nodes[i].boundary);
        delivery_inventory_source_free(p->nodes[i].source);
    }
    free(p->nodes); free(p->site); free(p->entry_mode); free(p->javascript_policy); free(p);
}
static int inventory_node(struct delivery_public_inventory *p, size_t parent, size_t ordinal,
    size_t vector_offset, size_t stored_offset, unsigned opcode, const char *host, const char *url) {
    struct delivery_inventory_occurrence node, *grown;
    memset(&node,0,sizeof(node));
    if (!host || !*host || !inventory_url(url) ||
        p->count >= SIZE_MAX/sizeof(*grown)) return 0;
    node.parent = parent; node.ordinal = ordinal; node.vector_offset = vector_offset;
    node.stored_offset = stored_offset; node.opcode = opcode;
    node.host = inventory_string(host); node.url = inventory_string(url);
    if (!node.host || !node.url || !(grown = realloc(p->nodes,(p->count+1)*sizeof(*grown)))) {
        free(node.host); free(node.url); return 0;
    }
    p->nodes = grown; p->nodes[p->count++] = node; return 1;
}
struct delivery_public_inventory *delivery_inventory_new(const char *site, const char *host,
    const char *url, const char *entry_mode, const char *javascript_policy) {
    struct delivery_public_inventory *p = calloc(1,sizeof(*p));
    if (!p) return NULL;
    p->site = inventory_string(site); p->entry_mode = inventory_string(entry_mode);
    p->javascript_policy = inventory_string(javascript_policy);
    if (!p->site || !*p->site || !p->entry_mode || !*p->entry_mode ||
        !p->javascript_policy || !*p->javascript_policy ||
        !inventory_node(p,SIZE_MAX,0,0,0,0,host,url)) {
        delivery_inventory_free(p); return NULL;
    }
    return p;
}

/* Bounds-checked decoder for the pinned engine's native ESI vector. The stored
 * offset is NOT an HTML span: gzip vector offsets address compressed storage.
 * Keep both coordinate systems explicit; no projection uses this vector. */
static int inventory_length(const unsigned char *v, size_t n, size_t *at, unsigned family, uint64_t *value) {
    unsigned width, i;
    if (*at >= n || (v[*at]&0xf0) != family) return 0;
    width = v[(*at)++]&15;
    if ((width != 1 && width != 2 && width != 8) || width > n-*at) return 0;
    *value = 0;
    for (i = 0; i < width; ++i) *value = (*value<<8)|v[(*at)++];
    return *value != 0;
}
static int inventory_extent(struct delivery_inventory_source *s, size_t cursor,
    size_t length, size_t vector_offset, unsigned output) {
    struct delivery_inventory_extent *grown;
    if (s->extent_count >= SIZE_MAX/sizeof(*grown) ||
        !(grown = realloc(s->extents,(s->extent_count+1)*sizeof(*grown)))) return 0;
    s->extents = grown;
    grown[s->extent_count++] = (struct delivery_inventory_extent){cursor,length,vector_offset,output};
    return 1;
}
static int inventory_children(struct delivery_public_inventory *p, size_t parent,
    struct delivery_inventory_source *s) {
    size_t at = 0, cursor = 0, ordinal = 0;
    int gzip = s->esi_length && s->esi[0] == 0x21;
    if (gzip) ++at;
    while (at < s->esi_length) {
        unsigned op = s->esi[at];
        size_t vector_offset = at;
        if (op == 0x49 || op == 0x69) {
            const unsigned char *host, *url, *end;
            ++at; host = s->esi+at;
            end = memchr(host,0,s->esi_length-at); if (!end) return 0;
            at = (size_t)(end-s->esi)+1; url = s->esi+at;
            end = memchr(url,0,s->esi_length-at); if (!end) return 0;
            at = (size_t)(end-s->esi)+1;
            /* Native vector host is either empty or the literal Host: field. */
            const char *authority = (const char *)host;
            if (*authority) {
                if (strncmp(authority,"Host: ",6)) return 0;
                authority += 6;
            } else authority = p->nodes[parent].host;
            if (!inventory_node(p,parent,ordinal++,vector_offset,cursor,op,authority,(const char *)url)) return 0;
        } else {
            uint64_t length, plain;
            unsigned family = op&0xf0;
            if ((family != 0x40 && family != 0x60) ||
                !inventory_length(s->esi,s->esi_length,&at,family,&length) ||
                length > s->body_length-cursor) return 0;
            if (!inventory_extent(s,cursor,(size_t)length,vector_offset,family == 0x40)) return 0;
            cursor += (size_t)length;
            if (gzip && family == 0x40) {
                if (!inventory_length(s->esi,s->esi_length,&at,0x50,&plain) ||
                    s->esi_length-at < 4) return 0;
                at += 4; /* original native CRC, kept in immutable vector */
            }
        }
    }
    if (!gzip) return cursor == s->body_length;
    /* VEP_Finish excludes the final deflate padding/block and CRC/ISIZE from
     * the vector. The actual engine's gzip bit metadata closes that tail, not
     * an arbitrary allowed suffix or an approximate maximum byte count. */
    if (s->body_length < 18 || s->body_length > UINT64_MAX/8 ||
        !s->gzip_start || (s->gzip_start&7) || s->gzip_start > s->gzip_last ||
        s->gzip_last < (uint64_t)cursor*8 || s->gzip_last >= s->gzip_stop ||
        s->gzip_stop > (uint64_t)(s->body_length-8)*8 ||
        (s->gzip_stop+7)/8 != s->body_length-8) return 0;
    return inventory_extent(s,cursor,s->body_length-cursor,s->esi_length,0);
}
int delivery_inventory_attach(struct delivery_public_inventory *p, size_t index,
    struct delivery_inventory_source *s) {
    if (!p || p->failed || index >= p->count || p->nodes[index].kind != INVENTORY_UNRESOLVED || !s ||
        !s->pin || !s->release || (!s->body && s->body_length) || (!s->esi && s->esi_length) ||
        !s->encoding || !s->selected_host || !*s->selected_host || !inventory_url(s->selected_url) ||
        !inventory_digest(s->generation) || !inventory_digest(s->representation) ||
        !inventory_digest(s->authority) || !isfinite(s->deadline)) goto failed;
    p->nodes[index].source = s;
    if ((s->esi_length && !inventory_children(p,index,s)) ||
        (!s->esi_length && s->body_length && !inventory_extent(s,0,s->body_length,SIZE_MAX,1))) {
        p->failed = 1; return 0; /* partial acquisition is owned until finalization */
    }
    p->nodes[index].kind = INVENTORY_PUBLIC; return 1;
failed:
    delivery_inventory_source_free(s);
    if (p) p->failed = 1;
    return 0;
}
int delivery_inventory_boundary(struct delivery_public_inventory *p, size_t index, const char *reference) {
    char *copy;
    if (!p || p->failed || !index || index >= p->count ||
        p->nodes[index].kind != INVENTORY_UNRESOLVED || !reference || !*reference ||
        !(copy = inventory_string(reference))) return 0;
    p->nodes[index].boundary = copy; p->nodes[index].kind = INVENTORY_PRIVATE_BOUNDARY;
    return 1;
}

struct inventory_frame { unsigned char *bytes; size_t length; };
static int inventory_field(struct inventory_frame *f, const void *value, size_t n) {
    unsigned i;
    unsigned char *grown;
    if (f->length > SIZE_MAX-8 || n > SIZE_MAX-8-f->length ||
        !(grown = realloc(f->bytes,f->length+8+n))) return 0;
    f->bytes = grown;
    for (i = 0; i < 8; ++i) grown[f->length+i] = (unsigned char)((uint64_t)n>>(56-8*i));
    if (n) memcpy(grown+f->length+8,value,n);
    f->length += 8+n; return 1;
}
static int inventory_number(struct inventory_frame *f, uint64_t n) {
    unsigned char bytes[8]; unsigned i;
    for (i = 0; i < 8; ++i) bytes[i] = (unsigned char)((uint64_t)n>>(56-8*i));
    return inventory_field(f,bytes,8);
}
static int inventory_text(struct inventory_frame *f, const char *text) {
    return text && inventory_field(f,text,strlen(text));
}
int delivery_inventory_context(const struct delivery_public_inventory *p, double now,
    delivery_inventory_current_f *current, void *context, char digest[65]) {
    struct inventory_frame f;
    size_t i, j, count = 1, *order = NULL, *rank = NULL;
    int valid = 0;
    memset(&f,0,sizeof(f));
    if (digest) digest[0] = 0;
    if (!p || !digest || p->failed || !current || !isfinite(now) || !p->count ||
        !inventory_text(&f,"ultracache-public-inventory-internal-v1") ||
        !inventory_text(&f,p->site) || !inventory_text(&f,p->entry_mode) ||
        !inventory_text(&f,p->javascript_policy) || !inventory_number(&f,p->count) ||
        p->count > SIZE_MAX/sizeof(*order) || !(order = malloc(p->count*sizeof(*order))) ||
        !(rank = malloc(p->count*sizeof(*rank)))) goto done;
    /* Canonical breadth-first occurrence numbering is independent of the order
     * in which public children finished acquisition (serial or parallel). */
    order[0] = 0; rank[0] = 0;
    for (i = 0; i < count; ++i)
        for (j = 1; j < p->count; ++j) if (p->nodes[j].parent == order[i]) {
            if (count >= p->count) goto done;
            rank[j] = count; order[count++] = j;
        }
    if (count != p->count) goto done;
    for (i = 0; i < p->count; ++i) {
        const struct delivery_inventory_occurrence *o = &p->nodes[order[i]];
        const struct delivery_inventory_source *s = o->source;
        char body[65], esi[65];
        if (o->kind == INVENTORY_UNRESOLVED || !current(context,o) ||
            !inventory_number(&f,o->parent == SIZE_MAX ? UINT64_MAX : rank[o->parent]) ||
            !inventory_number(&f,o->ordinal) || !inventory_number(&f,o->vector_offset) ||
            !inventory_number(&f,o->stored_offset) || !inventory_number(&f,o->opcode) ||
            !inventory_number(&f,o->kind) || !inventory_text(&f,o->host) || !inventory_text(&f,o->url)) goto done;
        if (o->kind == INVENTORY_PRIVATE_BOUNDARY) {
            if (s || !inventory_text(&f,o->boundary)) goto done;
            continue;
        }
        if (!s || s->deadline <= now ||
            !delivery_selection_digest(s->body,s->body_length,body) ||
            !delivery_selection_digest(s->esi,s->esi_length,esi) ||
            !inventory_text(&f,s->generation) || !inventory_text(&f,s->representation) ||
            !inventory_text(&f,s->authority) || !inventory_text(&f,s->encoding) ||
            !inventory_number(&f,s->request_local) ||
            !inventory_text(&f,s->selected_host) || !inventory_text(&f,s->selected_url) ||
            !inventory_text(&f,body) || !inventory_text(&f,esi) ||
            !inventory_number(&f,s->gzip_start) || !inventory_number(&f,s->gzip_last) ||
            !inventory_number(&f,s->gzip_stop)) goto done;
    }
    /* A caller checks current native pins/authority again after materialization.
     * The deadline never becomes an identity or a sliding freshness grant. */
    for (i = 0; i < p->count; ++i) if (!current(context,&p->nodes[i])) goto done;
    valid = delivery_selection_digest(f.bytes,f.length,digest);
done:
    free(order); free(rank); free(f.bytes); return valid;
}
