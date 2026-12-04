/* SPDX-License-Identifier: GPL-3.0-or-later
 * Portable byte-view controls; synthetic object/ESI metadata, no native lookup. */
#include "delivery_public_view.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "selection_digest.c"
static unsigned releases;
static void release(void *context, void *pin) { (void)context; ++releases; free(pin); }
static void *copy(const void *p, size_t n) {
    void *result = malloc(n ? n : 1); assert(result);
    if (n) memcpy(result,p,n);
    return result;
}
static struct delivery_inventory_source *source(const void *body, size_t length,
    const void *esi, size_t esi_length, const char *encoding) {
    struct delivery_inventory_source *s = calloc(1,sizeof(*s)); assert(s);
    s->pin = malloc(1); assert(s->pin); s->release = release;
    s->body = copy(body,length); s->body_length = length;
    s->esi = copy(esi,esi_length); s->esi_length = esi_length;
    s->encoding = copy(encoding,strlen(encoding)+1); s->deadline = 100;
    s->selected_host = copy("example.test",13); s->selected_url = copy("/",2);
    memset(s->generation,'a',64); memset(s->representation,'b',64); memset(s->authority,'c',64);
    return s;
}
static struct delivery_public_inventory *inventory(void) {
    struct delivery_public_inventory *p = delivery_inventory_new("synthetic-site","example.test","/",
        "initial-parser","synthetic-policy"); assert(p); return p;
}
static void identity(void) {
    const char body[] = "A<esi:include src='/n'/>B";
    const unsigned char vector[] = {0x41,1,0x69,0,'/','n',0,0x61,sizeof(body)-3,0x41,1};
    struct delivery_public_inventory *p = inventory(); struct delivery_public_view *v = NULL;
    char expected[65];
    assert(delivery_inventory_attach(p,0,source(body,sizeof(body)-1,vector,sizeof(vector),"identity")));
    assert(delivery_inventory_public_view(p,0,&v));
    assert(v->length == sizeof(body)-1 && !memcmp(v->body,body,v->length));
    assert(v->event_count == 1 && v->events[0].offset == 1 && v->events[0].order == 0);
    assert(v->extent_count == 3 && !v->extents[1].output && v->extents[1].length == sizeof(body)-3);
    assert(delivery_selection_digest((const unsigned char *)body+1,sizeof(body)-3,expected));
    assert(!strcmp(expected,v->extents[1].sha256));
    assert(!strcmp(v->generation,p->nodes[0].source->generation));
    delivery_public_view_free(v); delivery_inventory_free(p);
}
static void gzip_controls(void) {
    const char body[] = "<script>window.synthetic=1;</script>";
    unsigned char compressed[256]; z_stream stream;
    struct delivery_public_inventory *p = inventory(); struct delivery_public_view *v = NULL;
    memset(&stream,0,sizeof(stream));
    assert(deflateInit2(&stream,6,Z_DEFLATED,15+16,8,Z_DEFAULT_STRATEGY) == Z_OK);
    stream.next_in = (Bytef *)(void *)body; stream.avail_in = sizeof(body)-1;
    stream.next_out = compressed; stream.avail_out = sizeof(compressed);
    assert(deflate(&stream,Z_FINISH) == Z_STREAM_END); size_t length = stream.total_out;
    assert(deflateEnd(&stream) == Z_OK);
    assert(delivery_inventory_attach(p,0,source(compressed,length,NULL,0,"gzip")));
    assert(delivery_inventory_public_view(p,0,&v));
    assert(v->length == sizeof(body)-1 && !memcmp(v->body,body,v->length));
    delivery_public_view_free(v); v = NULL;
    struct delivery_inventory_source *s = p->nodes[0].source;
    s->body[length-8] ^= 64;
    assert(!delivery_inventory_public_view(p,0,&v) && !v);
    s->body[length-8] ^= 64;
    --s->body_length; --s->extents[0].length;
    assert(!delivery_inventory_public_view(p,0,&v) && !v);
    delivery_inventory_free(p);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1],"identity")) identity();
    else { assert(!strcmp(argv[1],"gzip")); gzip_controls(); }
    assert(releases == 1); puts("PASS: portable decoded view only"); return 0;
}
