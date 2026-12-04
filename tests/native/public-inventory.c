/* SPDX-License-Identifier: GPL-3.0-or-later
 * Portable acquisition-state tests. Synthetic vector/object handles are NOT
 * actual Varnish hash/Vary, HTTP, WordPress or execution-projection proof. */
#include "delivery_public_inventory.h"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "selection_digest.c" /* actual portable SHA implementation */

static unsigned allocated, released, checks, refuse_after;
static void release_pin(void *context, void *pin) {
    (void)context; ++released; free(pin);
}
static int current(void *context, const struct delivery_inventory_occurrence *o) {
    (void)context; (void)o; ++checks;
    return !refuse_after || checks < refuse_after;
}
static void *copy(const void *p, size_t n) {
    void *value = malloc(n ? n : 1); assert(value);
    if (n) memcpy(value,p,n);
    return value;
}
static struct delivery_inventory_source *source(const char *body, const unsigned char *esi,
    size_t n, unsigned generation) {
    struct delivery_inventory_source *s = calloc(1,sizeof(*s)); assert(s);
    s->pin = malloc(1); assert(s->pin); ++allocated;
    s->release = release_pin; s->body_length = strlen(body); s->body = copy(body,s->body_length);
    s->esi = copy(esi,n); s->esi_length = n;
    s->encoding = copy("identity",9); s->deadline = 100;
    s->selected_host = copy("example.test",13); s->selected_url = copy("/",2);
    memset(s->generation,'a'+generation,64); memset(s->representation,'b',64); memset(s->authority,'c',64);
    return s;
}
static struct delivery_public_inventory *inventory(void) {
    struct delivery_public_inventory *p = delivery_inventory_new("synthetic-site","example.test","/",
        "initial-parser","synthetic-policy"); assert(p); return p;
}
static const unsigned char root_vector[] = {
    0x41,1,0x69,0,'/','s','h','a','r','e','d',0,
    0x41,1,0x69,0,'/','s','h','a','r','e','d',0,
    0x41,1,0x49,0,'/','n','o','n','c','e',0
};
static const unsigned char nested_vector[] = {0x69,0,'/','l','e','a','f',0,0x41,1};
static const char boundary[] = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

static struct delivery_public_inventory *tree(int reverse, unsigned generation) {
    struct delivery_public_inventory *p = inventory(); char digest[65];
    assert(delivery_inventory_attach(p,0,source("ABC",root_vector,sizeof(root_vector),0)));
    assert(p->count == 4 && p->nodes[1].stored_offset == 1 && p->nodes[2].stored_offset == 2);
    assert(!delivery_inventory_context(p,1,current,NULL,digest) && !*digest);
    assert(delivery_inventory_boundary(p,3,boundary));
    assert(delivery_inventory_attach(p,reverse ? 2 : 1,source("D",nested_vector,sizeof(nested_vector),0)));
    assert(delivery_inventory_attach(p,reverse ? 1 : 2,source("D",nested_vector,sizeof(nested_vector),0)));
    assert(p->count == 6 && p->nodes[1].ordinal == 0 && p->nodes[2].ordinal == 1);
    assert(p->nodes[4].parent == (reverse ? 2u : 1u) && p->nodes[5].parent == (reverse ? 1u : 2u));
    assert(delivery_inventory_attach(p,4,source("L",NULL,0,generation)));
    assert(delivery_inventory_attach(p,5,source("L",NULL,0,generation)));
    assert(p->nodes[3].kind == INVENTORY_PRIVATE_BOUNDARY && !p->nodes[3].source);
    return p;
}
static void tree_case(void) {
    char first[65], second[65], changed[65];
    struct delivery_public_inventory *a = tree(0,0), *b = tree(1,0), *c = tree(0,1);
    assert(delivery_inventory_context(a,1,current,NULL,first));
    assert(delivery_inventory_context(b,1,current,NULL,second));
    assert(!strcmp(first,second)); /* completion order is not a cache identity */
    assert(delivery_inventory_context(c,1,current,NULL,changed) && strcmp(first,changed));
    free(c->entry_mode); c->entry_mode = copy("dynamic-insertion",18);
    assert(delivery_inventory_context(c,1,current,NULL,changed) && strcmp(first,changed));
    /* A private include can split a script. Inventory records a boundary, not
     * an assumption that executable families fit inside one source unit. */
    const unsigned char split[] = {0x41,11,0x69,0,'/','n',0,0x41,11};
    struct delivery_public_inventory *cross = inventory();
    assert(delivery_inventory_attach(cross,0,source("<script>n='';</script>",split,sizeof(split),0)));
    assert(cross->count == 2 && cross->nodes[1].stored_offset == 11);
    assert(delivery_inventory_boundary(cross,1,boundary));
    assert(delivery_inventory_context(cross,1,current,NULL,changed));
    delivery_inventory_free(cross);
    delivery_inventory_free(a); delivery_inventory_free(b); delivery_inventory_free(c);
}
static void lifecycle_case(void) {
    char digest[65];
    struct delivery_public_inventory *p = tree(0,0);
    checks = 0; refuse_after = 8; /* revocation in the final whole-inventory pass */
    assert(!delivery_inventory_context(p,1,current,NULL,digest) && !*digest);
    refuse_after = 0;
    assert(!delivery_inventory_context(p,100,current,NULL,digest) && !*digest);
    assert(delivery_inventory_context(p,99,current,NULL,digest));
    /* Reattaching cannot replace a pinned source. Rejected ownership is closed
     * once, while the original pins remain owned until TOP finalization. */
    unsigned before = released;
    assert(!delivery_inventory_attach(p,1,source("foreign",NULL,0,0)));
    assert(released == before+1 && !delivery_inventory_context(p,1,current,NULL,digest));
    delivery_inventory_free(p);
    /* Every truncated/malformed native vector leaves no completed context or
     * leaked owned reference. No arbitrary source size/occurrence cap is used. */
    size_t i;
    for (i = 1; i < sizeof(root_vector); ++i) {
        p = inventory();
        int accepted = delivery_inventory_attach(p,0,source("ABC",root_vector,i,0));
        assert(!accepted || !delivery_inventory_context(p,1,current,NULL,digest));
        delivery_inventory_free(p);
    }
    const unsigned char gzip[] = {0x21,0x41,2,0x51,3,0,0,0,0,0x69,0,'/','n',0,0x61,2};
    p = inventory();
    struct delivery_inventory_source *gz = source("1234",gzip,sizeof(gzip),0);
    free(gz->encoding); gz->encoding = copy("gzip",5);
    /* A synthetic compressed prefix without actual native gzip layout cannot
     * establish where deflate padding/CRC/ISIZE end. Do not accept it. */
    assert(!delivery_inventory_attach(p,0,gz));
    assert(!delivery_inventory_context(p,1,current,NULL,digest));
    delivery_inventory_free(p);
    const unsigned char zero[] = {0x41,0};
    p = inventory();
    assert(!delivery_inventory_attach(p,0,source("",zero,sizeof(zero),0)));
    delivery_inventory_free(p);
    /* A transport omission must remain observable without scanning the hidden
     * bytes as executable source. It is not necessarily an include placement. */
    const unsigned char remove[] = {0x41,1,0x61,19,0x41,1};
    p = inventory();
    struct delivery_inventory_source *removed = source("A<script>no</script>Z",remove,sizeof(remove),0);
    /* Use the actual original length rather than assuming a text span size. */
    removed->esi[3] = (unsigned char)(removed->body_length-2);
    assert(delivery_inventory_attach(p,0,removed));
    assert(p->count == 1 && removed->extent_count == 3 && !removed->extents[1].output);
    assert(removed->extents[1].offset == 1 && removed->extents[1].length == removed->body_length-2);
    assert(delivery_inventory_context(p,1,current,NULL,digest));
    delivery_inventory_free(p);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1],"tree")) tree_case();
    else { assert(!strcmp(argv[1],"lifecycle")); lifecycle_case(); }
    assert(allocated == released);
    puts("PASS: portable acquisition state only; all owned pins released"); return 0;
}
