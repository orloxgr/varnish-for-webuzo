/* SPDX-License-Identifier: GPL-3.0-or-later
 * Portable COPY ownership/bounds proof, not native or application qualification.
 */
#include "delivery_copy_program.h"
#include "delivery_envelope.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "selection_digest.c"
static char output[128]; static size_t used; static unsigned writes, fail;
static int write_bytes(void *context, const void *body, size_t length) {
    (void)context; ++writes; if (fail) return 0;
    assert(length < sizeof(output)-used); memcpy(output+used,body,length); used += length; output[used] = 0; return 1;
}
static struct delivery_copy_program *fixture(size_t *root, size_t *child) {
    char context[65], generation[65], authority[65];
    memset(context,'a',64);context[64]=0;memset(generation,'b',64);generation[64]=0;memset(authority,'c',64);authority[64]=0;
    struct delivery_copy_program *p=delivery_copy_new(context,context);assert(p);
    assert(delivery_copy_unit_add(p,0,0,"ABCD",4,generation,authority,root));
    assert(delivery_copy_unit_add(p,7,1,"private",7,generation,authority,child));return p;
}
static int span(struct delivery_copy_program *p,size_t unit,size_t offset,size_t length) {
    char sha[65];assert(delivery_selection_digest(p->units[unit].body+offset,length,sha));
    return delivery_copy_append(p,unit,offset,length,sha);
}
static void compose(void) {
    size_t root,child;struct delivery_copy_program *p=fixture(&root,&child);
    assert(span(p,root,0,2));assert(span(p,child,0,7));assert(span(p,root,2,2));
    assert(delivery_copy_seal(p));assert(delivery_copy_emit(p,write_bytes,NULL));assert(!strcmp(output,"ABprivateCD"));
    assert(!span(p,root,0,1));fail=1;assert(!delivery_copy_emit(p,write_bytes,NULL));delivery_copy_free(p);
}
static void tamper(void) {
    size_t root,child;struct delivery_copy_program *p=fixture(&root,&child);char wrong[65];memset(wrong,'d',64);wrong[64]=0;
    assert(!delivery_copy_append(p,root,SIZE_MAX,1,wrong));assert(!delivery_copy_append(p,root,3,SIZE_MAX,wrong));
    assert(!delivery_copy_append(p,root,0,2,wrong));assert(span(p,root,0,4));assert(delivery_copy_seal(p));
    p->units[0].body[0]^=1;assert(!delivery_copy_emit(p,write_bytes,NULL));assert(!writes);p->units[0].body[0]^=1;
    p->units[0].generation[0]='e';assert(!delivery_copy_valid(p));p->units[0].generation[0]='b';
    p->context[0]='e';assert(!delivery_copy_valid(p));p->context[0]='a';
    p->steps[0].offset=SIZE_MAX;assert(!delivery_copy_valid(p));p->steps[0].offset=0;
    assert(delivery_copy_valid(p));delivery_copy_free(p);
}
int main(int argc,char **argv){assert(argc==2);if(!strcmp(argv[1],"compose"))compose();else tamper();puts("ok");return 0;}
