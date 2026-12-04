/* SPDX-License-Identifier: GPL-3.0-or-later
 * Owned COPY-only programs. No HTML parser, ESI parser, JavaScript semantics,
 * source authorization, HTTP representation or persistent storage.
 */
#include "delivery_copy_program.h"
#include "delivery_envelope.h"
#include <stdlib.h>
#include <string.h>

static int copy_hex(const char *s) {
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 64; ++i) if (!s[i] || !strchr("0123456789abcdef",s[i])) return 0;
    return !s[64];
}
struct delivery_copy_program *delivery_copy_new(const char *context, const char *policy) {
    struct delivery_copy_program *p;
    if (!copy_hex(context) || !copy_hex(policy) || !(p = calloc(1,sizeof(*p)))) return NULL;
    memcpy(p->context,context,65); memcpy(p->policy,policy,65); return p;
}
void delivery_copy_free(struct delivery_copy_program *p) {
    size_t i;
    if (!p) return;
    for (i = 0; i < p->unit_count; ++i) free(p->units[i].body);
    free(p->units); free(p->steps); free(p);
}
int delivery_copy_unit_add(struct delivery_copy_program *p, size_t occurrence, unsigned private_unit,
    const void *body, size_t length, const char *generation, const char *authority, size_t *index) {
    struct delivery_copy_unit unit, *grown;
    size_t i;
    if (!p || p->sealed || !index || private_unit > 1 || (!body && length) ||
        !copy_hex(generation) || !copy_hex(authority) || p->unit_count >= SIZE_MAX/sizeof(*grown)) return 0;
    for (i = 0; i < p->unit_count; ++i) if (p->units[i].occurrence == occurrence) return 0;
    memset(&unit,0,sizeof(unit)); unit.occurrence = occurrence; unit.private_unit = private_unit; unit.length = length;
    if (!(unit.body = malloc(length ? length : 1))) return 0;
    if (length) memcpy(unit.body,body,length);
    memcpy(unit.generation,generation,65); memcpy(unit.authority,authority,65);
    if (!delivery_selection_digest(unit.body,length,unit.sha256) ||
        !(grown = realloc(p->units,(p->unit_count+1)*sizeof(*grown)))) { free(unit.body); return 0; }
    p->units = grown; *index = p->unit_count; grown[p->unit_count++] = unit; return 1;
}
int delivery_copy_append(struct delivery_copy_program *p, size_t unit, size_t offset,
    size_t length, const char *sha256) {
    struct delivery_copy_step *grown;
    char actual[65];
    if (!p || p->sealed || unit >= p->unit_count || !copy_hex(sha256) ||
        offset > p->units[unit].length || length > p->units[unit].length-offset || length > SIZE_MAX-p->length ||
        p->step_count >= SIZE_MAX/sizeof(*grown) ||
        !delivery_selection_digest(p->units[unit].body+offset,length,actual) || strcmp(actual,sha256) ||
        !(grown = realloc(p->steps,(p->step_count+1)*sizeof(*grown)))) return 0;
    p->steps = grown; grown[p->step_count] = (struct delivery_copy_step){unit,offset,length,{0}};
    memcpy(grown[p->step_count++].sha256,sha256,65); p->length += length; return 1;
}
struct copy_frame { unsigned char *body; size_t length; };
static int copy_field(struct copy_frame *f, const void *body, size_t length) {
    unsigned char *grown;
    unsigned i;
    if (f->length > SIZE_MAX-8 || length > SIZE_MAX-8-f->length ||
        !(grown = realloc(f->body,f->length+8+length))) return 0;
    f->body = grown;
    for (i = 0; i < 8; ++i) grown[f->length+i] = (unsigned char)((uint64_t)length>>(56-8*i));
    if (length) memcpy(grown+f->length+8,body,length);
    f->length += 8+length; return 1;
}
static int copy_number(struct copy_frame *f, uint64_t value) {
    unsigned char bytes[8]; unsigned i;
    for (i = 0; i < 8; ++i) bytes[i] = (unsigned char)(value>>(56-8*i));
    return copy_field(f,bytes,8);
}
static int copy_digest(const struct delivery_copy_program *p, char digest[65]) {
    struct copy_frame frame = {NULL,0};
    size_t i, length = 0;
    char actual[65];
    int valid = 0;
    if (!p || !copy_hex(p->context) || !copy_hex(p->policy) ||
        (p->unit_count && !p->units) || (p->step_count && !p->steps) ||
        !copy_field(&frame,"uc-expanded-copy-internal-v1",sizeof("uc-expanded-copy-internal-v1")-1) ||
        !copy_field(&frame,p->context,64) || !copy_field(&frame,p->policy,64) ||
        !copy_number(&frame,p->unit_count) || !copy_number(&frame,p->step_count)) goto done;
    for (i = 0; i < p->unit_count; ++i) {
        const struct delivery_copy_unit *u = &p->units[i];
        if (!u->body || u->private_unit > 1 || !copy_hex(u->generation) || !copy_hex(u->authority) ||
            !copy_hex(u->sha256) || !delivery_selection_digest(u->body,u->length,actual) || strcmp(actual,u->sha256) ||
            !copy_number(&frame,u->occurrence) || !copy_number(&frame,u->private_unit) || !copy_number(&frame,u->length) ||
            !copy_field(&frame,u->generation,64) || !copy_field(&frame,u->authority,64) || !copy_field(&frame,u->sha256,64)) goto done;
    }
    for (i = 0; i < p->step_count; ++i) {
        const struct delivery_copy_step *s = &p->steps[i];
        if (s->unit >= p->unit_count || s->offset > p->units[s->unit].length ||
            s->length > p->units[s->unit].length-s->offset || s->length > SIZE_MAX-length || !copy_hex(s->sha256) ||
            !delivery_selection_digest(p->units[s->unit].body+s->offset,s->length,actual) || strcmp(actual,s->sha256) ||
            !copy_number(&frame,s->unit) || !copy_number(&frame,s->offset) || !copy_number(&frame,s->length) ||
            !copy_field(&frame,s->sha256,64)) goto done;
        length += s->length;
    }
    if (length != p->length || !copy_number(&frame,length)) goto done;
    valid = delivery_selection_digest(frame.body,frame.length,digest);
done:
    free(frame.body); return valid;
}
int delivery_copy_seal(struct delivery_copy_program *p) {
    if (!p || p->sealed || !copy_digest(p,p->digest)) return 0;
    p->sealed = 1; return 1;
}
int delivery_copy_valid(const struct delivery_copy_program *p) {
    char digest[65];
    return p && p->sealed && copy_hex(p->digest) && copy_digest(p,digest) && !strcmp(digest,p->digest);
}
int delivery_copy_emit(const struct delivery_copy_program *p, delivery_copy_write_f *write, void *context) {
    size_t i;
    if (!write || !delivery_copy_valid(p)) return 0;
    for (i = 0; i < p->step_count; ++i) {
        const struct delivery_copy_step *s = &p->steps[i];
        if (s->length && !write(context,p->units[s->unit].body+s->offset,s->length)) return 0;
    }
    return 1;
}
