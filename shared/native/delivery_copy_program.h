/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef UC_DELIVERY_COPY_PROGRAM_H
#define UC_DELIVERY_COPY_PROGRAM_H
#include <stddef.h>
#include <stdint.h>
/* Internal owned source copies. This is not an application/wire grammar.
 * Native bindings independently establish provenance; hashes never grant it. */
struct delivery_copy_unit {
    size_t occurrence, length;
    unsigned private_unit;
    unsigned char *body;
    char generation[65], authority[65], sha256[65];
};
struct delivery_copy_step { size_t unit, offset, length; char sha256[65]; };
struct delivery_copy_program {
    struct delivery_copy_unit *units;
    struct delivery_copy_step *steps;
    size_t unit_count, step_count, length;
    char context[65], policy[65], digest[65];
    unsigned sealed;
};
struct delivery_copy_program *delivery_copy_new(const char *, const char *);
void delivery_copy_free(struct delivery_copy_program *);
int delivery_copy_unit_add(struct delivery_copy_program *, size_t, unsigned,
    const void *, size_t, const char *, const char *, size_t *);
int delivery_copy_append(struct delivery_copy_program *, size_t, size_t, size_t, const char *);
int delivery_copy_seal(struct delivery_copy_program *);
int delivery_copy_valid(const struct delivery_copy_program *);
typedef int delivery_copy_write_f(void *, const void *, size_t);
int delivery_copy_emit(const struct delivery_copy_program *, delivery_copy_write_f *, void *);
#endif
