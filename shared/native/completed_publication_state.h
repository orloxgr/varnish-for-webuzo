/* SPDX-License-Identifier: GPL-3.0-or-later
 * Detached publication authority contains metadata only. HTML remains owned by
 * the committing request, then by ordinary native object storage.
 */
#ifndef UC_COMPLETED_PUBLICATION_STATE_H
#define UC_COMPLETED_PUBLICATION_STATE_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

enum completed_publication_state { CP_RESERVED, CP_ACTIVE, CP_STORED, CP_CANCELLED };
struct completed_publication_header {
    struct completed_publication_header *next;
    char *name;
    char digest[65]; /* Exact value/absence binding, never retained header values. */
    unsigned varied; /* This input actually belongs to the committed Vary. */
};
struct completed_publication_record {
    struct completed_publication_record *next;
    char id[65], token[65], context[65], epoch[65];
    char native_policy[65], wordpress_policy[65], generation[65], request_id[32];
    uint64_t declaration_identity, revision;
    double deadline, stored_deadline;
    unsigned state, current;
    char *url; /* Canonical public route; no response body or visitor state. */
    struct completed_publication_header *headers;
};
static inline void completed_publication_record_free(struct completed_publication_record *r) {
    while (r->headers) {
        struct completed_publication_header *h = r->headers;
        r->headers = h->next; free(h->name); free(h);
    }
    free(r->url); free(r);
}
static inline int completed_publication_record_current(const struct completed_publication_record *r,
    double now, const char *epoch, const char *native, const char *wordpress,
    uint64_t identity, uint64_t revision) {
    return r && r->current && r->state != CP_CANCELLED && isfinite(now) &&
        isfinite(r->deadline) && r->deadline > now && epoch && native && wordpress &&
        !strcmp(r->epoch,epoch) && !strcmp(r->native_policy,native) &&
        !strcmp(r->wordpress_policy,wordpress) && r->declaration_identity == identity &&
        r->revision == revision;
}
static inline void completed_publication_record_insert(struct completed_publication_record **head,
    struct completed_publication_record *r) {
    for (struct completed_publication_record *old = *head; old; old = old->next)
        if (!strcmp(old->context,r->context)) old->current = 0;
    r->current = 1; r->state = CP_RESERVED; r->next = *head; *head = r;
}
static inline int completed_publication_warm_record_current(const struct completed_publication_record *r,
    double now, const char *epoch, const char *native, const char *wordpress,
    uint64_t identity, uint64_t revision, const char *token, const char *generation, const char *url) {
    return completed_publication_record_current(r,now,epoch,native,wordpress,identity,revision) &&
        r->state == CP_STORED && isfinite(r->stored_deadline) && r->stored_deadline > now &&
        token && generation && url && r->url && !strcmp(r->token,token) &&
        !strcmp(r->generation,generation) && !strcmp(r->url,url);
}
static inline void completed_publication_records_prune(struct completed_publication_record **head, double now) {
    while (*head) {
        struct completed_publication_record *r = *head;
        if (r->deadline <= now) { *head = r->next; completed_publication_record_free(r); }
        else head = &r->next;
    }
}
static inline void completed_publication_records_free(struct completed_publication_record **head) {
    while (*head) { struct completed_publication_record *r = *head; *head = r->next; completed_publication_record_free(r); }
}
#endif
