/* SPDX-License-Identifier: GPL-3.0-or-later
 * Typed public rows. Their bytes are authenticated by the existing producer,
 * never by an anonymous-private cache claim or a browser-supplied header. */
int delivery_public_fragments_parse(const char *body, size_t length, struct delivery_fragment **output) {
    struct reader r;
    struct delivery_fragment **tail = output;
    int ok = 0;
    *output = NULL;
    if (!body || !length || length == SIZE_MAX) return 0;
    r.buffer = malloc(length+1); r.length = length; r.offset = 0;
    if (!r.buffer) return 0;
    memcpy(r.buffer,body,length); r.buffer[length] = 0;
    if (!take(&r,'[')) goto done;
    if (!take(&r,']')) for (;;) {
        struct delivery_fragment *f = calloc(1,sizeof(*f)), *previous;
        unsigned seen = 0;
        uint64_t until = 0;
        struct delivery_public_selection headers = {0};
        if (!f) goto done;
        *tail = f; tail = &f->next; f->public_seed = 1;
        if (!take(&r,'{')) goto done;
        for (;;) {
            struct text key, value;
            unsigned bit;
            if (!string(&r,&key) || !take(&r,':')) goto done;
            bit = equal(key,"url") ? 1 : equal(key,"occurrences") ? 2 :
                equal(key,"bodyBase64") ? 4 : equal(key,"generation") ? 8 :
                equal(key,"freshRemaining") ? 16 : equal(key,"validUntil") ? 32 : equal(key,"headers") ? 64 : 0;
            if (!bit || (seen&bit)) goto done;
            seen |= bit;
            if (bit == 2) { if (!number(&r,&f->occurrences) || !f->occurrences) goto done; }
            else if (bit == 16) { if (!number(&r,&f->cache_ttl)) goto done; }
            else if (bit == 32) { if (!number(&r,&until) || until > INT64_MAX) goto done; }
            else if (bit == 64) {
                int valid = selection_headers_mode(&r,&headers,NULL,1);
                f->headers = headers.headers;
                if (!valid) goto done;
            } else {
                if (!string(&r,&value)) goto done;
                if (bit == 1) {
                    if (strlen(value.data) != value.length || !delivery_relative(value.data)) goto done;
                    f->url = copy(value); if (!f->url) goto done;
                } else if (bit == 4) {
                    if (!base64_body(value,(unsigned char **)&f->html,&f->length)) goto done;
                } else {
                    if (!selection_hex(value)) goto done;
                    memcpy(f->generation,value.data,64);
                }
            }
            if (take(&r,'}')) break;
            if (!take(&r,',')) goto done;
        }
        char digest[65];
        unsigned type = 0;
        struct delivery_header *h;
        if (seen != 127 || (!!until != !!f->cache_ttl) ||
            !delivery_selection_digest((const unsigned char *)f->html,f->length,digest) || strcmp(digest,f->generation)) goto done;
        f->cache_deadline = (double)until;
        for (h = f->headers; h; h = h->next) {
            const char *colon = strchr(h->line,':'), *value = colon+1;
            size_t n = (size_t)(colon-h->line);
            while (*value == ' ' || *value == '\t') ++value;
            if (selection_case(h->line,n,"content-type")) {
                if (++type != 1 || (strlen(value) < 9 || !selection_case(value,9,"text/html")) || (value[9] && value[9] != ';')) goto done;
            }
            if (f->cache_ttl && (selection_case(h->line,n,"cache-control") ||
                selection_case(h->line,n,"surrogate-control") || selection_case(h->line,n,"pragma")) &&
                selection_private_directive(value)) goto done;
            if (selection_prefix(h->line,n,"x-ultracache-delivery-") ||
                selection_case(h->line,n,"x-ultracache-application-private")) goto done;
        }
        if (type != 1) goto done;
        for (previous = *output; previous != f; previous = previous->next)
            if (!strcmp(previous->url,f->url)) goto done;
        if (take(&r,']')) break;
        if (!take(&r,',')) goto done;
    }
    whitespace(&r); ok = r.offset == r.length;
done:
    free(r.buffer);
    if (!ok) { delivery_free_fragments(*output); *output = NULL; }
    return ok;
}
