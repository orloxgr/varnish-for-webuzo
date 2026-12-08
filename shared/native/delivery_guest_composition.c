/* SPDX-License-Identifier: GPL-3.0-or-later
 * Included by delivery_selection.c. The authenticated PHP owner verifies the
 * internal token signature and public closure. Native validates wire structure
 * and exact retained-body coverage; an URL never proves public scope itself. */
/* Structure only. PHP verifies the descriptor and active comparison claim. */
static int composition_token(const char *token, size_t length) {
    const char *end = token+length, *dot = memchr(token,'.',length);
    size_t i;
    if (!dot || dot == token || end-dot != 65) return 0;
    for (i = 0; token+i < dot; ++i)
        if (!isalnum((unsigned char)token[i]) && token[i] != '_' && token[i] != '-') return 0;
    for (i = 1; i <= 64; ++i)
        if (!strchr("0123456789abcdef",dot[i])) return 0;
    return 1;
}
/* Bind to the caller's original URL, independently of JSON field order.
 * Never decode or remove signed query bytes, or treat them as authority. */
static int composition_preview(const char *original_url, const char **value, size_t *length) {
    static const char name[] = "ultracache_part_measure";
    const char *p = original_url ? strchr(original_url,'?') : NULL;
    *value = NULL; *length = 0;
    if (!original_url) return 0;
    if (!p) return 1;
    for (++p; *p;) {
        const char *end = strchr(p,'&'), *equal_at;
        size_t key_length;
        if (!end) end = p+strlen(p);
        equal_at = memchr(p,'=',(size_t)(end-p));
        key_length = (size_t)((equal_at ? equal_at : end)-p);
        if (key_length == sizeof(name)-1 && !memcmp(p,name,sizeof(name)-1)) {
            if (*value || !equal_at) return 0;
            *value = equal_at+1; *length = (size_t)(end-*value);
            if (*length > 8192 || !composition_token(*value,*length)) return 0;
        }
        if (!*end) break;
        p = end+1;
    }
    return 1;
}
static int composition_url(const char *url, const char *scope, const char *original_url) {
    static const char public_scope[] = "&esi_scope=public";
    static const char preview_name[] = "&ultracache_part_measure=";
    const char *query, *token, *end, *tail, *preview;
    size_t preview_length;
    if (!delivery_selection_scope_matches(scope,url) || strchr(url,'\\') ||
        !composition_preview(original_url,&preview,&preview_length)) return 0;
    query = strchr(url,'?');
    if (!query || strncmp(query+1,"ultracache_esi=",15)) return 0;
    token = query+16; end = strchr(token,'&');
    if (!end) end = token+strlen(token);
    if (!composition_token(token,(size_t)(end-token))) return 0;
    tail = end;
    if (!strncmp(tail,public_scope,sizeof(public_scope)-1) &&
        (!tail[sizeof(public_scope)-1] || tail[sizeof(public_scope)-1] == '&'))
        tail += sizeof(public_scope)-1;
    if (!*tail) return preview == NULL;
    if (!preview || strncmp(tail,preview_name,sizeof(preview_name)-1)) return 0;
    tail += sizeof(preview_name)-1;
    return strlen(tail) == preview_length && !memcmp(tail,preview,preview_length);
}
static int composition_includes(struct reader *r, const char *scope, struct delivery_fragment **output,
    const char *original_url) {
    if (!take(r,'[') || take(r,']')) return 0;
    for (;;) {
        struct text url = {NULL,0};
        struct delivery_fragment *row, *previous;
        unsigned seen = 0;
        uint64_t count = 0;
        if (!take(r,'{')) return 0;
        for (;;) {
            struct text key;
            unsigned bit;
            if (!string(r,&key) || !take(r,':')) return 0;
            if (equal(key,"url")) bit = 1;
            else if (equal(key,"occurrences")) bit = 2;
            else return 0;
            if (seen&bit) return 0;
            seen |= bit;
            if (bit == 1) { if (!string(r,&url)) return 0; }
            else if (!number(r,&count) || !count) return 0;
            if (take(r,'}')) break;
            if (!take(r,',')) return 0;
        }
        if (seen != 3 || strlen(url.data) != url.length || !composition_url(url.data,scope,original_url)) return 0;
        for (previous = *output; previous; previous = previous->next)
            if (!strcmp(previous->url,url.data)) return 0;
        row = calloc(1,sizeof(*row));
        if (!row) return 0;
        row->url = copy(url); row->occurrences = count;
        if (!row->url) { free(row); return 0; }
        row->next = *output; *output = row;
        if (take(r,']')) return 1;
        if (!take(r,',')) return 0;
    }
}
/* esc_attr emits named or numeric ASCII entities in signed endpoint URLs. */
static char *composition_attribute(const unsigned char *text, size_t length) {
    char *result = malloc(length+1);
    size_t i = 0, used = 0;
    if (!result) return NULL;
    while (i < length) {
        unsigned value;
        if (!text[i]) goto invalid;
        if (text[i] != '&') { result[used++] = (char)text[i++]; continue; }
        if (length-i >= 5 && !memcmp(text+i,"&amp;",5)) { result[used++] = '&'; i += 5; continue; }
        if (i+2 >= length || text[i+1] != '#') goto invalid;
        i += 2; value = 0;
        unsigned base = 10, digits = 0;
        if (i < length && (text[i] == 'x' || text[i] == 'X')) { base = 16; ++i; }
        while (i < length && text[i] != ';') {
            unsigned digit = text[i] >= '0' && text[i] <= '9' ? text[i]-'0' :
                base == 16 && text[i] >= 'a' && text[i] <= 'f' ? text[i]-'a'+10 :
                base == 16 && text[i] >= 'A' && text[i] <= 'F' ? text[i]-'A'+10 : 255;
            if (digit >= base || value > 127/base) goto invalid;
            value = value*base+digit; ++digits; ++i;
        }
        if (!digits || i == length || value < 33 || value > 126) goto invalid;
        result[used++] = (char)value; ++i;
    }
    result[used] = 0; return result;
invalid:
    free(result); return NULL;
}
static int composition_coverage(struct delivery_public_selection *s, uint64_t logical) {
    const unsigned char *body = s->parent->body;
    size_t length = s->parent->length, i;
    struct delivery_fragment *row;
    uint64_t total = 0;
    for (i = 0; i < length; ++i) {
        size_t cursor, start;
        unsigned char quote;
        char *url;
        if (i+5 <= length && selection_case((const char *)body+i,5,"</esi")) return 0;
        if (i+7 <= length && selection_case((const char *)body+i,7,"<!--esi")) return 0;
        if (i+5 > length || !selection_case((const char *)body+i,5,"<esi:")) continue;
        if (i+13 >= length || memcmp(body+i,"<esi:include",12) || !isspace(body[i+12])) return 0;
        cursor = i+12;
        while (cursor < length && isspace(body[cursor])) ++cursor;
        if (cursor+4 > length || memcmp(body+cursor,"src=",4)) return 0;
        cursor += 4;
        if (cursor == length || (body[cursor] != '\'' && body[cursor] != '"')) return 0;
        quote = body[cursor++]; start = cursor;
        while (cursor < length && body[cursor] != quote) ++cursor;
        if (cursor == length) return 0;
        url = composition_attribute(body+start,cursor-start);
        if (!url) return 0;
        for (row = s->public_includes; row && strcmp(row->url,url); row = row->next) {}
        free(url);
        if (!row || row->cache_ttl == UINT64_MAX) return 0;
        ++row->cache_ttl; /* temporary observed occurrence count only */
        ++cursor;
        while (cursor < length && isspace(body[cursor])) ++cursor;
        if (cursor+2 > length || body[cursor] != '/' || body[cursor+1] != '>') return 0;
        i = cursor+1;
    }
    for (row = s->public_includes; row; row = row->next) {
        if (row->occurrences != row->cache_ttl || UINT64_MAX-total < row->occurrences) return 0;
        total += row->occurrences; row->cache_ttl = 0;
    }
    return total && total <= logical;
}
