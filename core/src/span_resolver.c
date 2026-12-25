#include "span_resolver.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "safe_proxy.h"

static int cmp_span_priority(const void* a, const void* b) {
    const DeidSpan* sa = (const DeidSpan*)a;
    const DeidSpan* sb = (const DeidSpan*)b;

    if (sa->priority != sb->priority) {
        return (sa->priority < sb->priority) ? -1 : 1;
    }

    size_t len_a = sa->end - sa->start;
    size_t len_b = sb->end - sb->start;
    if (len_a != len_b) {
        return (len_a > len_b) ? -1 : 1;
    }

    if (sa->is_regex != sb->is_regex) {
        return sa->is_regex ? -1 : 1;
    }

    if (sa->start != sb->start) {
        return (sa->start < sb->start) ? -1 : 1;
    }
    return 0;
}

static int cmp_span_pos(const void* a, const void* b) {
    const DeidSpan* sa = (const DeidSpan*)a;
    const DeidSpan* sb = (const DeidSpan*)b;
    if (sa->start != sb->start) return (sa->start < sb->start) ? -1 : 1;
    if (sa->end != sb->end) return (sa->end < sb->end) ? -1 : 1;
    return 0;
}

static size_t resolve_overlaps(DeidSpan* spans, size_t count, DeidSpan* chosen) {
    if (count == 0) return 0;
    qsort(spans, count, sizeof(DeidSpan), cmp_span_priority);

    size_t chosen_cnt = 0;
    for (size_t i = 0; i < count; i++) {
        bool overlaps = false;
        for (size_t j = 0; j < chosen_cnt; j++) {
            if (!(spans[i].end <= chosen[j].start || spans[i].start >= chosen[j].end)) {
                overlaps = true;
                break;
            }
        }
        if (!overlaps) {
            chosen[chosen_cnt++] = spans[i];
        }
    }

    qsort(chosen, chosen_cnt, sizeof(DeidSpan), cmp_span_pos);
    return chosen_cnt;
}

static bool has_suspicious_address_tail(const char* text, size_t len) {
    const char* p = text;
    while ((p = strstr(p, "[ADDRESS")) != NULL) {
        const char* close = strchr(p, ']');
        if (!close) break;
        const char* after = close + 1;
        size_t gap = 0;
        while (*after == ' ' || *after == '\t' || *after == ',' || *after == ';') {
            after++;
            gap++;
        }
        if (gap <= 3 && *after != '\0') {
            if (strncasecmp(after, "д.", 2) == 0 ||
                strncasecmp(after, "дом", 6) == 0 ||
                strncasecmp(after, "корп", 8) == 0 ||
                strncasecmp(after, "кв.", 3) == 0 ||
                strncasecmp(after, "квартира", 16) == 0 ||
                isdigit((unsigned char)*after)) {
                return true;
            }
        }
        p = close + 1;
    }
    return false;
}

static bool has_long_digit_sequence(const char* text) {
    size_t run = 0;
    for (const char* p = text; *p != '\0'; p++) {
        if (isdigit((unsigned char)*p)) {
            run++;
            if (run >= 7) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

char* span_resolve_and_audit(
    const char* text,
    size_t text_len,
    DeidSpan* raw_spans,
    size_t raw_count,
    uint64_t active_mask,
    bool strict_audit,
    SecretVaultPool* vault_pool,
    uint64_t vault_id,
    int* out_audit_status,
    char* out_reason,
    size_t reason_sz
) {
    if (out_audit_status) *out_audit_status = AUDIT_PASS;
    if (out_reason && reason_sz > 0) out_reason[0] = '\0';

    if (!text || text_len == 0) {
        return strdup("");
    }

    DeidSpan* chosen = NULL;
    size_t chosen_cnt = 0;
    if (raw_spans && raw_count > 0) {
        chosen = (DeidSpan*)malloc(raw_count * sizeof(DeidSpan));
        if (chosen) {
            chosen_cnt = resolve_overlaps(raw_spans, raw_count, chosen);
        }
    }

    size_t cap = text_len * 2 + chosen_cnt * 32 + 64;
    char* out = (char*)malloc(cap);
    if (!out) {
        free(chosen);
        return strdup(text);
    }

    size_t out_pos = 0;
    size_t last_src = 0;

    for (size_t i = 0; i < chosen_cnt; i++) {
        DeidSpan* sp = &chosen[i];
        if (sp->start < last_src || sp->end > text_len || sp->start >= sp->end) continue;

        size_t prefix_len = sp->start - last_src;
        if (out_pos + prefix_len + 64 >= cap) {
            cap = (out_pos + prefix_len + 64) * 2;
            char* tmp = (char*)realloc(out, cap);
            if (!tmp) break;
            out = tmp;
        }

        memcpy(out + out_pos, text + last_src, prefix_len);
        out_pos += prefix_len;

        const char* repl = NULL;
        char fallback_tag[32];
        if (vault_pool && vault_id > 0) {
            repl = vault_store_or_get(vault_pool, vault_id, sp->category, text + sp->start, sp->end - sp->start);
        }
        if (!repl) {
            snprintf(fallback_tag, sizeof(fallback_tag), "[%s]", sp->category);
            repl = fallback_tag;
        }

        size_t rlen = strlen(repl);
        memcpy(out + out_pos, repl, rlen);
        out_pos += rlen;
        last_src = sp->end;
    }

    size_t rem_len = text_len - last_src;
    if (out_pos + rem_len + 1 >= cap) {
        char* tmp = (char*)realloc(out, out_pos + rem_len + 1);
        if (tmp) out = tmp;
    }
    memcpy(out + out_pos, text + last_src, rem_len);
    out_pos += rem_len;
    out[out_pos] = '\0';

    free(chosen);

    if (!strict_audit) {
        return out;
    }


    DeidSpan residual_spans[128];
    size_t res_cnt = deid_collect_all_spans(active_mask & 0xFFFFFFFFULL, out, out_pos, residual_spans, 128);

    if (res_cnt > 0) {
        if (out_audit_status) *out_audit_status = AUDIT_FAIL;
        if (out_reason && reason_sz > 0) {
            snprintf(out_reason, reason_sz, "Residual PII detected (%s)", residual_spans[0].rule);
        }
        return out;
    }

    if ((active_mask & DEID_FLAG_ADDRESS) && has_suspicious_address_tail(out, out_pos)) {
        if (out_audit_status) *out_audit_status = AUDIT_REVIEW;
        if (out_reason && reason_sz > 0) {
            snprintf(out_reason, reason_sz, "Suspicious address tail after [ADDRESS] placeholder");
        }
        return out;
    }

    if (has_long_digit_sequence(out)) {
        if (out_audit_status) *out_audit_status = AUDIT_REVIEW;
        if (out_reason && reason_sz > 0) {
            snprintf(out_reason, reason_sz, "Unmasked long digit sequence (>=7 digits)");
        }
        return out;
    }

    return out;
}
