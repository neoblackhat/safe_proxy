#include "deid_ru_algos.h"
#include "native_rules.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pcre2_code* g_re_addr_comp = NULL;
static pcre2_code* g_re_addr_tail_kw = NULL;
static pcre2_code* g_re_clin_prefix = NULL;
static pcre2_code* g_re_clin_suffix = NULL;
static pcre2_code* g_re_person_triple = NULL;
static pcre2_code* g_re_surname_sfx = NULL;
static pcre2_code* g_re_patronymic_sfx = NULL;

static const char* k_med_stopwords[] = {
    "аллергий", "аллергия", "аллергии", "аллергоанамнез", "жалобы", "жалоба", "жалоб",
    "анамнез", "анамнеза", "диагноз", "диагноза", "лечение", "лечения", "терапия", "терапии",
    "давление", "давления", "температура", "температуры", "осмотр", "осмотра", "состояние",
    "состояния", "пациент", "пациента", "больной", "больного", "болезнь", "болезни",
    "заболевание", "заболевания", "синдром", "синдрома", "признак", "признаки", "симптом",
    "симптомы", "исследование", "исследования", "анализ", "анализы", "рекомендации",
    "рекомендация", "план", "плана", "история", "истории", "развитие", "развития", "роды",
    "родов", "госпитализация", "госпитализации", "операция", "операции", "реабилитация",
    "профилактика", "консультация", "диагностика", "обследование", "назначение", "заключение",
    "результат", "результаты", "пульс", "дата", "время", "адрес", "врач", NULL
};

static const char* k_anatomy_stopwords[] = {
    "поясница", "поясницы", "спина", "спины", "живот", "живота", "грудь", "груди",
    "голова", "головы", "шея", "шеи", "конечность", "конечности", "рука", "руки", "нога", "ноги", NULL
};

static const char* k_org_stopwords[] = {
    "гбуз", "муз", "гкб", "поликлиника", "больница", "диспансер", "центр", "клиника",
    "кафедра", "институт", "университет", "москва", "петербург", "россия", "область",
    "край", "район", "город", "улица", "проспект", NULL
};

static const char* k_org_prefixes[] = {
    "городс", "клинич", "детска", "взросл", "област", "респуб", "федера", "научно", "медици", NULL
};

static pcre2_code* compile_jit(const char* pat) {
    int err = 0;
    PCRE2_SIZE off = 0;
    pcre2_code* re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED, PCRE2_UTF | PCRE2_UCP, &err, &off, NULL);
    if (re) {
        pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
    }
    return re;
}

static void utf8_to_lower_copy(const char* src, size_t len, char* dst, size_t dst_sz) {
    size_t si = 0, di = 0;
    while (si < len && di + 2 < dst_sz) {
        unsigned char c0 = (unsigned char)src[si];
        if (c0 < 0x80) {
            dst[di++] = (char)tolower(c0);
            si++;
        } else if (c0 == 0xD0 && si + 1 < len) {
            unsigned char c1 = (unsigned char)src[si + 1];
            if (c1 == 0x81) {
                dst[di++] = '\xD1';
                dst[di++] = '\x91';
            } else if (c1 >= 0x90 && c1 <= 0x9F) {
                dst[di++] = '\xD0';
                dst[di++] = (char)(c1 + 0x20);
            } else if (c1 >= 0xA0 && c1 <= 0xAF) {
                dst[di++] = '\xD1';
                dst[di++] = (char)(c1 - 0x20);
            } else {
                dst[di++] = (char)c0;
                dst[di++] = (char)c1;
            }
            si += 2;
        } else {
            dst[di++] = (char)c0;
            si++;
        }
    }
    dst[di] = '\0';
}

static bool word_in_list(const char* low_word, const char** list) {
    for (size_t i = 0; list[i] != NULL; i++) {
        if (strcmp(low_word, list[i]) == 0) return true;
    }
    return false;
}

static bool is_org_word_lower(const char* low) {
    if (word_in_list(low, k_org_stopwords)) return true;
    for (size_t i = 0; k_org_prefixes[i] != NULL; i++) {
        size_t plen = strlen(k_org_prefixes[i]);
        if (strncmp(low, k_org_prefixes[i], plen) == 0) return true;
    }
    return false;
}

static bool re_matches_buf(pcre2_code* re, const char* buf, size_t len) {
    if (!re || len == 0) return false;
    pcre2_match_data* md = pcre2_match_data_create_from_pattern(re, NULL);
    int rc = pcre2_jit_match(re, (PCRE2_SPTR)buf, len, 0, 0, md, NULL);
    pcre2_match_data_free(md);
    return rc >= 0;
}

bool deid_is_icd10(const char* str, size_t len) {
    while (len > 0 && isspace((unsigned char)*str)) { str++; len--; }
    while (len > 0 && isspace((unsigned char)str[len - 1])) { len--; }
    if (len < 3 || len > 7) return false;
    if (str[0] < 'A' || str[0] > 'Z') return false;
    if (!isdigit((unsigned char)str[1]) || !isdigit((unsigned char)str[2])) return false;
    if (len == 3) return true;
    if (str[3] != '.' || len == 4) return false;
    for (size_t i = 4; i < len; i++) {
        if (!isdigit((unsigned char)str[i])) return false;
    }
    return true;
}

bool deid_is_medical_stopword(const char* str, size_t len) {
    char low[128];
    utf8_to_lower_copy(str, len, low, sizeof(low));
    char* sp = strchr(low, ' ');
    if (sp) *sp = '\0';
    return word_in_list(low, k_med_stopwords);
}

bool deid_is_anatomy_stopword(const char* str, size_t len) {
    char low[128];
    utf8_to_lower_copy(str, len, low, sizeof(low));
    return word_in_list(low, k_anatomy_stopwords);
}

int deid_algos_init(void) {
    if (native_rules_compile_all() != 0) return -1;

    g_re_addr_comp = compile_jit(
        "\\b(?:"
        "(?i:г\\.|город|ул\\.|улица|пр\\.|проспект|пер\\.|переулок|ш\\.|шоссе|наб\\.|набережная)\\s+"
        "[А-ЯЁA-Z][а-яёa-z\\-\\.]{1,30}(?:\\s+[А-ЯЁA-Z][а-яёa-z\\-\\.]{1,30}){0,2}(?=[\\s,;.]|$)"
        "|(?i:д\\.|дом|корп\\.|корпус|стр\\.|строение|кв\\.|квартира|оф\\.|офис)\\s+\\d{1,4}[а-яё]?(?:[/\\\\]\\d{1,4})?"
        ")"
    );
    g_re_addr_tail_kw = compile_jit(
        "(?i)\\b(?:д\\.|дом|корп\\.|корпус|стр\\.|строение|кв\\.|квартира|оф\\.|офис)\\s*\\d{1,4}[а-яё]?(?:[/\\\\]\\d{1,4})?"
    );
    g_re_clin_prefix = compile_jit(
        "(?i)(?:температур\\w*|давлен\\w*|пульс\\w*|сахар\\w*|гемоглобин\\w*|чсс|рост|вес|масса|доз\\w*|мг|мл|ммоль|ед\\.?)\\s*[:=]?\\s*$"
    );
    g_re_clin_suffix = compile_jit(
        "(?i)^\\s*(?:лет|год|года|мес|месяц\\w*|нед|недел\\w*|дн|дней|день|кг|см|мм|мг|мл|ед|таб\\w*|кап\\w*)\\b"
    );
    g_re_person_triple = compile_jit(
        "(?=(\\b[А-ЯЁ][а-яё\\-]+(?:\\s+[А-ЯЁ][а-яё\\-]+){2})\\b)"
    );
    g_re_surname_sfx = compile_jit("(?i)(ов|ев|ёв|ин|ын|ский|цкий|ая|ой|ий|ых|их|ко|ук|юк|ич|ян|швили|дзе)$");
    g_re_patronymic_sfx = compile_jit("(?i)(вич|вна|ична|инична)$");
    return 0;
}

void deid_algos_shutdown(void) {
    native_rules_free_all();
    pcre2_code* extras[] = {
        g_re_addr_comp, g_re_addr_tail_kw, g_re_clin_prefix,
        g_re_clin_suffix, g_re_person_triple, g_re_surname_sfx, g_re_patronymic_sfx
    };
    for (size_t i = 0; i < sizeof(extras) / sizeof(extras[0]); i++) {
        if (extras[i]) pcre2_code_free(extras[i]);
    }
    g_re_addr_comp = NULL;
    g_re_addr_tail_kw = NULL;
    g_re_clin_prefix = NULL;
    g_re_clin_suffix = NULL;
    g_re_person_triple = NULL;
    g_re_surname_sfx = NULL;
    g_re_patronymic_sfx = NULL;
}
static void add_span(
    DeidSpan* spans, size_t* count, size_t max_spans,
    size_t start, size_t end, const char* cat, const char* rule,
    int prio, bool is_regex, bool is_struct_addr
) {
    if (*count >= max_spans || start >= end) return;
    DeidSpan* s = &spans[(*count)++];
    s->start = start;
    s->end = end;
    s->priority = prio;
    s->is_regex = is_regex;
    s->is_structured_address = is_struct_addr;
    strncpy(s->category, cat, sizeof(s->category) - 1);
    s->category[sizeof(s->category) - 1] = '\0';
    strncpy(s->rule, rule, sizeof(s->rule) - 1);
    s->rule[sizeof(s->rule) - 1] = '\0';
}

static void collect_addresses(const char* text, size_t len, DeidSpan* spans, size_t* count, size_t max_spans) {
    if (!g_re_addr_comp) return;
    pcre2_match_data* md = pcre2_match_data_create_from_pattern(g_re_addr_comp, NULL);

    typedef struct { size_t s; size_t e; bool strong; } Comp;
    Comp comps[128];
    size_t c_cnt = 0;

    size_t off = 0;
    while (off < len && c_cnt < 128) {
        int rc = pcre2_jit_match(g_re_addr_comp, (PCRE2_SPTR)text, len, off, 0, md, NULL);
        if (rc < 0) break;
        PCRE2_SIZE* ov = pcre2_get_ovector_pointer(md);
        if (ov[0] == ov[1]) { off++; continue; }

        size_t cs = ov[0], ce = ov[1];
        off = ce;

        const char* sp = memchr(text + cs, ' ', ce - cs);
        if (sp) {
            const char* name_part = sp + 1;
            while (name_part < text + ce && *name_part == ' ') name_part++;
            size_t nlen = (size_t)((text + ce) - name_part);
            if (!memchr(name_part, ' ', nlen)) {
                char low[128];
                utf8_to_lower_copy(name_part, nlen, low, sizeof(low));
                if (word_in_list(low, k_med_stopwords) || word_in_list(low, k_org_stopwords)) {
                    continue;
                }
            }
        }

        bool is_strong = (strncasecmp(text + cs, "д.", 2) != 0 &&
                          strncasecmp(text + cs, "дом", 6) != 0 &&
                          strncasecmp(text + cs, "корп", 8) != 0 &&
                          strncasecmp(text + cs, "стр", 6) != 0 &&
                          strncasecmp(text + cs, "кв", 4) != 0 &&
                          strncasecmp(text + cs, "оф", 4) != 0);
        comps[c_cnt++] = (Comp){cs, ce, is_strong};
    }
    pcre2_match_data_free(md);

    size_t idx = 0;
    while (idx < c_cnt) {
        size_t reg_s = comps[idx].s;
        size_t reg_e = comps[idx].e;
        bool has_strong = comps[idx].strong;
        size_t parts = 1;

        while (idx + 1 < c_cnt) {
            size_t gap_s = reg_e;
            size_t gap_e = comps[idx + 1].s;
            bool ok_gap = true;
            for (size_t g = gap_s; g < gap_e; g++) {
                if (text[g] != ' ' && text[g] != '\t' && text[g] != ',' && text[g] != ';') {
                    ok_gap = false;
                    break;
                }
            }
            if (!ok_gap || (gap_e - gap_s) > 6) break;
            idx++;
            reg_e = comps[idx].e;
            if (comps[idx].strong) has_strong = true;
            parts++;
        }

        while (g_re_addr_tail_kw && reg_e < len) {
            size_t p = reg_e;
            while (p < len && (text[p] == ' ' || text[p] == '\t' || text[p] == ',' || text[p] == ';')) p++;
            if (p - reg_e > 3 || p >= len) break;

            pcre2_match_data* tmd = pcre2_match_data_create_from_pattern(g_re_addr_tail_kw, NULL);
            int trc = pcre2_jit_match(g_re_addr_tail_kw, (PCRE2_SPTR)text, len, p, PCRE2_ANCHORED, tmd, NULL);
            if (trc < 0) {
                pcre2_match_data_free(tmd);
                break;
            }
            PCRE2_SIZE* tov = pcre2_get_ovector_pointer(tmd);
            size_t tail_end = tov[1];
            pcre2_match_data_free(tmd);

            size_t pre_s = (p > 30) ? (p - 30) : 0;
            size_t suf_len = (len - tail_end > 15) ? 15 : (len - tail_end);
            if (re_matches_buf(g_re_clin_prefix, text + pre_s, p - pre_s) ||
                re_matches_buf(g_re_clin_suffix, text + tail_end, suf_len)) {
                break;
            }
            reg_e = tail_end;
            parts++;
        }

        add_span(spans, count, max_spans, reg_s, reg_e, "ADDRESS", "address", PRIO_ADDRESS, true, has_strong && parts >= 2);
        idx++;
    }
}

static void collect_person_triples(const char* text, size_t len, DeidSpan* spans, size_t* count, size_t max_spans) {
    if (!g_re_person_triple) return;
    pcre2_match_data* md = pcre2_match_data_create_from_pattern(g_re_person_triple, NULL);
    size_t off = 0;

    while (off < len) {
        int rc = pcre2_jit_match(g_re_person_triple, (PCRE2_SPTR)text, len, off, 0, md, NULL);
        if (rc < 0) break;
        PCRE2_SIZE* ov = pcre2_get_ovector_pointer(md);
        size_t cs = ov[2], ce = ov[3];
        off = cs + 1;

        char buf[256];
        size_t clen = ce - cs;
        if (clen >= sizeof(buf)) continue;
        memcpy(buf, text + cs, clen);
        buf[clen] = '\0';

        char* w[3] = {NULL, NULL, NULL};
        char* save = NULL;
        char* tok = strtok_r(buf, " \t\r\n", &save);
        int wc = 0;
        while (tok && wc < 3) {
            w[wc++] = tok;
            tok = strtok_r(NULL, " \t\r\n", &save);
        }
        if (wc != 3) continue;

        char low[3][128];
        bool org_hit = false;
        for (int i = 0; i < 3; i++) {
            utf8_to_lower_copy(w[i], strlen(w[i]), low[i], sizeof(low[i]));
            if (is_org_word_lower(low[i]) || word_in_list(low[i], k_med_stopwords)) {
                org_hit = true;
                break;
            }
        }
        if (org_hit) continue;

        bool is_surname = (strlen(w[0]) >= 6) && re_matches_buf(g_re_surname_sfx, w[0], strlen(w[0]));
        bool is_patr1 = (strlen(w[1]) >= 8) && re_matches_buf(g_re_patronymic_sfx, w[1], strlen(w[1]));
        bool is_patr2 = (strlen(w[2]) >= 8) && re_matches_buf(g_re_patronymic_sfx, w[2], strlen(w[2]));

        if (is_surname || is_patr1 || is_patr2) {
            add_span(spans, count, max_spans, cs, ce, "PERSON", "person_triple", PRIO_EXPLICIT, true, false);
        }
    }
    pcre2_match_data_free(md);
}

size_t deid_collect_all_spans(
    uint64_t active_mask,
    const char* text,
    size_t text_len,
    DeidSpan* out_spans,
    size_t max_spans
) {
    if (!text || text_len == 0 || !out_spans || max_spans == 0) return 0;
    size_t count = 0;

    for (size_t i = 0; i < NATIVE_RULES_COUNT; i++) {
        if ((active_mask & g_native_rules[i].flag) == 0 || !g_native_rules[i].jit) continue;
        pcre2_match_data* md = pcre2_match_data_create_from_pattern(g_native_rules[i].jit, NULL);
        size_t off = 0;
        while (off < text_len && count < max_spans) {
            int rc = pcre2_jit_match(g_native_rules[i].jit, (PCRE2_SPTR)text, text_len, off, 0, md, NULL);
            if (rc < 0) break;
            PCRE2_SIZE* ov = pcre2_get_ovector_pointer(md);
            if (ov[0] == ov[1]) { off++; continue; }
            add_span(out_spans, &count, max_spans, ov[0], ov[1], g_native_rules[i].category, g_native_rules[i].rule_name, g_native_rules[i].priority, true, false);
            off = ov[1];
        }
        pcre2_match_data_free(md);
    }

    if (active_mask & DEID_FLAG_ADDRESS) {
        collect_addresses(text, text_len, out_spans, &count, max_spans);
    }
    if (active_mask & DEID_FLAG_PERSON) {
        collect_person_triples(text, text_len, out_spans, &count, max_spans);
    }

    return count;
}
