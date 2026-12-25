#ifndef NATIVE_RULES_H
#define NATIVE_RULES_H

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "safe_proxy.h"

#define PRIO_LABELED_ID  (-1)
#define PRIO_LABELED      0
#define PRIO_EXPLICIT     1
#define PRIO_ADDRESS      2
#define PRIO_DATE         3
#define PRIO_NER_PERSON   4
#define PRIO_NER_LOC      5

typedef struct {
    const char* rule_name;
    const char* category;
    uint64_t flag;
    int priority;
    bool is_hard_fail;
    const char* pattern;
    pcre2_code* jit;
} NativeRule;

static NativeRule g_native_rules[] = {
    {"patient_id_field", "ID",       DEID_FLAG_ID,       PRIO_LABELED_ID, true,  "(?i)\\b(?:пациент|карта|история болезни)\\s*(?:№\\s*)?\\d+\\b", NULL},
    {"patient_field",    "PERSON",   DEID_FLAG_PERSON,   PRIO_LABELED,    true,  "(?i)\\b(?:пациент|фамилия|имя|отчество|врач)[:\\s]+\\K\\K\\K(?:[А-ЯЁ][а-яё\\-]+(?:\\s+[А-ЯЁ][а-яё\\-]+){1,2}|[А-ЯЁ][а-яё\\-]+\\s+[А-ЯЁ]\\.[\\s]?[А-ЯЁ]?\\.|[А-ЯЁ]\\.[\\s]?[А-ЯЁ]?\\.\\s*[А-ЯЁ][а-яё\\-]+)", NULL},
    {"inn_labeled",      "INN",      DEID_FLAG_INN,      PRIO_LABELED,    true,  "(?i)\\bИНН[:\\s]+\\d{10,12}\\b", NULL},
    {"oms_labeled",      "OMS",      DEID_FLAG_OMS,      PRIO_LABELED,    true,  "(?i)\\b(?:ОМС|полис)[:\\s]+\\d{16}\\b", NULL},
    {"passport_labeled", "PASSPORT", DEID_FLAG_PASSPORT, PRIO_LABELED,    true,  "(?i)\\bпаспорт[:\\s]+\\d{4}\\s?\\d{6}\\b", NULL},

    {"person_init_1",    "PERSON",   DEID_FLAG_PERSON,   PRIO_EXPLICIT,   true,  "\\b[А-ЯЁ][а-яё\\-]+\\s+[А-ЯЁ]\\.\\s?[А-ЯЁ]\\.", NULL},
    {"person_init_2",    "PERSON",   DEID_FLAG_PERSON,   PRIO_EXPLICIT,   true,  "\\b[А-ЯЁ]\\.\\s?[А-ЯЁ]\\.\\s+[А-ЯЁ][а-яё\\-]+", NULL},
    {"person_init_3",    "PERSON",   DEID_FLAG_PERSON,   PRIO_EXPLICIT,   true,  "\\b[А-ЯЁ]\\.\\s+[А-ЯЁ][а-яё\\-]+", NULL},
    {"phone_ru",         "PHONE",    DEID_FLAG_PHONE,    PRIO_EXPLICIT,   true,  "(?<!\\d)(?:\\+7|8)[\\s\\-]?\\(?\\d{3}\\)?[\\s\\-]?\\d{3}[\\s\\-]?\\d{2}[\\s\\-]?\\d{2}(?!\\d)", NULL},
    {"email",            "EMAIL",    DEID_FLAG_EMAIL,    PRIO_EXPLICIT,   true,  "\\b[\\w\\.\\-]+@[\\w\\.\\-]+\\.\\w+\\b", NULL},
    {"snils",            "SNILS",    DEID_FLAG_SNILS,    PRIO_EXPLICIT,   true,  "(?<!\\d)\\d{3}-\\d{3}-\\d{3}\\s?\\d{2}(?!\\d)", NULL},
    {"api_secrets",      "SECRET",   DEID_FLAG_SECRETS,  PRIO_EXPLICIT,   true,  "(?:sk-[a-zA-Z0-9_\\-]{20,}|ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]+ PRIVATE KEY-----)", NULL},

    {"date_num",         "DATE",     DEID_FLAG_DATE,     PRIO_DATE,       true,  "(?<!\\d)\\d{2}[\\.\\-]\\d{2}[\\.\\-]\\d{4}(?!\\d)", NULL},
    {"date_words",       "DATE",     DEID_FLAG_DATE,     PRIO_DATE,       true,  "(?i)\\b\\d{1,2}\\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)\\s+\\d{4}\\b", NULL},
};

#define NATIVE_RULES_COUNT (sizeof(g_native_rules) / sizeof(g_native_rules[0]))

static inline int native_rules_compile_all(void) {
    int err = 0;
    PCRE2_SIZE off = 0;
    for (size_t i = 0; i < NATIVE_RULES_COUNT; i++) {
        if (g_native_rules[i].jit != NULL) continue;
        pcre2_code* re = pcre2_compile(
            (PCRE2_SPTR)g_native_rules[i].pattern,
            PCRE2_ZERO_TERMINATED,
            PCRE2_UTF | PCRE2_UCP,
            &err,
            &off,
            NULL
        );
        if (!re) return -(int)(i + 1);
        pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
        g_native_rules[i].jit = re;
    }
    return 0;
}

static inline void native_rules_free_all(void) {
    for (size_t i = 0; i < NATIVE_RULES_COUNT; i++) {
        if (g_native_rules[i].jit != NULL) {
            pcre2_code_free(g_native_rules[i].jit);
            g_native_rules[i].jit = NULL;
        }
    }
}

#endif
