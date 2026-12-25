#ifndef DEID_RU_ALGOS_H
#define DEID_RU_ALGOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "safe_proxy.h"

#define MAX_DEID_SPANS 1024

typedef struct {
    size_t start;
    size_t end;
    char category[16];
    char rule[32];
    int priority;
    bool is_regex;
    bool is_structured_address;
} DeidSpan;

int deid_algos_init(void);
void deid_algos_shutdown(void);

bool deid_is_icd10(const char* str, size_t len);
bool deid_is_medical_stopword(const char* str, size_t len);
bool deid_is_anatomy_stopword(const char* str, size_t len);

size_t deid_collect_all_spans(
    uint64_t active_mask,
    const char* text,
    size_t text_len,
    DeidSpan* out_spans,
    size_t max_spans
);

#endif
