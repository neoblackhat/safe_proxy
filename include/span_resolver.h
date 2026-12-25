#ifndef SPAN_RESOLVER_H
#define SPAN_RESOLVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "deid_ru_algos.h"
#include "secret_vault.h"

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
);

#endif
