#include "secret_vault.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int vault_pool_init(SecretVaultPool* pool, size_t capacity) {
    if (!pool || capacity == 0) return -1;
    memset(pool, 0, sizeof(SecretVaultPool));

    pool->slots = (SecretVaultSlot*)calloc(capacity + 1, sizeof(SecretVaultSlot));
    if (!pool->slots) return -2;

    pool->capacity = capacity;
    if (pthread_mutex_init(&pool->lock, NULL) != 0) {
        free(pool->slots);
        pool->slots = NULL;
        return -3;
    }
    return 0;
}

void vault_pool_shutdown(SecretVaultPool* pool) {
    if (!pool || !pool->slots) return;
    pthread_mutex_lock(&pool->lock);
    explicit_bzero(pool->slots, (pool->capacity + 1) * sizeof(SecretVaultSlot));
    free(pool->slots);
    pool->slots = NULL;
    pool->capacity = 0;
    pthread_mutex_unlock(&pool->lock);
    pthread_mutex_destroy(&pool->lock);
}

uint64_t vault_alloc(SecretVaultPool* pool) {
    if (!pool || !pool->slots) return 0;
    pthread_mutex_lock(&pool->lock);
    for (size_t i = 1; i <= pool->capacity; i++) {
        if (!pool->slots[i].in_use) {
            explicit_bzero(&pool->slots[i], sizeof(SecretVaultSlot));
            pool->slots[i].in_use = true;
            pthread_mutex_unlock(&pool->lock);
            return (uint64_t)i;
        }
    }
    pthread_mutex_unlock(&pool->lock);
    return 0;
}

void vault_release(SecretVaultPool* pool, uint64_t vault_id) {
    if (!pool || !pool->slots || vault_id == 0 || vault_id > pool->capacity) return;
    pthread_mutex_lock(&pool->lock);
    explicit_bzero(&pool->slots[vault_id], sizeof(SecretVaultSlot));
    pthread_mutex_unlock(&pool->lock);
}

bool vault_has_entries(SecretVaultPool* pool, uint64_t vault_id) {
    if (!pool || !pool->slots || vault_id == 0 || vault_id > pool->capacity) return false;
    pthread_mutex_lock(&pool->lock);
    bool has = pool->slots[vault_id].in_use && (pool->slots[vault_id].count > 0);
    pthread_mutex_unlock(&pool->lock);
    return has;
}

const char* vault_store_or_get(
    SecretVaultPool* pool,
    uint64_t vault_id,
    const char* category,
    const char* original,
    size_t original_len
) {
    if (!pool || !pool->slots || vault_id == 0 || vault_id > pool->capacity || !category || !original) {
        return NULL;
    }
    if (original_len == 0 || original_len >= ORIGINAL_MAX_LEN) {
        return NULL;
    }

    pthread_mutex_lock(&pool->lock);
    SecretVaultSlot* slot = &pool->slots[vault_id];
    if (!slot->in_use) {
        pthread_mutex_unlock(&pool->lock);
        return NULL;
    }

    char prefix[24];
    snprintf(prefix, sizeof(prefix), "[%s_", category);
    size_t prefix_len = strlen(prefix);
    size_t cat_counter = 0;

    for (size_t i = 0; i < slot->count; i++) {
        if (slot->entries[i].original_len == original_len &&
            memcmp(slot->entries[i].original, original, original_len) == 0 &&
            strncmp(slot->entries[i].placeholder, prefix, prefix_len) == 0) {
            const char* existing = slot->entries[i].placeholder;
            pthread_mutex_unlock(&pool->lock);
            return existing;
        }
        if (strncmp(slot->entries[i].placeholder, prefix, prefix_len) == 0) {
            cat_counter++;
        }
    }

    if (slot->count >= MAX_SECRETS_PER_SLOT) {
        pthread_mutex_unlock(&pool->lock);
        return NULL;
    }

    VaultEntry* entry = &slot->entries[slot->count++];
    memcpy(entry->original, original, original_len);
    entry->original[original_len] = '\0';
    entry->original_len = original_len;

    snprintf(entry->placeholder, sizeof(entry->placeholder), "[%s_%zu]", category, cat_counter + 1);
    entry->placeholder_len = strlen(entry->placeholder);

    const char* created = entry->placeholder;
    pthread_mutex_unlock(&pool->lock);
    return created;
}

static char* replace_all_occurrences(
    const char* src,
    const char* needle,
    size_t needle_len,
    const char* repl,
    size_t repl_len
) {
    const char* pos = strstr(src, needle);
    if (!pos) return strdup(src);

    size_t count = 0;
    const char* scan = pos;
    while (scan) {
        count++;
        scan = strstr(scan + needle_len, needle);
    }

    size_t src_len = strlen(src);
    size_t out_len = src_len + count * (repl_len - needle_len);
    char* out = (char*)malloc(out_len + 1);
    if (!out) return NULL;

    char* dst = out;
    const char* cur = src;
    while ((pos = strstr(cur, needle)) != NULL) {
        size_t seg = (size_t)(pos - cur);
        memcpy(dst, cur, seg);
        dst += seg;
        memcpy(dst, repl, repl_len);
        dst += repl_len;
        cur = pos + needle_len;
    }
    strcpy(dst, cur);
    return out;
}

char* vault_unmask_stream(
    SecretVaultPool* pool,
    uint64_t vault_id,
    const char* chunk,
    bool is_final
) {
    if (!pool || !pool->slots || vault_id == 0 || vault_id > pool->capacity) {
        return strdup(chunk ? chunk : "");
    }

    pthread_mutex_lock(&pool->lock);
    SecretVaultSlot* slot = &pool->slots[vault_id];
    if (!slot->in_use) {
        pthread_mutex_unlock(&pool->lock);
        return strdup(chunk ? chunk : "");
    }

    size_t tail_len = strlen(slot->stream_tail);
    size_t chunk_len = chunk ? strlen(chunk) : 0;
    char* combined = (char*)malloc(tail_len + chunk_len + 1);
    if (!combined) {
        pthread_mutex_unlock(&pool->lock);
        return strdup("");
    }

    memcpy(combined, slot->stream_tail, tail_len);
    if (chunk_len > 0) {
        memcpy(combined + tail_len, chunk, chunk_len);
    }
    combined[tail_len + chunk_len] = '\0';
    slot->stream_tail[0] = '\0';

    for (size_t i = 0; i < slot->count; i++) {
        char* replaced = replace_all_occurrences(
            combined,
            slot->entries[i].placeholder,
            slot->entries[i].placeholder_len,
            slot->entries[i].original,
            slot->entries[i].original_len
        );
        if (replaced) {
            free(combined);
            combined = replaced;
        }
    }

    if (!is_final) {
        size_t clen = strlen(combined);
        size_t scan_start = (clen > (STREAM_TAIL_MAX_LEN - 1)) ? (clen - (STREAM_TAIL_MAX_LEN - 1)) : 0;
        char* open_bracket = strrchr(combined + scan_start, '[');
        if (open_bracket != NULL && strchr(open_bracket, ']') == NULL) {
            size_t hold_len = strlen(open_bracket);
            if (hold_len < sizeof(slot->stream_tail)) {
                memcpy(slot->stream_tail, open_bracket, hold_len + 1);
                *open_bracket = '\0';
            }
        }
    }

    pthread_mutex_unlock(&pool->lock);
    return combined;
}
