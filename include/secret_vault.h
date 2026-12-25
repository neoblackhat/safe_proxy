#ifndef SECRET_VAULT_H
#define SECRET_VAULT_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_SECRETS_PER_SLOT 64
#define PLACEHOLDER_MAX_LEN  32
#define ORIGINAL_MAX_LEN     512
#define STREAM_TAIL_MAX_LEN  32

typedef struct {
    char placeholder[PLACEHOLDER_MAX_LEN];
    char original[ORIGINAL_MAX_LEN];
    size_t placeholder_len;
    size_t original_len;
} VaultEntry;

typedef struct {
    bool in_use;
    size_t count;
    VaultEntry entries[MAX_SECRETS_PER_SLOT];
    char stream_tail[STREAM_TAIL_MAX_LEN];
} SecretVaultSlot;

typedef struct {
    SecretVaultSlot* slots;
    size_t capacity;
    pthread_mutex_t lock;
} SecretVaultPool;

int vault_pool_init(SecretVaultPool* pool, size_t capacity);
void vault_pool_shutdown(SecretVaultPool* pool);

uint64_t vault_alloc(SecretVaultPool* pool);
void vault_release(SecretVaultPool* pool, uint64_t vault_id);
bool vault_has_entries(SecretVaultPool* pool, uint64_t vault_id);

const char* vault_store_or_get(
    SecretVaultPool* pool,
    uint64_t vault_id,
    const char* category,
    const char* original,
    size_t original_len
);

char* vault_unmask_stream(
    SecretVaultPool* pool,
    uint64_t vault_id,
    const char* chunk,
    bool is_final
);

#endif
