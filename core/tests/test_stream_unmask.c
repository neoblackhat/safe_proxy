#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "secret_vault.h"

static void append_and_free(char* dst, size_t dst_cap, char* chunk) {
    assert(chunk != NULL);
    size_t cur = strlen(dst);
    size_t add = strlen(chunk);
    assert(cur + add + 1 < dst_cap);
    memcpy(dst + cur, chunk, add + 1);
    free(chunk);
}

static void test_byte_by_byte_streaming(void) {
    SecretVaultPool pool;
    assert(vault_pool_init(&pool, 8) == 0);
    uint64_t vid = vault_alloc(&pool);
    assert(vid > 0);

    const char* fio = "Иванов Иван Иванович";
    const char* phone = "+7 (928) 555-44-33";
    const char* secret = "sk-proj-abcdef1234567890xyz";

    assert(vault_store_or_get(&pool, vid, "PERSON", fio, strlen(fio)) != NULL);
    assert(vault_store_or_get(&pool, vid, "PHONE", phone, strlen(phone)) != NULL);
    assert(vault_store_or_get(&pool, vid, "SECRET", secret, strlen(secret)) != NULL);

    const char* masked_stream =
        "data: {\"delta\":\"Пациент [PERSON_1] (тел. [PHONE_1]) использует ключ [SECRET_1] и снова [PERSON_1].\"}\n\n";
    const char* expected =
        "data: {\"delta\":\"Пациент Иванов Иван Иванович (тел. +7 (928) 555-44-33) использует ключ sk-proj-abcdef1234567890xyz и снова Иванов Иван Иванович.\"}\n\n";

    char assembled[2048] = {0};
    size_t total_len = strlen(masked_stream);


    for (size_t i = 0; i < total_len; i++) {
        char single[2] = {masked_stream[i], '\0'};
        bool is_last = (i + 1 == total_len);
        char* out = vault_unmask_stream(&pool, vid, single, is_last);
        append_and_free(assembled, sizeof(assembled), out);
    }

    assert(strcmp(assembled, expected) == 0);

    vault_release(&pool, vid);
    vault_pool_shutdown(&pool);
    printf("[OK] test_byte_by_byte_streaming\n");
}

static void test_code_brackets_and_false_starts(void) {
    SecretVaultPool pool;
    assert(vault_pool_init(&pool, 4) == 0);
    uint64_t vid = vault_alloc(&pool);

    const char* key = "ghp_0123456789abcdef0123456789abcdef0123";
    assert(vault_store_or_get(&pool, vid, "SECRET", key, strlen(key)) != NULL);

    char assembled[1024] = {0};


    append_and_free(assembled, sizeof(assembled), vault_unmask_stream(&pool, vid, "items[0] = \"[", false));
    append_and_free(assembled, sizeof(assembled), vault_unmask_stream(&pool, vid, "SECRET_1]\"; // [INFO] arr[i", false));
    append_and_free(assembled, sizeof(assembled), vault_unmask_stream(&pool, vid, "] = 42;", true));

    const char* expected = "items[0] = \"ghp_0123456789abcdef0123456789abcdef0123\"; // [INFO] arr[i] = 42;";
    assert(strcmp(assembled, expected) == 0);

    vault_release(&pool, vid);
    vault_pool_shutdown(&pool);
    printf("[OK] test_code_brackets_and_false_starts\n");
}

static void test_truncated_stream_flush_and_zeroize(void) {
    SecretVaultPool pool;
    assert(vault_pool_init(&pool, 4) == 0);
    uint64_t vid = vault_alloc(&pool);

    const char* key = "sk-secret-value-9999999999";
    assert(vault_store_or_get(&pool, vid, "SECRET", key, strlen(key)) != NULL);


    char* p1 = vault_unmask_stream(&pool, vid, "Partial tag: [SEC", false);
    assert(strcmp(p1, "Partial tag: ") == 0);
    free(p1);


    char* p2 = vault_unmask_stream(&pool, vid, "", true);
    assert(strcmp(p2, "[SEC") == 0);
    free(p2);


    vault_release(&pool, vid);
    char* after_release = vault_unmask_stream(&pool, vid, "Leak check: [SECRET_1]", true);
    assert(strcmp(after_release, "Leak check: [SECRET_1]") == 0);
    free(after_release);

    vault_pool_shutdown(&pool);
    printf("[OK] test_truncated_stream_flush_and_zeroize\n");
}

int main(void) {
    test_byte_by_byte_streaming();
    test_code_brackets_and_false_starts();
    test_truncated_stream_flush_and_zeroize();
    printf("ALL STREAM UNMASK TESTS PASSED!\n");
    return 0;
}
