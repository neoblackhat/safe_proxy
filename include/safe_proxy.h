#ifndef SAFE_PROXY_H
#define SAFE_PROXY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PROXY_FORWARD_LLM = 1,
    PROXY_ASK_HUMAN   = 2,
    PROXY_BLOCK       = 3
} ProxyDirective;

typedef enum {
    AUDIT_PASS   = 0,
    AUDIT_REVIEW = 1,
    AUDIT_FAIL   = 2
} AuditStatus;

#define DEID_FLAG_NONE     ((uint64_t)0)
#define DEID_FLAG_PERSON   ((uint64_t)1 << 0)
#define DEID_FLAG_ADDRESS  ((uint64_t)1 << 1)
#define DEID_FLAG_PHONE    ((uint64_t)1 << 2)
#define DEID_FLAG_EMAIL    ((uint64_t)1 << 3)
#define DEID_FLAG_SNILS    ((uint64_t)1 << 4)
#define DEID_FLAG_INN      ((uint64_t)1 << 5)
#define DEID_FLAG_OMS      ((uint64_t)1 << 6)
#define DEID_FLAG_PASSPORT ((uint64_t)1 << 7)
#define DEID_FLAG_DATE     ((uint64_t)1 << 8)
#define DEID_FLAG_ID       ((uint64_t)1 << 9)
#define DEID_FLAG_SECRETS  ((uint64_t)1 << 10)
#define DEID_FLAG_NER_PER  ((uint64_t)1 << 11)
#define DEID_FLAG_NER_LOC  ((uint64_t)1 << 12)
#define DEID_FLT_ICD10     ((uint64_t)1 << 32)
#define DEID_FLT_MED_STOP  ((uint64_t)1 << 33)
#define DEID_FLT_LOC_STOP  ((uint64_t)1 << 34)

typedef struct {
    int directive;
    int audit_status;
    int http_status;
    int need_stream_unmask;
    float guard_score;
    uint64_t active_mask;
    char target_url[256];
    char target_model[128];
    char audit_reason[256];
    char* out_payload;
    uint64_t vault_id;
} ProxyDecision;

int proxy_init(const char* proxy_ini_path, const char* profiles_ini_path);
int proxy_reload(const char* proxy_ini_path, const char* profiles_ini_path);
void proxy_shutdown(void);

ProxyDecision* proxy_inspect_ingress(
    const char* raw_json,
    size_t raw_len,
    const char* pipeline_name,
    const char* profile_name,
    const char* override_include,
    const char* override_exclude
);

char* proxy_unmask_egress(uint64_t vault_id, const char* chunk, int is_final);

void proxy_free_str(char* str);
void proxy_free_decision(ProxyDecision* decision);

#ifdef __cplusplus
}
#endif

#endif
