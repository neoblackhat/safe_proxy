#ifndef CONFIG_LOADER_H
#define CONFIG_LOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "safe_proxy.h"

#define MAX_PROFILES   32
#define MAX_BACKENDS   32
#define MAX_PIPELINES  32

typedef enum {
    POLICY_ACT_FORWARD   = 0,
    POLICY_ACT_ASK_HUMAN = 1,
    POLICY_ACT_BLOCK     = 2,
    POLICY_ACT_FALLBACK  = 3
} PolicyAction;

typedef struct {
    char name[64];
    uint64_t include_mask;
    uint64_t exclude_mask;
    uint64_t filter_mask;
    bool vault_restore;
    bool strict_audit;
} DeidProfileConfig;

typedef struct {
    char name[64];
    char url[256];
    char model[128];
    bool trusted;
} BackendConfig;

typedef struct {
    char name[64];
    char profile_name[64];
    float guard_block_score;
    float guard_human_score;
    char default_backend[64];
    char cloud_backend[64];
    size_t auto_route_cloud_len;
    int on_deid_review;
    int on_deid_fail;
    char fallback_backend[64];
} PipelineConfig;

typedef struct {
    int threads_per_session;
    size_t max_seq_len;
    size_t vault_slots;

    char guard_onnx[256];
    char guard_tokenizer[256];
    char ner_onnx[256];
    char ner_tokenizer[256];
    char router_onnx[256];
    char router_tokenizer[256];

    DeidProfileConfig profiles[MAX_PROFILES];
    size_t profile_count;

    BackendConfig backends[MAX_BACKENDS];
    size_t backend_count;

    PipelineConfig pipelines[MAX_PIPELINES];
    size_t pipeline_count;
} RuntimeConfig;

int config_load_all(RuntimeConfig* cfg, const char* proxy_ini_path, const char* profiles_ini_path);
uint64_t config_parse_tag_csv(const char* csv);

const DeidProfileConfig* config_find_profile(const RuntimeConfig* cfg, const char* name);
const BackendConfig* config_find_backend(const RuntimeConfig* cfg, const char* name);
const PipelineConfig* config_find_pipeline(const RuntimeConfig* cfg, const char* name);

#endif
