#include "config_loader.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALL_ENTITY_FLAGS ( \
    DEID_FLAG_PERSON | DEID_FLAG_ADDRESS | DEID_FLAG_PHONE | DEID_FLAG_EMAIL | \
    DEID_FLAG_SNILS | DEID_FLAG_INN | DEID_FLAG_OMS | DEID_FLAG_PASSPORT | \
    DEID_FLAG_DATE | DEID_FLAG_ID | DEID_FLAG_SECRETS | DEID_FLAG_NER_PER | DEID_FLAG_NER_LOC \
)

static char* trim_inplace(char* str) {
    while (*str && isspace((unsigned char)*str)) str++;
    if (*str == '\0') return str;
    char* end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) {
        *end-- = '\0';
    }
    return str;
}

static void strip_inline_comment(char* str) {
    for (size_t i = 0; str[i] != '\0'; i++) {
        if ((str[i] == '#' || str[i] == ';') && (i == 0 || isspace((unsigned char)str[i - 1]))) {
            str[i] = '\0';
            break;
        }
    }
}

static bool parse_bool(const char* val) {
    if (!val) return false;
    return (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0 || strcasecmp(val, "yes") == 0);
}

static int parse_policy_action(const char* val, char* out_backend, size_t out_sz) {
    if (!val) return POLICY_ACT_FORWARD;
    if (strcasecmp(val, "forward") == 0) return POLICY_ACT_FORWARD;
    if (strcasecmp(val, "ask_human") == 0) return POLICY_ACT_ASK_HUMAN;
    if (strcasecmp(val, "block") == 0) return POLICY_ACT_BLOCK;

    if (out_backend && out_sz > 0) {
        strncpy(out_backend, val, out_sz - 1);
        out_backend[out_sz - 1] = '\0';
    }
    return POLICY_ACT_FALLBACK;
}

uint64_t config_parse_tag_csv(const char* csv) {
    uint64_t mask = 0;
    if (!csv || !*csv) return 0;

    char buf[1024];
    strncpy(buf, csv, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char* saveptr = NULL;
    char* tok = strtok_r(buf, ", \t\r\n", &saveptr);
    while (tok) {
        if (strcasecmp(tok, "ALL") == 0) mask |= ALL_ENTITY_FLAGS;
        else if (strcasecmp(tok, "NONE") == 0) mask |= 0;
        else if (strcasecmp(tok, "PERSON") == 0) mask |= DEID_FLAG_PERSON;
        else if (strcasecmp(tok, "ADDRESS") == 0) mask |= DEID_FLAG_ADDRESS;
        else if (strcasecmp(tok, "PHONE") == 0) mask |= DEID_FLAG_PHONE;
        else if (strcasecmp(tok, "EMAIL") == 0) mask |= DEID_FLAG_EMAIL;
        else if (strcasecmp(tok, "SNILS") == 0) mask |= DEID_FLAG_SNILS;
        else if (strcasecmp(tok, "INN") == 0) mask |= DEID_FLAG_INN;
        else if (strcasecmp(tok, "OMS") == 0) mask |= DEID_FLAG_OMS;
        else if (strcasecmp(tok, "PASSPORT") == 0) mask |= DEID_FLAG_PASSPORT;
        else if (strcasecmp(tok, "DATE") == 0) mask |= DEID_FLAG_DATE;
        else if (strcasecmp(tok, "ID") == 0) mask |= DEID_FLAG_ID;
        else if (strcasecmp(tok, "SECRETS") == 0) mask |= DEID_FLAG_SECRETS;
        else if (strcasecmp(tok, "NER_PER") == 0) mask |= DEID_FLAG_NER_PER;
        else if (strcasecmp(tok, "NER_LOC") == 0) mask |= DEID_FLAG_NER_LOC;
        else if (strcasecmp(tok, "ICD10") == 0) mask |= DEID_FLT_ICD10;
        else if (strcasecmp(tok, "MED_STOPWORDS") == 0) mask |= DEID_FLT_MED_STOP;
        else if (strcasecmp(tok, "ANATOMY_STOPWORDS") == 0) mask |= DEID_FLT_LOC_STOP;

        tok = strtok_r(NULL, ", \t\r\n", &saveptr);
    }
    return mask;
}

static DeidProfileConfig* get_or_add_profile(RuntimeConfig* cfg, const char* name) {
    for (size_t i = 0; i < cfg->profile_count; i++) {
        if (strcmp(cfg->profiles[i].name, name) == 0) return &cfg->profiles[i];
    }
    if (cfg->profile_count >= MAX_PROFILES) return NULL;
    DeidProfileConfig* p = &cfg->profiles[cfg->profile_count++];
    memset(p, 0, sizeof(DeidProfileConfig));
    strncpy(p->name, name, sizeof(p->name) - 1);
    return p;
}

static BackendConfig* get_or_add_backend(RuntimeConfig* cfg, const char* name) {
    for (size_t i = 0; i < cfg->backend_count; i++) {
        if (strcmp(cfg->backends[i].name, name) == 0) return &cfg->backends[i];
    }
    if (cfg->backend_count >= MAX_BACKENDS) return NULL;
    BackendConfig* b = &cfg->backends[cfg->backend_count++];
    memset(b, 0, sizeof(BackendConfig));
    strncpy(b->name, name, sizeof(b->name) - 1);
    return b;
}

static PipelineConfig* get_or_add_pipeline(RuntimeConfig* cfg, const char* name) {
    for (size_t i = 0; i < cfg->pipeline_count; i++) {
        if (strcmp(cfg->pipelines[i].name, name) == 0) return &cfg->pipelines[i];
    }
    if (cfg->pipeline_count >= MAX_PIPELINES) return NULL;
    PipelineConfig* pl = &cfg->pipelines[cfg->pipeline_count++];
    memset(pl, 0, sizeof(PipelineConfig));
    strncpy(pl->name, name, sizeof(pl->name) - 1);
    pl->guard_block_score = 0.80f;
    pl->guard_human_score = 0.45f;
    return pl;
}

static int parse_profiles_file(RuntimeConfig* cfg, const char* path) {
    FILE* f = fopen(path, "r");
    if (!f) return -1;

    char line[1024];
    DeidProfileConfig* cur = NULL;

    while (fgets(line, sizeof(line), f)) {
        strip_inline_comment(line);
        char* s = trim_inplace(line);
        if (*s == '\0') continue;

        if (*s == '[') {
            char* end = strchr(s, ']');
            if (!end) continue;
            *end = '\0';
            if (strncmp(s + 1, "profile:", 8) == 0) {
                cur = get_or_add_profile(cfg, trim_inplace(s + 9));
            } else {
                cur = NULL;
            }
            continue;
        }

        if (!cur) continue;
        char* eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char* key = trim_inplace(s);
        char* val = trim_inplace(eq + 1);

        if (strcmp(key, "include") == 0) {
            cur->include_mask = config_parse_tag_csv(val);
        } else if (strcmp(key, "exclude") == 0) {
            cur->exclude_mask = config_parse_tag_csv(val);
        } else if (strcmp(key, "filters") == 0) {
            cur->filter_mask = config_parse_tag_csv(val);
        } else if (strcmp(key, "vault_restore") == 0) {
            cur->vault_restore = parse_bool(val);
        } else if (strcmp(key, "strict_audit") == 0) {
            cur->strict_audit = parse_bool(val);
        }
    }

    fclose(f);
    return 0;
}

static int parse_proxy_file(RuntimeConfig* cfg, const char* path) {
    FILE* f = fopen(path, "r");
    if (!f) return -1;

    char line[1024];
    char section[128] = {0};

    while (fgets(line, sizeof(line), f)) {
        strip_inline_comment(line);
        char* s = trim_inplace(line);
        if (*s == '\0') continue;

        if (*s == '[') {
            char* end = strchr(s, ']');
            if (!end) continue;
            *end = '\0';
            strncpy(section, trim_inplace(s + 1), sizeof(section) - 1);
            section[sizeof(section) - 1] = '\0';
            continue;
        }

        char* eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char* key = trim_inplace(s);
        char* val = trim_inplace(eq + 1);

        if (strcmp(section, "engine") == 0) {
            if (strcmp(key, "threads_per_session") == 0) cfg->threads_per_session = atoi(val);
            else if (strcmp(key, "max_seq_len") == 0) cfg->max_seq_len = (size_t)strtoull(val, NULL, 10);
            else if (strcmp(key, "vault_slots") == 0) cfg->vault_slots = (size_t)strtoull(val, NULL, 10);
        } else if (strcmp(section, "models") == 0) {
            if (strcmp(key, "guard_onnx") == 0) strncpy(cfg->guard_onnx, val, sizeof(cfg->guard_onnx) - 1);
            else if (strcmp(key, "guard_tokenizer") == 0) strncpy(cfg->guard_tokenizer, val, sizeof(cfg->guard_tokenizer) - 1);
            else if (strcmp(key, "ner_onnx") == 0) strncpy(cfg->ner_onnx, val, sizeof(cfg->ner_onnx) - 1);
            else if (strcmp(key, "ner_tokenizer") == 0) strncpy(cfg->ner_tokenizer, val, sizeof(cfg->ner_tokenizer) - 1);
            else if (strcmp(key, "router_onnx") == 0) strncpy(cfg->router_onnx, val, sizeof(cfg->router_onnx) - 1);
            else if (strcmp(key, "router_tokenizer") == 0) strncpy(cfg->router_tokenizer, val, sizeof(cfg->router_tokenizer) - 1);
        } else if (strncmp(section, "backend:", 8) == 0) {
            BackendConfig* b = get_or_add_backend(cfg, section + 8);
            if (!b) continue;
            if (strcmp(key, "url") == 0) strncpy(b->url, val, sizeof(b->url) - 1);
            else if (strcmp(key, "model") == 0) strncpy(b->model, val, sizeof(b->model) - 1);
            else if (strcmp(key, "trusted") == 0) b->trusted = parse_bool(val);
        } else if (strncmp(section, "pipeline:", 9) == 0) {
            PipelineConfig* pl = get_or_add_pipeline(cfg, section + 9);
            if (!pl) continue;
            if (strcmp(key, "profile") == 0) strncpy(pl->profile_name, val, sizeof(pl->profile_name) - 1);
            else if (strcmp(key, "guard_block_score") == 0) pl->guard_block_score = strtof(val, NULL);
            else if (strcmp(key, "guard_human_score") == 0) pl->guard_human_score = strtof(val, NULL);
            else if (strcmp(key, "default_backend") == 0) strncpy(pl->default_backend, val, sizeof(pl->default_backend) - 1);
            else if (strcmp(key, "cloud_backend") == 0) strncpy(pl->cloud_backend, val, sizeof(pl->cloud_backend) - 1);
            else if (strcmp(key, "auto_route_cloud_len") == 0) pl->auto_route_cloud_len = (size_t)strtoull(val, NULL, 10);
            else if (strcmp(key, "on_deid_review") == 0) pl->on_deid_review = parse_policy_action(val, NULL, 0);
            else if (strcmp(key, "on_deid_fail") == 0) pl->on_deid_fail = parse_policy_action(val, pl->fallback_backend, sizeof(pl->fallback_backend));
        }
    }

    fclose(f);
    return 0;
}

int config_load_all(RuntimeConfig* cfg, const char* proxy_ini_path, const char* profiles_ini_path) {
    if (!cfg) return -1;
    memset(cfg, 0, sizeof(RuntimeConfig));
    cfg->threads_per_session = 2;
    cfg->max_seq_len = 512;
    cfg->vault_slots = 256;

    if (profiles_ini_path && parse_profiles_file(cfg, profiles_ini_path) != 0) {
        return -2;
    }
    if (proxy_ini_path && parse_proxy_file(cfg, proxy_ini_path) != 0) {
        return -3;
    }
    return 0;
}

const DeidProfileConfig* config_find_profile(const RuntimeConfig* cfg, const char* name) {
    if (!cfg || !name) return NULL;
    for (size_t i = 0; i < cfg->profile_count; i++) {
        if (strcmp(cfg->profiles[i].name, name) == 0) return &cfg->profiles[i];
    }
    return NULL;
}

const BackendConfig* config_find_backend(const RuntimeConfig* cfg, const char* name) {
    if (!cfg || !name) return NULL;
    for (size_t i = 0; i < cfg->backend_count; i++) {
        if (strcmp(cfg->backends[i].name, name) == 0) return &cfg->backends[i];
    }
    return NULL;
}

const PipelineConfig* config_find_pipeline(const RuntimeConfig* cfg, const char* name) {
    if (!cfg || !name) return NULL;
    for (size_t i = 0; i < cfg->pipeline_count; i++) {
        if (strcmp(cfg->pipelines[i].name, name) == 0) return &cfg->pipelines[i];
    }
    return NULL;
}
