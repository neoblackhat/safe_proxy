#include "onnx_runner.h"

#include <math.h>
#include <onnxruntime_c_api.h>
#include <stdlib.h>
#include <string.h>
#include "yyjson.h"

#define PRIO_NER_PERSON 4
#define PRIO_NER_LOC    5
#define PRIO_NER_OTHER  6

static const OrtApi* g_ort = NULL;
#define ORT_IGNORE(expr) do { OrtStatus* _st = (expr); if (_st != NULL) g_ort->ReleaseStatus(_st); } while (0)

static void parse_ner_labels_from_config(OnnxModelSlot* slot, const char* onnx_path) {
    char cfg_path[320];
    strncpy(cfg_path, onnx_path, sizeof(cfg_path) - 1);
    cfg_path[sizeof(cfg_path) - 1] = '\0';

    char* slash = strrchr(cfg_path, '/');
    if (slash) {
        strcpy(slash + 1, "config.json");
    } else {
        strcpy(cfg_path, "config.json");
    }

    yyjson_doc* doc = yyjson_read_file(cfg_path, 0, NULL, NULL);
    if (!doc) return;

    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* id2label = yyjson_obj_get(root, "id2label");
    if (id2label && yyjson_is_obj(id2label)) {
        size_t max_id = 0;
        yyjson_obj_iter iter;
        yyjson_obj_iter_init(id2label, &iter);
        yyjson_val* k;
        while ((k = yyjson_obj_iter_next(&iter))) {
            size_t id = (size_t)strtoull(yyjson_get_str(k), NULL, 10);
            if (id + 1 > max_id) max_id = id + 1;
        }

        if (max_id > 0 && max_id <= 64) {
            slot->label_names = (char**)calloc(max_id, sizeof(char*));
            slot->num_labels = max_id;
            yyjson_obj_iter_init(id2label, &iter);
            while ((k = yyjson_obj_iter_next(&iter))) {
                yyjson_val* v = yyjson_obj_iter_get_val(k);
                size_t id = (size_t)strtoull(yyjson_get_str(k), NULL, 10);
                const char* lbl = yyjson_get_str(v);
                if (id < max_id && lbl) {
                    slot->label_names[id] = strdup(lbl);
                }
            }
        }
    }
    yyjson_doc_free(doc);
}

static int load_model_slot(
    OrtEnv* env,
    OnnxModelSlot* slot,
    const char* onnx_path,
    const char* tok_path,
    int threads,
    bool load_labels
) {
    memset(slot, 0, sizeof(OnnxModelSlot));
    if (!onnx_path || !*onnx_path || !tok_path || !*tok_path) return -1;

    if (bpe_tokenizer_init(&slot->tokenizer, tok_path) != 0) {
        return -2;
    }

    OrtSessionOptions* opts = NULL;
    if (g_ort->CreateSessionOptions(&opts) != NULL) {
        bpe_tokenizer_free(&slot->tokenizer);
        return -3;
    }

    g_ort->SetIntraOpNumThreads(opts, threads > 0 ? threads : 2);
    g_ort->SetInterOpNumThreads(opts, 1);
    g_ort->SetSessionGraphOptimizationLevel(opts, ORT_ENABLE_ALL);

    OrtSession* sess = NULL;
    OrtStatus* st = g_ort->CreateSession(env, onnx_path, opts, &sess);
    g_ort->ReleaseSessionOptions(opts);

    if (st != NULL) {
        g_ort->ReleaseStatus(st);
        bpe_tokenizer_free(&slot->tokenizer);
        return -4;
    }

    slot->session = sess;
    if (load_labels) {
        parse_ner_labels_from_config(slot, onnx_path);
    }
    slot->ready = true;
    return 0;
}

static void free_model_slot(OnnxModelSlot* slot) {
    if (!slot) return;
    if (slot->session && g_ort) {
        g_ort->ReleaseSession((OrtSession*)slot->session);
        slot->session = NULL;
    }
    if (slot->label_names) {
        for (size_t i = 0; i < slot->num_labels; i++) {
            free(slot->label_names[i]);
        }
        free(slot->label_names);
        slot->label_names = NULL;
    }
    bpe_tokenizer_free(&slot->tokenizer);
    slot->ready = false;
}

int onnx_engine_init(OnnxEngine* eng, const RuntimeConfig* cfg) {
    if (!eng || !cfg) return -1;
    memset(eng, 0, sizeof(OnnxEngine));

    g_ort = OrtGetApiBase()->GetApi(ORT_API_VERSION);
    if (!g_ort) return -2;

    OrtEnv* env = NULL;
    if (g_ort->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "safe_proxy_ort", &env) != NULL) {
        return -3;
    }
    eng->env = env;

    OrtMemoryInfo* mem = NULL;
    if (g_ort->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &mem) != NULL) {
        g_ort->ReleaseEnv(env);
        return -4;
    }
    eng->mem_info = mem;
    eng->max_seq_len = (cfg->max_seq_len > 0 && cfg->max_seq_len <= 2048) ? cfg->max_seq_len : 512;

    load_model_slot(env, &eng->guard, cfg->guard_onnx, cfg->guard_tokenizer, cfg->threads_per_session, false);
    load_model_slot(env, &eng->ner, cfg->ner_onnx, cfg->ner_tokenizer, cfg->threads_per_session, true);
    load_model_slot(env, &eng->router, cfg->router_onnx, cfg->router_tokenizer, cfg->threads_per_session, false);

    return 0;
}

void onnx_engine_shutdown(OnnxEngine* eng) {
    if (!eng) return;
    free_model_slot(&eng->guard);
    free_model_slot(&eng->ner);
    free_model_slot(&eng->router);
    if (eng->mem_info && g_ort) {
        g_ort->ReleaseMemoryInfo((OrtMemoryInfo*)eng->mem_info);
        eng->mem_info = NULL;
    }
    if (eng->env && g_ort) {
        g_ort->ReleaseEnv((OrtEnv*)eng->env);
        eng->env = NULL;
    }
}

float onnx_run_guard(OnnxEngine* eng, const char* text) {
    if (!eng || !eng->guard.ready || !text || !*text) return 0.0f;

    size_t max_len = eng->max_seq_len;
    int64_t* ids = (int64_t*)malloc(max_len * sizeof(int64_t));
    int64_t* mask = (int64_t*)malloc(max_len * sizeof(int64_t));
    if (!ids || !mask) {
        free(ids);
        free(mask);
        return 0.0f;
    }

    size_t seq_len = bpe_tokenizer_encode(&eng->guard.tokenizer, text, ids, mask, NULL, max_len);
    if (seq_len == 0) {
        free(ids);
        free(mask);
        return 0.0f;
    }

    int64_t shape[2] = {1, (int64_t)seq_len};
    size_t bytes = seq_len * sizeof(int64_t);
    OrtValue* in_tensors[2] = {NULL, NULL};
    OrtMemoryInfo* mem = (OrtMemoryInfo*)eng->mem_info;

    g_ort->CreateTensorWithDataAsOrtValue(mem, ids, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[0]);
    g_ort->CreateTensorWithDataAsOrtValue(mem, mask, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[1]);

    const char* in_names[] = {"input_ids", "attention_mask"};
    const char* out_names[] = {"logits"};
    OrtValue* out_tensor = NULL;

    OrtStatus* st = g_ort->Run(
        (OrtSession*)eng->guard.session, NULL,
        in_names, (const OrtValue* const*)in_tensors, 2,
        out_names, 1, &out_tensor
    );

    float prob = 0.0f;
    if (st == NULL && out_tensor != NULL) {
        float* logits = NULL;
        g_ort->GetTensorMutableData(out_tensor, (void**)&logits);
        if (logits) {
            float m = (logits[0] > logits[1]) ? logits[0] : logits[1];
            float e0 = expf(logits[0] - m);
            float e1 = expf(logits[1] - m);
            prob = e1 / (e0 + e1);
        }
        g_ort->ReleaseValue(out_tensor);
    } else if (st != NULL) {
        g_ort->ReleaseStatus(st);
    }

    g_ort->ReleaseValue(in_tensors[0]);
    g_ort->ReleaseValue(in_tensors[1]);
    free(ids);
    free(mask);
    return prob;
}

static const char* map_ner_tag(const char* raw_label, uint64_t active_mask, int* out_prio) {
    if (!raw_label) return NULL;
    const char* core = raw_label;
    if ((core[0] == 'B' || core[0] == 'I') && core[1] == '-') {
        core += 2;
    }
    if (strcmp(core, "PER") == 0 || strcmp(core, "PERSON") == 0) {
        if ((active_mask & DEID_FLAG_NER_PER) == 0) return NULL;
        *out_prio = PRIO_NER_PERSON;
        return "PERSON";
    }
    if (strcmp(core, "LOC") == 0 || strcmp(core, "GPE") == 0 || strcmp(core, "FAC") == 0) {
        if ((active_mask & DEID_FLAG_NER_LOC) == 0) return NULL;
        *out_prio = PRIO_NER_LOC;
        return "LOC";
    }
    return NULL;
}

size_t onnx_run_ner(
    OnnxEngine* eng,
    const char* text,
    uint64_t active_mask,
    DeidSpan* out_spans,
    size_t max_spans
) {
    if (!eng || !eng->ner.ready || !text || !*text || !out_spans || max_spans == 0) return 0;

    size_t max_len = eng->max_seq_len;
    int64_t* ids = (int64_t*)malloc(max_len * sizeof(int64_t));
    int64_t* mask = (int64_t*)malloc(max_len * sizeof(int64_t));
    TokenOffset* offsets = (TokenOffset*)malloc(max_len * sizeof(TokenOffset));
    if (!ids || !mask || !offsets) {
        free(ids);
        free(mask);
        free(offsets);
        return 0;
    }

    size_t seq_len = bpe_tokenizer_encode(&eng->ner.tokenizer, text, ids, mask, offsets, max_len);
    if (seq_len < 3) {
        free(ids);
        free(mask);
        free(offsets);
        return 0;
    }

    int64_t shape[2] = {1, (int64_t)seq_len};
    size_t bytes = seq_len * sizeof(int64_t);
    OrtValue* in_tensors[2] = {NULL, NULL};
    OrtMemoryInfo* mem = (OrtMemoryInfo*)eng->mem_info;

    g_ort->CreateTensorWithDataAsOrtValue(mem, ids, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[0]);
    g_ort->CreateTensorWithDataAsOrtValue(mem, mask, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[1]);

    const char* in_names[] = {"input_ids", "attention_mask"};
    const char* out_names[] = {"logits"};
    OrtValue* out_tensor = NULL;

    OrtStatus* st = g_ort->Run(
        (OrtSession*)eng->ner.session, NULL,
        in_names, (const OrtValue* const*)in_tensors, 2,
        out_names, 1, &out_tensor
    );

    size_t added = 0;
        if (st == NULL && out_tensor != NULL) {
        OrtTensorTypeAndShapeInfo* info = NULL;
        ORT_IGNORE(g_ort->GetTensorTypeAndShape(out_tensor, &info));
        int64_t out_dims[3] = {0, 0, 0};
        g_ort->GetDimensions(info, out_dims, 3);
        g_ort->ReleaseTensorTypeAndShapeInfo(info);

        size_t num_classes = (size_t)out_dims[2];
        float* logits = NULL;
        g_ort->GetTensorMutableData(out_tensor, (void**)&logits);

        size_t cur_s = 0, cur_e = 0;
        const char* cur_cat = NULL;
        int cur_prio = PRIO_NER_OTHER;

        for (size_t t = 1; t < seq_len - 1 && added < max_spans; t++) {
            float* row = logits + (t * num_classes);
            size_t best_cls = 0;
            float best_val = row[0];
            for (size_t c = 1; c < num_classes; c++) {
                if (row[c] > best_val) {
                    best_val = row[c];
                    best_cls = c;
                }
            }

            float sum_exp = 0.0f;
            for (size_t c = 0; c < num_classes; c++) {
                sum_exp += expf(row[c] - best_val);
            }
            float conf = 1.0f / sum_exp;

            const char* raw_lbl = (eng->ner.label_names && best_cls < eng->ner.num_labels)
                ? eng->ner.label_names[best_cls]
                : NULL;
            int prio = PRIO_NER_OTHER;
            const char* mapped = (conf >= 0.70f) ? map_ner_tag(raw_lbl, active_mask, &prio) : NULL;
            bool is_begin = (raw_lbl && raw_lbl[0] == 'B' && raw_lbl[1] == '-');

            if (mapped && cur_cat && strcmp(mapped, cur_cat) == 0 && !is_begin && offsets[t].start <= cur_e + 1) {
                cur_e = offsets[t].end;
            } else {
                if (cur_cat && cur_e > cur_s) {
                    size_t slen = cur_e - cur_s;
                    bool skip = false;
                    if ((active_mask & DEID_FLT_ICD10) && deid_is_icd10(text + cur_s, slen)) skip = true;
                    if (!skip && (active_mask & DEID_FLT_MED_STOP) && deid_is_medical_stopword(text + cur_s, slen)) skip = true;
                    if (!skip && (active_mask & DEID_FLT_LOC_STOP) && strcmp(cur_cat, "LOC") == 0 && deid_is_anatomy_stopword(text + cur_s, slen)) skip = true;

                    if (!skip) {
                        DeidSpan* sp = &out_spans[added++];
                        sp->start = cur_s;
                        sp->end = cur_e;
                        sp->priority = cur_prio;
                        sp->is_regex = false;
                        sp->is_structured_address = false;
                        strncpy(sp->category, cur_cat, sizeof(sp->category) - 1);
                        sp->category[sizeof(sp->category) - 1] = '\0';
                        strncpy(sp->rule, cur_cat, sizeof(sp->rule) - 1);
                        sp->rule[sizeof(sp->rule) - 1] = '\0';
                    }
                }
                cur_cat = mapped;
                cur_s = offsets[t].start;
                cur_e = offsets[t].end;
                cur_prio = prio;
            }
        }

        if (cur_cat && cur_e > cur_s && added < max_spans) {
            size_t slen = cur_e - cur_s;
            bool skip = false;
            if ((active_mask & DEID_FLT_ICD10) && deid_is_icd10(text + cur_s, slen)) skip = true;
            if (!skip && (active_mask & DEID_FLT_MED_STOP) && deid_is_medical_stopword(text + cur_s, slen)) skip = true;
            if (!skip && (active_mask & DEID_FLT_LOC_STOP) && strcmp(cur_cat, "LOC") == 0 && deid_is_anatomy_stopword(text + cur_s, slen)) skip = true;

            if (!skip) {
                DeidSpan* sp = &out_spans[added++];
                sp->start = cur_s;
                sp->end = cur_e;
                sp->priority = cur_prio;
                sp->is_regex = false;
                sp->is_structured_address = false;
                strncpy(sp->category, cur_cat, sizeof(sp->category) - 1);
                sp->category[sizeof(sp->category) - 1] = '\0';
                strncpy(sp->rule, cur_cat, sizeof(sp->rule) - 1);
                sp->rule[sizeof(sp->rule) - 1] = '\0';
            }
        }

        g_ort->ReleaseValue(out_tensor);
    } else if (st != NULL) {
        g_ort->ReleaseStatus(st);
    }

    g_ort->ReleaseValue(in_tensors[0]);
    g_ort->ReleaseValue(in_tensors[1]);
    free(ids);
    free(mask);
    free(offsets);
    return added;
}

size_t onnx_run_embed(OnnxEngine* eng, const char* text, float* out_vec, size_t max_dim) {
    if (!eng || !eng->router.ready || !text || !*text || !out_vec || max_dim == 0) return 0;

    size_t max_len = eng->max_seq_len;
    int64_t* ids = (int64_t*)malloc(max_len * sizeof(int64_t));
    int64_t* mask = (int64_t*)malloc(max_len * sizeof(int64_t));
    if (!ids || !mask) {
        free(ids);
        free(mask);
        return 0;
    }

    size_t seq_len = bpe_tokenizer_encode(&eng->router.tokenizer, text, ids, mask, NULL, max_len);
    if (seq_len == 0) {
        free(ids);
        free(mask);
        return 0;
    }

    int64_t shape[2] = {1, (int64_t)seq_len};
    size_t bytes = seq_len * sizeof(int64_t);
    OrtValue* in_tensors[2] = {NULL, NULL};
    OrtMemoryInfo* mem = (OrtMemoryInfo*)eng->mem_info;

    g_ort->CreateTensorWithDataAsOrtValue(mem, ids, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[0]);
    g_ort->CreateTensorWithDataAsOrtValue(mem, mask, bytes, shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &in_tensors[1]);

    const char* in_names[] = {"input_ids", "attention_mask"};
    const char* out_names[] = {"last_hidden_state"};
    OrtValue* out_tensor = NULL;

    OrtStatus* st = g_ort->Run(
        (OrtSession*)eng->router.session, NULL,
        in_names, (const OrtValue* const*)in_tensors, 2,
        out_names, 1, &out_tensor
    );

    size_t dim = 0;
    if (st == NULL && out_tensor != NULL) {
        OrtTensorTypeAndShapeInfo* info = NULL;
        ORT_IGNORE(g_ort->GetTensorTypeAndShape(out_tensor, &info));static const OrtApi* g_ort = NULL;
#define ORT_IGNORE(expr) do { OrtStatus* _st = (expr); if (_st != NULL) g_ort->ReleaseStatus(_st); } while (0)
        #define ORT_IGNORE(expr) do { \
            OrtStatus* _st = (expr); \
            if (_st != NULL) g_ort->ReleaseStatus(_st); \
                } while (0)

        int64_t out_dims[3] = {0, 0, 0};
        g_ort->GetDimensions(info, out_dims, 3);
        g_ort->ReleaseTensorTypeAndShapeInfo(info);

        dim = (size_t)out_dims[2];
        if (dim > max_dim) dim = max_dim;

        float* hidden = NULL;
        g_ort->GetTensorMutableData(out_tensor, (void**)&hidden);
        memset(out_vec, 0, dim * sizeof(float));

        for (size_t t = 0; t < seq_len; t++) {
            float* tok_vec = hidden + (t * (size_t)out_dims[2]);
            for (size_t d = 0; d < dim; d++) {
                out_vec[d] += tok_vec[d];
            }
        }

        float norm = 0.0f;
        for (size_t d = 0; d < dim; d++) {
            out_vec[d] /= (float)seq_len;
            norm += out_vec[d] * out_vec[d];
        }
        norm = sqrtf(norm);
        if (norm > 1e-9f) {
            for (size_t d = 0; d < dim; d++) {
                out_vec[d] /= norm;
            }
        }

        g_ort->ReleaseValue(out_tensor);
    } else if (st != NULL) {
        g_ort->ReleaseStatus(st);
    }

    g_ort->ReleaseValue(in_tensors[0]);
    g_ort->ReleaseValue(in_tensors[1]);
    free(ids);
    free(mask);
    return dim;
}

