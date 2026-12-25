#ifndef ONNX_RUNNER_H
#define ONNX_RUNNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bpe_tokenizer.h"
#include "config_loader.h"
#include "deid_ru_algos.h"

#define MAX_EMBED_DIM 1024

typedef struct {
    BpeTokenizer tokenizer;
    void* session;
    char** label_names;
    size_t num_labels;
    bool ready;
} OnnxModelSlot;

typedef struct {
    void* env;
    void* mem_info;
    size_t max_seq_len;
    OnnxModelSlot guard;
    OnnxModelSlot ner;
    OnnxModelSlot router;
} OnnxEngine;

int onnx_engine_init(OnnxEngine* eng, const RuntimeConfig* cfg);
void onnx_engine_shutdown(OnnxEngine* eng);

float onnx_run_guard(OnnxEngine* eng, const char* text);

size_t onnx_run_ner(
    OnnxEngine* eng,
    const char* text,
    uint64_t active_mask,
    DeidSpan* out_spans,
    size_t max_spans
);

size_t onnx_run_embed(
    OnnxEngine* eng,
    const char* text,
    float* out_vec,
    size_t max_dim
);

#endif
