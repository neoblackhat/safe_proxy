#ifndef BPE_TOKENIZER_H
#define BPE_TOKENIZER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BPE_TABLE_SIZE 262144

typedef struct {
    char* token;
    int64_t id;
} BpeVocabEntry;

typedef struct {
    size_t start;
    size_t end;
} TokenOffset;

typedef struct {
    BpeVocabEntry* table;
    int max_token_len;
    int64_t cls_id;
    int64_t sep_id;
    int64_t unk_id;
    int64_t pad_id;
    bool is_loaded;
} BpeTokenizer;

int bpe_tokenizer_init(BpeTokenizer* tok, const char* tokenizer_json_path);
void bpe_tokenizer_free(BpeTokenizer* tok);

size_t bpe_tokenizer_encode(
    const BpeTokenizer* tok,
    const char* utf8_text,
    int64_t* out_ids,
    int64_t* out_mask,
    TokenOffset* out_offsets,
    size_t max_seq_len
);

#endif
