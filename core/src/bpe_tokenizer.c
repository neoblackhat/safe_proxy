#include "bpe_tokenizer.h"

#include <stdlib.h>
#include <string.h>
#include "yyjson.h"

static inline uint32_t fnv1a_hash(const char* data, size_t len) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint8_t)data[i];
        hash *= 16777619u;
    }
    return hash;
}

static void vocab_insert(BpeTokenizer* tok, const char* key, size_t key_len, int64_t id) {
    if (!key || key_len == 0) return;
    if ((int)key_len > tok->max_token_len) {
        tok->max_token_len = (int)key_len;
    }

    uint32_t idx = fnv1a_hash(key, key_len) & (BPE_TABLE_SIZE - 1);
    while (tok->table[idx].token != NULL) {
        if (strlen(tok->table[idx].token) == key_len && memcmp(tok->table[idx].token, key, key_len) == 0) {
            tok->table[idx].id = id;
            return;
        }
        idx = (idx + 1) & (BPE_TABLE_SIZE - 1);
    }

    char* copy = (char*)malloc(key_len + 1);
    if (!copy) return;
    memcpy(copy, key, key_len);
    copy[key_len] = '\0';

    tok->table[idx].token = copy;
    tok->table[idx].id = id;
}

static int64_t vocab_lookup(const BpeTokenizer* tok, const char* key, size_t key_len) {
    uint32_t idx = fnv1a_hash(key, key_len) & (BPE_TABLE_SIZE - 1);
    while (tok->table[idx].token != NULL) {
        if (strlen(tok->table[idx].token) == key_len && memcmp(tok->table[idx].token, key, key_len) == 0) {
            return tok->table[idx].id;
        }
        idx = (idx + 1) & (BPE_TABLE_SIZE - 1);
    }
    return -1;
}

static size_t utf8_char_len(unsigned char lead) {
    if (lead < 0x80) return 1;
    if ((lead & 0xE0) == 0xC0) return 2;
    if ((lead & 0xF0) == 0xE0) return 3;
    if ((lead & 0xF8) == 0xF0) return 4;
    return 1;
}

int bpe_tokenizer_init(BpeTokenizer* tok, const char* tokenizer_json_path) {
    if (!tok || !tokenizer_json_path) return -1;
    memset(tok, 0, sizeof(BpeTokenizer));

    tok->table = (BpeVocabEntry*)calloc(BPE_TABLE_SIZE, sizeof(BpeVocabEntry));
    if (!tok->table) return -2;

    yyjson_doc* doc = yyjson_read_file(tokenizer_json_path, 0, NULL, NULL);
    if (!doc) {
        free(tok->table);
        tok->table = NULL;
        return -3;
    }

    yyjson_val* root = yyjson_doc_get_root(doc);
    yyjson_val* model = yyjson_obj_get(root, "model");
    yyjson_val* vocab = yyjson_obj_get(model, "vocab");
    if (!vocab || !yyjson_is_obj(vocab)) {
        yyjson_doc_free(doc);
        free(tok->table);
        tok->table = NULL;
        return -4;
    }

    yyjson_obj_iter iter;
    yyjson_obj_iter_init(vocab, &iter);
    yyjson_val* key;
    while ((key = yyjson_obj_iter_next(&iter))) {
        yyjson_val* val = yyjson_obj_iter_get_val(key);
        const char* kstr = yyjson_get_str(key);
        size_t klen = yyjson_get_len(key);
        int64_t id = yyjson_get_sint(val);
        vocab_insert(tok, kstr, klen, id);
    }

    yyjson_val* added = yyjson_obj_get(root, "added_tokens");
    if (added && yyjson_is_arr(added)) {
        size_t idx, max;
        yyjson_val* item;
        yyjson_arr_foreach(added, idx, max, item) {
            yyjson_val* content = yyjson_obj_get(item, "content");
            yyjson_val* id_val = yyjson_obj_get(item, "id");
            if (content && id_val) {
                const char* cstr = yyjson_get_str(content);
                size_t clen = yyjson_get_len(content);
                int64_t tid = yyjson_get_sint(id_val);
                vocab_insert(tok, cstr, clen, tid);
            }
        }
    }

    int64_t id_cls = vocab_lookup(tok, "[CLS]", 5);
    int64_t id_sep = vocab_lookup(tok, "[SEP]", 5);
    int64_t id_unk = vocab_lookup(tok, "[UNK]", 5);
    int64_t id_pad = vocab_lookup(tok, "[PAD]", 5);

    tok->cls_id = (id_cls >= 0) ? id_cls : 50281;
    tok->sep_id = (id_sep >= 0) ? id_sep : 50282;
    tok->unk_id = (id_unk >= 0) ? id_unk : 50280;
    tok->pad_id = (id_pad >= 0) ? id_pad : 50283;
    tok->is_loaded = true;

    yyjson_doc_free(doc);
    return 0;
}

void bpe_tokenizer_free(BpeTokenizer* tok) {
    if (!tok || !tok->table) return;
    for (size_t i = 0; i < BPE_TABLE_SIZE; i++) {
        free(tok->table[i].token);
    }
    free(tok->table);
    tok->table = NULL;
    tok->is_loaded = false;
}

size_t bpe_tokenizer_encode(
    const BpeTokenizer* tok,
    const char* utf8_text,
    int64_t* out_ids,
    int64_t* out_mask,
    TokenOffset* out_offsets,
    size_t max_seq_len
) {
    if (!tok || !tok->is_loaded || !utf8_text || !out_ids || max_seq_len < 3) {
        return 0;
    }

    size_t raw_len = strlen(utf8_text);
    char* norm_buf = (char*)malloc(raw_len * 2 + 1);
    size_t* norm_to_orig = (size_t*)malloc((raw_len * 2 + 1) * sizeof(size_t));
    if (!norm_buf || !norm_to_orig) {
        free(norm_buf);
        free(norm_to_orig);
        return 0;
    }

    size_t nlen = 0;
    for (size_t i = 0; i < raw_len; i++) {
        unsigned char c = (unsigned char)utf8_text[i];
        if (c == ' ') {
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\xC4';
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\xA0';
        } else if (c == '\n') {
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\xC4';
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\x8A';
        } else if (c == '\t') {
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\xC4';
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = '\x89';
        } else {
            norm_to_orig[nlen] = i;
            norm_buf[nlen++] = (char)c;
        }
    }
    norm_buf[nlen] = '\0';
    norm_to_orig[nlen] = raw_len;

    size_t count = 0;
    out_ids[count] = tok->cls_id;
    if (out_mask) out_mask[count] = 1;
    if (out_offsets) {
        out_offsets[count].start = 0;
        out_offsets[count].end = 0;
    }
    count++;

    size_t pos = 0;
    while (pos < nlen && count < max_seq_len - 1) {
        size_t rem = nlen - pos;
        size_t max_try = (rem < (size_t)tok->max_token_len) ? rem : (size_t)tok->max_token_len;

        int64_t found_id = -1;
        size_t found_len = 0;

        for (size_t try_len = max_try; try_len >= 1; try_len--) {
            int64_t id = vocab_lookup(tok, &norm_buf[pos], try_len);
            if (id >= 0) {
                found_id = id;
                found_len = try_len;
                break;
            }
        }

        if (found_id >= 0) {
            out_ids[count] = found_id;
            if (out_mask) out_mask[count] = 1;
            if (out_offsets) {
                out_offsets[count].start = norm_to_orig[pos];
                out_offsets[count].end = norm_to_orig[pos + found_len];
            }
            count++;
            pos += found_len;
        } else {
            size_t step = utf8_char_len((unsigned char)norm_buf[pos]);
            if (pos + step > nlen) step = nlen - pos;

            out_ids[count] = tok->unk_id;
            if (out_mask) out_mask[count] = 1;
            if (out_offsets) {
                out_offsets[count].start = norm_to_orig[pos];
                out_offsets[count].end = norm_to_orig[pos + step];
            }
            count++;
            pos += step;
        }
    }

    out_ids[count] = tok->sep_id;
    if (out_mask) out_mask[count] = 1;
    if (out_offsets) {
        out_offsets[count].start = raw_len;
        out_offsets[count].end = raw_len;
    }
    count++;

    free(norm_buf);
    free(norm_to_orig);
    return count;
}
