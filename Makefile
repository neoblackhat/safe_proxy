
CC       := gcc
STD      := -std=c11
WARN     := -Wall -Wextra -Wpedantic -Wno-unused-parameter
DEFS     := -D_GNU_SOURCE -DPCRE2_CODE_UNIT_WIDTH=8


SRC_DIR  := core/src
TEST_DIR := core/tests
INC_DIR  := include
DEPS_DIR := deps
BUILD_DIR:= build
BIN_DIR  := $(BUILD_DIR)/tests

# C SDK (Linux x64)
ORT_VER  := 1.32.0
ORT_NAME := onnxruntime-linux-x64-$(ORT_VER)
ORT_DIR  := $(DEPS_DIR)/$(ORT_NAME)
ORT_URL  := https://github.com

CORE_SRCS := $(wildcard $(SRC_DIR)/*.c) $(DEPS_DIR)/yyjson.c
CORE_OBJS := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(CORE_SRCS))
TEST_SRCS := $(wildcard $(TEST_DIR)/*.c)
TEST_BINS := $(patsubst $(TEST_DIR)/%.c,$(BIN_DIR)/%,$(TEST_SRCS))

TARGET_SO := $(BUILD_DIR)/libsafe_proxy.so

INCLUDES  := -I$(INC_DIR) -I$(SRC_DIR) -I$(DEPS_DIR) -I$(ORT_DIR)/include
LDFLAGS   := -L$(ORT_DIR)/lib -Wl,-rpath,'$$ORIGIN/../$(ORT_DIR)/lib'
LDLIBS    := -lonnxruntime -lpcre2-8 -lm -lpthread


OPT_FLAGS := -O3 -march=native -flto -DNDEBUG
DBG_FLAGS := -O1 -g3 -fno-omit-frame-pointer -fsanitize=address,undefined

CFLAGS    ?= $(STD) $(WARN) $(DEFS) $(OPT_FLAGS) -fPIC

.PHONY: all release debug deps test-c run-http clean distclean


all: deps $(TARGET_SO)

release: CFLAGS := $(STD) $(WARN) $(DEFS) $(OPT_FLAGS) -fPIC
release: deps $(TARGET_SO)

debug: CFLAGS := $(STD) $(WARN) $(DEFS) $(DBG_FLAGS) -fPIC
debug: LDFLAGS += -fsanitize=address,undefined
debug: deps $(TARGET_SO)

# yyjson/ONNX Runtime C SDK
deps:
	@mkdir -p $(DEPS_DIR)
	@if [ ! -f $(DEPS_DIR)/yyjson.h ] || [ ! -f $(DEPS_DIR)/yyjson.c ]; then \
		echo "--> Loading yyjson..."; \
		curl -sL https://githubusercontent.com -o $(DEPS_DIR)/yyjson.h; \
		curl -sL https://githubusercontent.com -o $(DEPS_DIR)/yyjson.c; \
	fi
	@if [ ! -d $(ORT_DIR) ]; then \
		echo "--> Loading ONNX Runtime C SDK v$(ORT_VER)..."; \
		curl -sL $(ORT_URL) | tar -xz -C $(DEPS_DIR); \
	fi

$(BUILD_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# build/libsafe_proxy.so
$(TARGET_SO): $(CORE_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared $^ $(LDFLAGS) $(LDLIBS) -o $@
	@echo "==> Finished: $(TARGET_SO)"

test-c: debug $(TEST_BINS)
	@for t in $(TEST_BINS); do \
		echo "--> Start tests: $$t"; \
		LD_LIBRARY_PATH=$(ORT_DIR)/lib:$(BUILD_DIR) $$t || exit 1; \
	done
	@echo "==> All c tests finished without errors!"

$(BIN_DIR)/%: $(TEST_DIR)/%.c $(TARGET_SO)
	@mkdir -p $(BIN_DIR)
	$(CC) $(STD) $(WARN) $(DEFS) $(DBG_FLAGS) $(INCLUDES) $< \
		-L$(BUILD_DIR) $(LDFLAGS) -lsafe_proxy $(LDLIBS) \
		-Wl,-rpath,'$$ORIGIN/..' -o $@


run-http: all
	uvicorn adapters.http_openai:app --host 127.0.0.1 --port 8000 --loop uvloop --http httptools


clean:
	rm -rf $(BUILD_DIR)

distclean: clean
	rm -rf $(DEPS_DIR)
