# Safe Proxy Layer

A high-performance, local-first AI **Safe Proxy Layer** built on a hybrid architecture: **thin asynchronous Python I/O adapters** wrapped around a **zero-copy pure C11 core (`libsafe_proxy.so`)** for prompt injection defense, bitmask-driven PII/secret de-identification, semantic routing, and streaming token restoration.

## Architecture Overview

```text
  [IDE / Cursor]    [CLI / CI]    [Clinical Apps]    [MCP / Telegram]
        │               │                │                  │
        └───────────────┴────────┬───────┴──────────────────┘
                                 ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Python Shell (I/O Adapters & Async Network Transport)               │
│  • Receives raw bytes via HTTP/SSE, stdio (MCP), UNIX pipes, Webhooks│
│  • Passes pointer + length directly to C via ctypes (zero-copy)      │
│  • Executes C core directives: Forward to LLM / Ask Human / Block    │
└────────────────────────────────┬─────────────────────────────────────┘
                                 │  C ABI Contract (include/safe_proxy.h)
                                 ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Pure C11 Engine (build/libsafe_proxy.so)                            │
│  • yyjson: High-speed JSON parsing & mutation (~2 GB/s)              │
│  • PCRE2 JIT + ModernBERT ONNX C API: Injection Guard, NER & Routing │
│  • Bitmask De-ID Engine: Composable include/exclude entity profiles  │
│  • Three-tier Audit: PASS / REVIEW / FAIL + clinical context filters │
│  • SecretVault: Thread-safe slot pool with explicit_bzero() & SSE    │
│    sliding-window ring buffer for split TCP chunk unmasking          │
└──────────────────────────────────────────────────────────────────────┘
```

### Key Features
- **Sub-millisecond Inspection Overhead:** C11 core evaluates rules, mutates JSON payloads, and manages vault state in ~0.1–0.5 ms on CPU.
- **Declarative Bitmask Profiles (`configs/profiles.ini`):** Enable or exclude native detectors (`PERSON`, `ADDRESS`, `PHONE`, `EMAIL`, `SNILS`, `INN`, `OMS`, `PASSPORT`, `DATE`, `ID`, `SECRETS`, `NER_PER`, `NER_LOC`) and clinical context filters (`ICD10`, `MED_STOPWORDS`, `ANATOMY_STOPWORDS`) per profile or dynamically via HTTP headers (`X-Deid-Include`, `X-Deid-Exclude`).
- **Non-linear Policy Routing (`configs/proxy.ini`):** Routes traffic between local models (Ollama, `llama.cpp`, vLLM) and cloud APIs. Automatically falls back to local models when strict PII audit returns `FAIL` (`on_deid_fail = local_qwen`) or pauses execution for `Human-in-the-Loop` approval on `REVIEW`.
- **Zero-Leak SecretVault:** Replaces sensitive values with numbered placeholders (`[PERSON_1]`, `[SECRET_1]`) for context coherence, restores originals seamlessly during SSE streaming, and wipes RAM with `explicit_bzero()` upon request completion.

## Repository Layout

```text
safe-proxy/
├── Makefile                  # Builds release/debug .so and runs ASan C unit tests
├── pyproject.toml            # Minimal Python runtime & optional export/dev dependencies
├── configs/
│   ├── proxy.ini             # Backends (Ollama/llama.cpp/Cloud), thresholds & pipelines
│   └── profiles.ini          # Bitmask De-ID profiles and context filters
├── include/
│   └── safe_proxy.h          # Public C ABI header shared with Python
├── core/
│   ├── src/                  # Pure C11 engine sources (no Python dependencies)
│   └── tests/                # C11 unit tests compiled with AddressSanitizer
├── adapters/                 # Thin Python I/O interfaces
│   ├── ffi_bridge.py         # ctypes FFI wrapper over libsafe_proxy.so
│   ├── http_openai.py        # FastAPI OpenAI-compatible REST & SSE proxy server
│   ├── cli_pipe.py           # UNIX pipe filter & interactive TTY client
│   ├── mcp_server.py         # Model Context Protocol (stdio JSON-RPC) server
│   └── human_approval.py     # Async Human-in-the-Loop gate (Telegram, Webhook, TTY)
├── scripts/
│   ├── fetch_c_deps.sh       # Downloads yyjson & ONNX Runtime C SDK
│   └── export_modernbert.py  # Exports & INT8-quantizes ModernBERT models to ONNX
└── tests/                    # End-to-end pytest suites
```

## Quick Start (Linux x86_64)

### 1. System Prerequisites
```bash
sudo apt-get update && sudo apt-get install -y build-essential libpcre2-dev curl tar
```

### 2. Fetch C Dependencies & Build the C11 Core
```bash
chmod +x scripts/fetch_c_deps.sh
./scripts/fetch_c_deps.sh

make test-c
make release
```

### 3. Install Python Adapters & Run Tests
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

pytest -v
```

### 4. Export ModernBERT ONNX Models (Optional)
```bash
pip install -e ".[export]"
python scripts/export_modernbert.py
```

## Running the Adapters

### 1. HTTP / SSE OpenAI-Compatible Proxy
```bash
make run-http
```

Test with `curl`:
```bash
curl -i -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-Pipeline: default" \
  -d '{
    "model": "auto",
    "messages": [
      {"role": "user", "content": "Check API key sk-proj-1234567890abcdefghijklmnop"}
    ]
  }'
```

Connect any IDE (Cursor, Cline, Continue) by setting:
- **Base URL:** `http://127.0.0`
- **Model:** `auto`

### 2. CLI Pipe Mode
```bash
# Sanitize medical text locally without calling an LLM
cat epicrisis.txt | python -m adapters.cli_pipe --profile medical_safe --deid-only > clean.txt

# Review git diff via local LLM with automatic secret masking
git diff | python -m adapters.cli_pipe -p default --system "Review this patch"
```

### 3. MCP Server (Model Context Protocol)
```json
{
  "mcpServers": {
    "safe-proxy": {
      "command": "/path/to/safe-proxy/.venv/bin/python",
      "args": ["-m", "adapters.mcp_server"],
      "cwd": "/path/to/safe-proxy",
      "env": {
        "CLOUD_LLM_KEY": "your-api-key"
      }
    }
  }
}
```

## Configuration & Hot-Reload

- **`configs/profiles.ini`:** Define custom entity bitmasks (`include`, `exclude`, `filters`, `vault_restore`, `strict_audit`).
- **`configs/proxy.ini`:** Configure local/cloud endpoints, guard thresholds, and fallback actions (`on_deid_review`, `on_deid_fail`).
- **`configs/systemd`:** 
```
sudo cp deploy/safe-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now safe-proxy
```

- **Zero-Downtime Reload:** Apply configuration changes without restarting the server:
  ```bash
  curl -X POST http://127.0.0
  # or send SIGHUP to the uvicorn process:
  kill -HUP \$(pgrep -f "adapters.http_openai")
  ```
