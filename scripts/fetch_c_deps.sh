#!/usr/bin/env bash
set -euo pipefail

DEPS_DIR="${DEPS_DIR:-deps}"
ORT_VER="${ORT_VER:-1.20.1}"
ARCH="$(uname -m)"

case "$ARCH" in
    x86_64)
        ORT_PLATFORM="linux-x64"
        ;;
    aarch64|arm64)
        ORT_PLATFORM="linux-aarch64"
        ;;
    *)
        echo "[ERROR] Unsupported Linux architecture: $ARCH" >&2
        exit 1
        ;;
esac

ORT_NAME="onnxruntime-${ORT_PLATFORM}-${ORT_VER}"
ORT_DIR="${DEPS_DIR}/${ORT_NAME}"
ORT_URL="https://github.com{ORT_VER}/${ORT_NAME}.tgz"

echo "==> Checking system build tools..."
for cmd in gcc make curl tar; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Missing required tool: $cmd" >&2
        exit 1
    fi
done

if ! printf '#include <pcre2.h>\nint main(void){return 0;}\n' | gcc -DPCRE2_CODE_UNIT_WIDTH=8 -x c - -lpcre2-8 -o /dev/null 2>/dev/null; then
    echo "[ERROR] libpcre2-dev (pcre2.h) not found." >&2
    echo "Install it via:" >&2
    echo "  Debian/Ubuntu: sudo apt-get update && sudo apt-get install -y build-essential libpcre2-dev" >&2
    echo "  Fedora/RHEL:   sudo dnf install -y gcc make pcre2-devel" >&2
    echo "  Arch Linux:    sudo pacman -S --needed base-devel pcre2" >&2
    exit 1
fi

mkdir -p "$DEPS_DIR"

if [ ! -f "${DEPS_DIR}/yyjson.h" ] || [ ! -f "${DEPS_DIR}/yyjson.c" ]; then
    echo "==> Downloading yyjson..."
    curl -fSL "https://githubusercontent.com" -o "${DEPS_DIR}/yyjson.h"
curl -fSL "https://githubusercontent.com" -o "${DEPS_DIR}/yyjson.c"

else
    echo "==> yyjson already present in ${DEPS_DIR}/"
fi

if [ ! -d "$ORT_DIR" ]; then
    echo "==> Downloading ONNX Runtime C SDK (${ORT_NAME})..."
    curl -fSL "$ORT_URL" | tar -xz -C "$DEPS_DIR"
else
    echo "==> ONNX Runtime already present in ${ORT_DIR}/"
fi

echo "==> All C11 dependencies are ready!"
