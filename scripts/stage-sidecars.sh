#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${ROOT_DIR}/desktop/src-tauri/binaries"

if [[ -n "${1:-}" ]]; then
  TARGET="$1"
  echo "[stage-sidecars] Building aegis-cli and aegis-daemon for target ${TARGET}..."
  cargo build --release -p aegis-cli -p aegis-daemon --manifest-path "${ROOT_DIR}/Cargo.toml" --target "${TARGET}"
  SRC_DIR="${ROOT_DIR}/target/${TARGET}/release"
else
  TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"
  echo "[stage-sidecars] Building aegis-cli and aegis-daemon for host ${TARGET}..."
  cargo build --release -p aegis-cli -p aegis-daemon --manifest-path "${ROOT_DIR}/Cargo.toml"
  SRC_DIR="${ROOT_DIR}/target/release"
fi

EXT=""
if [[ "${TARGET}" == *"windows"* ]]; then
  EXT=".exe"
fi

mkdir -p "${BIN_DIR}"
for bin in aegis-wb aegis-daemon; do
  src="${SRC_DIR}/${bin}${EXT}"
  dst="${BIN_DIR}/${bin}-${TARGET}${EXT}"
  if [[ ! -f "${src}" ]]; then
    echo "[stage-sidecars] ERROR: Missing compiled binary at ${src}" >&2
    exit 1
  fi
  cp "${src}" "${dst}"
  chmod +x "${dst}"
  echo "[stage-sidecars] Staged ${dst}"
done
