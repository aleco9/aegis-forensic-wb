#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="/usr/local"
WITH_DESKTOP=0
SKIP_DOCTOR=0

usage() {
  cat <<EOF
Usage: $0 [OPTIONS]

Build and install Aegis Forensic Write Blocker from source (no raw physical disk writes).

Options:
  --prefix <dir>    Installation prefix (default: /usr/local; binaries -> <prefix>/bin)
  --with-desktop    Also build the Tauri desktop application bundle
  --skip-doctor     Skip running 'aegis-wb doctor' at the end
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --prefix requires an argument" >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    --with-desktop)
      WITH_DESKTOP=1
      shift
      ;;
    --skip-doctor)
      SKIP_DOCTOR=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

BIN_DEST="${PREFIX}/bin"
OS_NAME="$(uname -s)"

echo "[install-from-source] 1/4 Building and testing C/C++20 native HAL & KMDF policy..."
cmake -S "${ROOT_DIR}/native" -B "${ROOT_DIR}/build/native" -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT_DIR}/build/native" --config Release
ctest --test-dir "${ROOT_DIR}/build/native" --output-on-failure -C Release

echo "[install-from-source] 2/4 Building release binaries (aegis-cli, aegis-daemon)..."
cargo build --release -p aegis-cli -p aegis-daemon --manifest-path "${ROOT_DIR}/Cargo.toml"

echo "[install-from-source] 3/4 Installing binaries to ${BIN_DEST}..."
mkdir -p "${BIN_DEST}"
install -m 0755 "${ROOT_DIR}/target/release/aegis-wb" "${BIN_DEST}/aegis-wb"
install -m 0755 "${ROOT_DIR}/target/release/aegis-daemon" "${BIN_DEST}/aegis-daemon"

if [[ "${OS_NAME}" == "Linux" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    install -d /etc/udev/rules.d /etc/systemd/system
    install -m 0644 "${ROOT_DIR}/deploy/linux/99-aegis-forensic-wb.rules" /etc/udev/rules.d/99-aegis-forensic-wb.rules
    install -m 0644 "${ROOT_DIR}/deploy/linux/aegis-wb-daemon.service" /etc/systemd/system/aegis-wb-daemon.service
    udevadm control --reload-rules || true
    udevadm trigger --subsystem-match=block || true
    systemctl daemon-reload || true
  else
    echo "[install-from-source] Note: non-root install; skipping /etc/udev/rules.d and systemd service installation."
  fi
elif [[ "${OS_NAME}" == "Darwin" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    install -d /Library/LaunchDaemons
    install -m 0644 "${ROOT_DIR}/deploy/macos/org.aegisforensics.wb.plist" /Library/LaunchDaemons/org.aegisforensics.wb.plist
  else
    echo "[install-from-source] Note: non-root install; skipping /Library/LaunchDaemons installation."
  fi
fi

if [[ "${WITH_DESKTOP}" -eq 1 ]]; then
  echo "[install-from-source] Building Tauri desktop bundle..."
  bash "${ROOT_DIR}/scripts/stage-sidecars.sh"
  pushd "${ROOT_DIR}/desktop" >/dev/null
  npm ci
  npm run build
  npx tauri build --config src-tauri/tauri.bundle.conf.json
  popd >/dev/null
fi

if [[ "${SKIP_DOCTOR}" -eq 0 ]]; then
  echo "[install-from-source] 4/4 Running self-diagnostics (aegis-wb doctor)..."
  "${BIN_DEST}/aegis-wb" doctor --format text || true
fi

echo "[install-from-source] Installation complete."
