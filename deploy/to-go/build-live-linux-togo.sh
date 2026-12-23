#!/usr/bin/env bash
# Aegis Forensic Write Blocker — Portable Live Linux "To Go" Builder (CAINE/Debian Live profile)
set -euo pipefail

OUT_DIR="${1:-./dist/aegis-linux-togo}"
echo "[Aegis To-Go] Preparing portable forensic Linux bundle in ${OUT_DIR}..."
mkdir -p "${OUT_DIR}/bin" "${OUT_DIR}/etc/udev/rules.d" "${OUT_DIR}/etc/systemd/system" "${OUT_DIR}/docs"

cp -v deploy/linux/99-aegis-forensic-wb.rules "${OUT_DIR}/etc/udev/rules.d/"
cp -v deploy/linux/aegis-wb-daemon.service "${OUT_DIR}/etc/systemd/system/"
cp -v docs/05-devops-and-to-go/deployment-and-live-usb-guide.md "${OUT_DIR}/docs/" 2>/dev/null || true

if [[ -f target/release/aegis-wb ]]; then
  cp -v target/release/aegis-wb "${OUT_DIR}/bin/"
fi
if [[ -f target/release/aegis-daemon ]]; then
  cp -v target/release/aegis-daemon "${OUT_DIR}/bin/"
fi

cat > "${OUT_DIR}/activate-forensic-ro.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sudo cp etc/udev/rules.d/99-aegis-forensic-wb.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=block
echo "[Aegis To-Go] Kernel udev write-block rules active."
EOF
chmod +x "${OUT_DIR}/activate-forensic-ro.sh"
echo "[Aegis To-Go] Bundle ready at ${OUT_DIR}."
