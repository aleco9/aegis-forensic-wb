from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from aegis_forensics_reports import (
    generate_audit_docx,
    generate_audit_pdf,
    generate_daubert_docx,
    generate_daubert_pdf,
)


def _find_aegis_wb_binary() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    exe = "aegis-wb.exe" if os.name == "nt" else "aegis-wb"
    candidates = [
        repo_root / "target" / "release" / exe,
        repo_root / "target" / "debug" / exe,
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(
        f"aegis-wb binary not found in {candidates}. Build with `cargo build -p aegis-cli` first."
    )


def test_nist_cftt_e2e_cli_and_court_ready_reports(tmp_path: Path) -> None:
    binary = _find_aegis_wb_binary()
    data_dir = tmp_path / "aegis_data"
    daubert_json = tmp_path / "daubert_report.json"
    audit_json = tmp_path / "audit_log.json"

    # 1. Run automated 3-stage Daubert / NIST CFTT validation via aegis-wb
    proc = subprocess.run(
        [
            str(binary),
            "--data-dir",
            str(data_dir),
            "validate-daubert",
            "--out",
            str(daubert_json),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    daubert = json.loads(daubert_json.read_text(encoding="utf-8"))
    assert daubert["overall_passed"] is True
    assert daubert["bit_for_bit_identical"] is True
    assert daubert["audit_chain_valid"] is True
    assert len(daubert["stages"]) == 3

    # 2. Inspect a mutating SCSI WRITE(10) and verify it is blocked
    inspect_proc = subprocess.run(
        [
            str(binary),
            "--data-dir",
            str(data_dir),
            "inspect-cmd",
            "--device-id",
            "virt-usb-01",
            "--protocol",
            "SCSI",
            "--opcode",
            "0x2A",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    outcome = json.loads(inspect_proc.stdout)
    assert outcome["allowed"] is False
    assert outcome["classification"]["verdict"] == "BLOCK_WRITE"

    # 3. Verify cryptographic hash-chain integrity and export audit log
    verify_proc = subprocess.run(
        [str(binary), "--data-dir", str(data_dir), "audit-verify"],
        check=True,
        capture_output=True,
        text=True,
    )
    verify_data = json.loads(verify_proc.stdout)
    assert verify_data["audit_chain_valid"] is True
    assert verify_data["entry_count"] >= 16

    subprocess.run(
        [str(binary), "--data-dir", str(data_dir), "export-log", "--out", str(audit_json)],
        check=True,
        capture_output=True,
        text=True,
    )
    audit_payload = json.loads(audit_json.read_text(encoding="utf-8"))
    assert audit_payload["audit_chain_valid"] is True

    # 4. Generate court-ready PDF & DOCX reports in Spanish (default) and English
    out_reports = tmp_path / "reports"
    for lang in ("es", "en"):
        d_pdf = generate_daubert_pdf(daubert, out_reports / f"daubert_{lang}.pdf", lang=lang)
        d_docx = generate_daubert_docx(daubert, out_reports / f"daubert_{lang}.docx", lang=lang)
        a_pdf = generate_audit_pdf(
            audit_payload,
            daubert["examiner"],
            out_reports / f"audit_{lang}.pdf",
            lang=lang,
        )
        a_docx = generate_audit_docx(
            audit_payload,
            daubert["examiner"],
            out_reports / f"audit_{lang}.docx",
            lang=lang,
        )

        assert d_pdf.read_bytes().startswith(b"%PDF-")
        assert a_pdf.read_bytes().startswith(b"%PDF-")
        assert d_docx.read_bytes().startswith(b"PK")
        assert a_docx.read_bytes().startswith(b"PK")
