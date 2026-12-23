from __future__ import annotations

from pathlib import Path
from typing import Any

from docx import Document


def generate_daubert_docx(
    report: dict[str, Any],
    out_path: str | Path,
    lang: str = "es",
) -> Path:
    """Generate Court-Ready DOCX: Acta de Validación Empírica (Daubert / NIST CFTT / ISO 27041)."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    es = lang.lower().startswith("es")

    doc = Document()
    doc.add_heading(
        "Acta de Validación Empírica del Bloqueador de Escritura por Software "
        "(Daubert / NIST CFTT / ISO/IEC 27041)"
        if es
        else "Empirical Software Write-Blocker Validation Certificate "
        "(Daubert / NIST CFTT / ISO/IEC 27041)",
        level=1,
    )

    examiner = report.get("examiner", {})
    meta = [
        ("ID Reporte / Report ID", str(report.get("report_id", ""))),
        ("Plataforma / Host Platform", str(report.get("host_platform", ""))),
        ("UTC", str(report.get("generated_at", {}).get("utc", ""))),
        ("Local", str(report.get("generated_at", {}).get("local", ""))),
        ("Perito / Examiner", str(examiner.get("examiner_name", ""))),
        ("Matrícula / Badge", str(examiner.get("badge_or_license", ""))),
        ("Laboratorio / Laboratory", str(examiner.get("laboratory", ""))),
        ("Expediente / Case", str(examiner.get("case_number", ""))),
        ("Resultado / Verdict", "PASS" if report.get("overall_passed") else "FAIL"),
    ]
    tbl = doc.add_table(rows=len(meta), cols=2)
    tbl.style = "Table Grid"
    for idx, (k, v) in enumerate(meta):
        tbl.cell(idx, 0).text = k
        tbl.cell(idx, 1).text = v

    doc.add_heading(
        "1. Etapas de Validación Empírica" if es else "1. Empirical Validation Stages",
        level=2,
    )
    for stage in report.get("stages", []):
        name = stage.get("stage_name_es" if es else "stage_name_en", "")
        details = stage.get("details_es" if es else "details_en", "")
        status = "PASS" if stage.get("passed") else "FAIL"
        doc.add_paragraph(f"[{status}] {name}: {details}")

    doc.add_heading(
        "2. Hashes Criptográficos Pre vs Post" if es else "2. Pre vs Post Cryptographic Hashes",
        level=2,
    )
    pre = report.get("pre_test_hashes", {})
    post = report.get("post_test_hashes", {})
    for alg in ("sha256", "blake3", "md5", "sha1"):
        doc.add_paragraph(
            f"{alg.upper()} PRE : {pre.get(alg, '')}\n{alg.upper()} POST: {post.get(alg, '')}"
        )

    doc.add_heading(
        "3. Aviso Pericial SSD / NVMe Garbage Collection"
        if es
        else "3. Mandatory SSD / NVMe Garbage Collection Disclosure",
        level=2,
    )
    doc.add_paragraph(
        str(report.get("ssd_gc_disclosure_es" if es else "ssd_gc_disclosure_en", ""))
    )

    doc.save(str(dest))
    return dest


def generate_audit_docx(
    audit_payload: dict[str, Any],
    examiner: dict[str, Any],
    out_path: str | Path,
    lang: str = "es",
) -> Path:
    """Generate Court-Ready DOCX: Bitácora Pericial de Rechazos y Cadena de Custodia (ISO 27037)."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    es = lang.lower().startswith("es")

    doc = Document()
    doc.add_heading(
        "Bitácora Pericial de Rechazos de Escritura y Cadena de Custodia Criptográfica "
        "(ISO/IEC 27037)"
        if es
        else "Forensic Write-Refusal Log & Cryptographic Chain of Custody (ISO/IEC 27037)",
        level=1,
    )
    chain_ok = bool(audit_payload.get("audit_chain_valid", False))
    doc.add_paragraph(
        f"Perito: {examiner.get('examiner_name', 'N/A')} | "
        f"Expediente: {examiner.get('case_number', 'N/A')} | "
        f"Integridad SHA-256: {'ÍNTEGRA' if chain_ok else 'COMPROMETIDA'}"
    )

    entries = audit_payload.get("entries", [])
    tbl = doc.add_table(rows=1 + len(entries), cols=5)
    tbl.style = "Table Grid"
    headers = (
        ["#", "UTC", "Dispositivo", "Detalle Pericial", "Hash SHA-256"]
        if es
        else ["#", "UTC", "Device", "Forensic Detail", "SHA-256 Hash"]
    )
    for col, text in enumerate(headers):
        tbl.cell(0, col).text = text

    for idx, entry in enumerate(entries, start=1):
        tbl.cell(idx, 0).text = str(entry.get("sequence", ""))
        tbl.cell(idx, 1).text = str(entry.get("timestamp", {}).get("utc", ""))
        tbl.cell(idx, 2).text = str(entry.get("device_id", ""))
        tbl.cell(idx, 3).text = str(entry.get("summary_es" if es else "summary_en", ""))
        tbl.cell(idx, 4).text = str(entry.get("entry_hash", ""))

    doc.save(str(dest))
    return dest
