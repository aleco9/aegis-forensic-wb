from __future__ import annotations

from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "AegisTitle",
            parent=base["Title"],
            fontSize=15,
            leading=19,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=10,
        ),
        "heading": ParagraphStyle(
            "AegisHeading",
            parent=base["Heading2"],
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#065f46"),
            spaceBefore=10,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "AegisBody",
            parent=base["BodyText"],
            fontSize=9,
            leading=12,
        ),
        "mono": ParagraphStyle(
            "AegisMono",
            parent=base["Code"],
            fontSize=7.5,
            leading=10,
        ),
    }


def generate_daubert_pdf(
    report: dict[str, Any],
    out_path: str | Path,
    lang: str = "es",
) -> Path:
    """Generate Court-Ready PDF: Acta de Validación Empírica (Daubert / NIST CFTT / ISO 27041)."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    st = _styles()
    es = lang.lower().startswith("es")

    doc = SimpleDocTemplate(
        str(dest),
        pagesize=LETTER,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
    )
    story: list[Any] = []

    title = (
        "ACTA DE VALIDACIÓN EMPÍRICA DEL BLOQUEADOR DE ESCRITURA POR SOFTWARE "
        "(DAUBERT / NIST CFTT / ISO/IEC 27041)"
        if es
        else "EMPIRICAL SOFTWARE WRITE-BLOCKER VALIDATION CERTIFICATE "
        "(DAUBERT / NIST CFTT / ISO/IEC 27041)"
    )
    story.append(Paragraph(title, st["title"]))

    examiner = report.get("examiner", {})
    meta_rows = [
        ["ID Reporte / Report ID", str(report.get("report_id", ""))],
        ["Plataforma / Host Platform", str(report.get("host_platform", ""))],
        ["Fecha UTC / Timestamp UTC", str(report.get("generated_at", {}).get("utc", ""))],
        ["Fecha Local / Local Time", str(report.get("generated_at", {}).get("local", ""))],
        ["Perito / Examiner", str(examiner.get("examiner_name", ""))],
        ["Matrícula / License", str(examiner.get("badge_or_license", ""))],
        ["Laboratorio / Laboratory", str(examiner.get("laboratory", ""))],
        ["Expediente / Case Number", str(examiner.get("case_number", ""))],
        [
            "Resultado Global / Overall Verdict",
            "APROBADO (BIT-A-BIT 100%)"
            if report.get("overall_passed") and es
            else ("PASSED (100% BIT-FOR-BIT)" if report.get("overall_passed") else "FAILED"),
        ],
    ]
    tbl = Table(meta_rows, colWidths=[2.3 * inch, 4.7 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "1. Etapas de Validación Empírica" if es else "1. Empirical Validation Stages",
            st["heading"],
        )
    )
    stage_rows = [
        [
            "Etapa" if es else "Stage",
            "Estado" if es else "Status",
            "Bloqueados" if es else "Blocked",
            "Detalle" if es else "Details",
        ]
    ]
    for stage in report.get("stages", []):
        name = stage.get("stage_name_es" if es else "stage_name_en", "")
        details = stage.get("details_es" if es else "details_en", "")
        stage_rows.append(
            [
                Paragraph(str(name), st["body"]),
                "PASS" if stage.get("passed") else "FAIL",
                f"{stage.get('commands_blocked', 0)}/{stage.get('commands_tested', 0)}",
                Paragraph(str(details), st["body"]),
            ]
        )
    st_tbl = Table(stage_rows, colWidths=[2.0 * inch, 0.7 * inch, 0.9 * inch, 3.4 * inch])
    st_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(st_tbl)
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "2. Comparación Criptográfica Pre-Prueba vs Post-Prueba"
            if es
            else "2. Pre-Test vs Post-Test Cryptographic Hash Comparison",
            st["heading"],
        )
    )
    pre = report.get("pre_test_hashes", {})
    post = report.get("post_test_hashes", {})
    for alg in ("sha256", "blake3", "md5", "sha1"):
        story.append(
            Paragraph(
                f"<b>{alg.upper()} PRE :</b> {pre.get(alg, '')}<br/>"
                f"<b>{alg.upper()} POST:</b> {post.get(alg, '')}",
                st["mono"],
            )
        )
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "3. Aviso Pericial Obligatorio sobre SSD / NVMe Garbage Collection"
            if es
            else "3. Mandatory Forensic Disclosure — SSD / NVMe Garbage Collection",
            st["heading"],
        )
    )
    disclosure = report.get("ssd_gc_disclosure_es" if es else "ssd_gc_disclosure_en", "")
    story.append(Paragraph(str(disclosure), st["body"]))

    doc.build(story)
    return dest


def generate_audit_pdf(
    audit_payload: dict[str, Any],
    examiner: dict[str, Any],
    out_path: str | Path,
    lang: str = "es",
) -> Path:
    """Generate Court-Ready PDF: Bitácora Pericial de Rechazos y Cadena de Custodia (ISO 27037)."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    st = _styles()
    es = lang.lower().startswith("es")

    doc = SimpleDocTemplate(
        str(dest),
        pagesize=LETTER,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
    )
    story: list[Any] = []

    title = (
        "BITÁCORA PERICIAL DE RECHAZOS DE ESCRITURA Y CADENA DE CUSTODIA CRIPTOGRÁFICA "
        "(ISO/IEC 27037)"
        if es
        else "FORENSIC WRITE-REFUSAL LOG & CRYPTOGRAPHIC CHAIN OF CUSTODY (ISO/IEC 27037)"
    )
    story.append(Paragraph(title, st["title"]))
    chain_ok = bool(audit_payload.get("audit_chain_valid", False))
    chain_label = "ÍNTEGRA / VALID" if chain_ok else "COMPROMISED"
    story.append(
        Paragraph(
            f"<b>Perito / Examiner:</b> {examiner.get('examiner_name', 'N/A')} | "
            f"<b>Caso / Case:</b> {examiner.get('case_number', 'N/A')} | "
            f"<b>Cadena SHA-256 / Hash Chain:</b> {chain_label}",
            st["body"],
        )
    )
    story.append(Spacer(1, 8))

    rows = [
        [
            "#",
            "UTC",
            "Dispositivo" if es else "Device",
            "Comando" if es else "Command",
            "Detalle Pericial" if es else "Forensic Detail",
            "Hash",
        ]
    ]
    for entry in audit_payload.get("entries", []):
        summary = entry.get("summary_es" if es else "summary_en", "")
        rows.append(
            [
                str(entry.get("sequence", "")),
                str(entry.get("timestamp", {}).get("utc", ""))[:19],
                str(entry.get("device_id", "")),
                f"{entry.get('protocol') or '-'} {entry.get('opcode_hex') or ''}".strip(),
                Paragraph(str(summary), st["body"]),
                str(entry.get("entry_hash", ""))[:12],
            ]
        )

    tbl = Table(
        rows,
        colWidths=[0.35 * inch, 1.25 * inch, 0.9 * inch, 0.85 * inch, 3.0 * inch, 0.85 * inch],
    )
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(tbl)
    doc.build(story)
    return dest
