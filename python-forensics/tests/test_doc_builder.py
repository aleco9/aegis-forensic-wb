from __future__ import annotations

import importlib
import re
import subprocess
import sys
import zlib
from pathlib import Path

from docx import Document

from aegis_forensics_reports.doc_builder import (
    BlockquoteBlock,
    CodeBlock,
    HeadingBlock,
    HorizontalRuleBlock,
    ListBlock,
    ParagraphBlock,
    TableBlock,
    build_documents_from_markdown,
    parse_markdown,
)
from aegis_forensics_reports.doc_builder import main as doc_builder_main


def _extract_pdf_stream_text(pdf_bytes: bytes) -> str:
    """Decompress PDF FlateDecode streams (or use fitz if available) to verify rendered text."""
    try:
        fitz = importlib.import_module("fitz")
        with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
            return "\n".join(page.get_text() for page in doc)
    except ImportError:
        chunks: list[str] = []
        for match in re.finditer(rb"stream[\r\n]+(.*?)endstream", pdf_bytes, flags=re.DOTALL):
            raw = match.group(1).rstrip(b"\r\n")
            try:
                decompressed = zlib.decompress(raw)
                chunks.append(decompressed.decode("latin-1", errors="ignore"))
            except zlib.error:
                chunks.append(raw.decode("latin-1", errors="ignore"))
        return "\n".join(chunks)


def test_markdown_ast_parses_all_supported_constructs() -> None:
    md = """# Título Principal

Párrafo con **negrita**, *cursiva*, `código_en_línea` y enlace [Aegis](https://example.org).

## Subtítulo H2
### Subtítulo H3
#### Subtítulo H4

> Advertencia pericial: nunca monte un disco de evidencia sin bloqueo previo.
> Segunda línea de cita con `aegis_diskflt.inf` y caracteres `<tag> & valor`.

- Elemento uno con `virt_usb_01`
  - Sub-elemento anidado
- Elemento dos

1. Paso primero
2. Paso segundo

---

```bash
aegis-wb doctor --format json | jq '.overall_status'
echo "A & B < C > D"
```

| Columna 1 | Columna 2 | Estado |
| :--- | :---: | ---: |
| `SCSI 0x2A` | Bloqueado & Registrado | 100% |
| `NVMe 0x06` | Solo Admin (<> check) | PASS |
"""
    blocks = parse_markdown(md)
    assert any(isinstance(b, HeadingBlock) and b.level == 1 for b in blocks)
    assert any(isinstance(b, HeadingBlock) and b.level == 2 for b in blocks)
    assert any(isinstance(b, HeadingBlock) and b.level == 3 for b in blocks)
    assert any(isinstance(b, HeadingBlock) and b.level == 4 for b in blocks)
    assert any(isinstance(b, ParagraphBlock) for b in blocks)
    assert any(isinstance(b, BlockquoteBlock) for b in blocks)
    assert any(isinstance(b, ListBlock) and not b.ordered for b in blocks)
    assert any(isinstance(b, ListBlock) and b.ordered for b in blocks)
    assert any(isinstance(b, HorizontalRuleBlock) for b in blocks)
    assert any(isinstance(b, CodeBlock) and b.language == "bash" for b in blocks)
    tables = [b for b in blocks if isinstance(b, TableBlock)]
    assert len(tables) == 1
    assert len(tables[0].headers) == 3
    assert len(tables[0].rows) == 2


def test_doc_builder_handles_spanish_diacritics_xml_escaping_pdf_and_docx(
    tmp_path: Path,
) -> None:
    src_md = tmp_path / "manual_prueba.md"
    src_md.write_text(
        """# Manual Pericial de Operación & Verificación

¿Cómo validar la integridad criptográfica? ¡Verificando cada sector!
Caracteres españoles: áéíóúñü ÁÉÍÓÚÑÜ y símbolos XML críticos: `<device_id>`, `A & B`, `C > D`.

## Procedimiento con **Negrita & Escapado** y *Cursiva <Segura>*

> Nota: Ejecute `xattr -dr com.apple.quarantine /Applications/Aegis.app` antes de abrir.

1. Verificar `aegis-wb doctor --format json`
2. Validar **Daubert & NIST CFTT** (< 100% errores tolerados: 0%)

```powershell
Unblock-File -Path .\\Aegis-Setup.exe
Get-Content .\\report.xml | Select-String "<verdict>&PASS</verdict>"
```

| Plataforma | Comando / Parámetro | Resultado |
| :--- | :--- | :--- |
| Windows x64 | `aegis-wb.exe --data-dir C:\\Data & verify` | Aprobado (áéíóúñ) |
| macOS ARM64 | `codesign --verify --deep --strict` | Aprobado (¿¡listo!?) |
""",
        encoding="utf-8",
    )

    pdf_out = tmp_path / "out" / "prueba.pdf"
    docx_out = tmp_path / "out" / "prueba.docx"

    res_pdf, res_docx = build_documents_from_markdown(
        src_md,
        pdf_out=pdf_out,
        docx_out=docx_out,
        title="Manual Pericial de Operación & Verificación",
        subtitle="Prueba de Diacríticos y Escapado XML",
        version="1.0.0",
    )
    assert res_pdf == pdf_out
    assert res_docx == docx_out

    pdf_bytes = pdf_out.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1500
    assert b"/Type /Page" in pdf_bytes
    extracted = _extract_pdf_stream_text(pdf_bytes)
    assert len(extracted.strip()) > 100

    docx_bytes = docx_out.read_bytes()
    assert docx_bytes.startswith(b"PK")
    doc = Document(str(docx_out))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    assert "áéíóúñü" in full_text
    assert "<device_id>" in full_text
    assert "A & B" in full_text
    assert len(doc.tables) >= 2  # Cover table + GFM table
    gfm_tbl = doc.tables[-1]
    assert gfm_tbl.cell(0, 0).text == "Plataforma"
    assert "áéíóúñ" in gfm_tbl.cell(1, 2).text


def test_aegis_doc_cli_entrypoint(tmp_path: Path) -> None:
    md_file = tmp_path / "sample.md"
    md_file.write_text(
        "# Documento de Prueba\n\nTexto con **énfasis** y `comando`.\n",
        encoding="utf-8",
    )
    pdf_file = tmp_path / "sample.pdf"
    docx_file = tmp_path / "sample.docx"

    doc_builder_main(
        [
            "--input",
            str(md_file),
            "--pdf",
            str(pdf_file),
            "--docx",
            str(docx_file),
            "--version",
            "1.0.0",
        ]
    )
    assert pdf_file.read_bytes().startswith(b"%PDF-")
    assert docx_file.read_bytes().startswith(b"PK")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "aegis_forensics_reports.doc_builder",
            "--input",
            str(md_file),
            "--pdf",
            str(tmp_path / "cli.pdf"),
            "--docx",
            str(tmp_path / "cli.docx"),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Generated:" in proc.stdout


def test_pdf_table_header_inline_code_contrasts_against_dark_header_bg(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Inline code spans inside dark (#0f172a) table headers must not render in #0f172a."""
    from reportlab.lib import colors
    from reportlab.platypus import Paragraph, Table

    import aegis_forensics_reports.doc_builder as db

    captured: list[object] = []
    orig_build = db.SimpleDocTemplate.build

    def spy_build(self, flowables, **kwargs):
        captured.extend(list(flowables))
        return orig_build(self, flowables, **kwargs)

    monkeypatch.setattr(db.SimpleDocTemplate, "build", spy_build)

    md_file = tmp_path / "hdr_code.md"
    md_file.write_text(
        "# Test\n\n"
        "| Plataforma | `doctor` | `validate-daubert` |\n"
        "| :--- | :--- | :--- |\n"
        "| Linux | PASS | PASS |\n",
        encoding="utf-8",
    )
    pdf_out = tmp_path / "hdr_code.pdf"
    build_documents_from_markdown(md_file, pdf_out=pdf_out)

    tables = [f for f in captured if isinstance(f, Table)]
    assert tables
    gfm_table = tables[-1]
    dark_hdr_bg = colors.HexColor("#0f172a")

    hdr_frags = []
    for cell in gfm_table._cellvalues[0]:
        items = cell if isinstance(cell, (list, tuple)) else [cell]
        for item in items:
            if isinstance(item, Paragraph):
                hdr_frags.extend(item.frags)

    assert any("doctor" in f.text for f in hdr_frags)
    for frag in hdr_frags:
        assert frag.textColor != dark_hdr_bg, (
            f"Table header fragment {frag.text!r} uses #0f172a on #0f172a background (invisible)"
        )
