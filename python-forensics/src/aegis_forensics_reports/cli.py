from __future__ import annotations

import argparse
import json
from pathlib import Path

from .docx_generator import generate_audit_docx, generate_daubert_docx
from .pdf_generator import generate_audit_pdf, generate_daubert_pdf


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="aegis-report",
        description="Generate court-ready PDF & DOCX reports from Aegis JSON outputs.",
    )
    parser.add_argument("--kind", choices=["daubert", "audit"], required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--lang", choices=["es", "en"], default="es")
    args = parser.parse_args()

    data = json.loads(args.input.read_text(encoding="utf-8"))
    args.out_dir.mkdir(parents=True, exist_ok=True)

    if args.kind == "daubert":
        pdf = generate_daubert_pdf(data, args.out_dir / f"acta_daubert_{args.lang}.pdf", args.lang)
        docx = generate_daubert_docx(
            data, args.out_dir / f"acta_daubert_{args.lang}.docx", args.lang
        )
        print(f"Generated: {pdf} and {docx}")
    else:
        examiner = {
            "examiner_name": "Perito Informático Forense",
            "case_number": "EXP-2026-0001",
        }
        pdf = generate_audit_pdf(
            data, examiner, args.out_dir / f"bitacora_custodia_{args.lang}.pdf", args.lang
        )
        docx = generate_audit_docx(
            data, examiner, args.out_dir / f"bitacora_custodia_{args.lang}.docx", args.lang
        )
        print(f"Generated: {pdf} and {docx}")


if __name__ == "__main__":
    main()
