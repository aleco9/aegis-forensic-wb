"""Deterministic Markdown -> PDF (ReportLab) and DOCX (python-docx) documentation builder."""

from __future__ import annotations

import argparse
import os
import re
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ---------------------------------------------------------------------------
# Shared Markdown AST
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InlineText:
    text: str


@dataclass(frozen=True)
class InlineBold:
    children: list[InlineNode]


@dataclass(frozen=True)
class InlineItalic:
    children: list[InlineNode]


@dataclass(frozen=True)
class InlineCode:
    code: str


@dataclass(frozen=True)
class InlineLink:
    label: list[InlineNode]
    url: str


InlineNode = InlineText | InlineBold | InlineItalic | InlineCode | InlineLink


@dataclass(frozen=True)
class HeadingBlock:
    level: int
    inlines: list[InlineNode]


@dataclass(frozen=True)
class ParagraphBlock:
    inlines: list[InlineNode]


@dataclass(frozen=True)
class ListItem:
    inlines: list[InlineNode]
    indent: int = 0
    number: str | None = None


@dataclass(frozen=True)
class ListBlock:
    ordered: bool
    items: list[ListItem]


@dataclass(frozen=True)
class BlockquoteBlock:
    paragraphs: list[list[InlineNode]]


@dataclass(frozen=True)
class CodeBlock:
    language: str
    code: str


@dataclass(frozen=True)
class HorizontalRuleBlock:
    pass


@dataclass(frozen=True)
class TableBlock:
    headers: list[list[InlineNode]]
    alignments: list[str]
    rows: list[list[list[InlineNode]]]


BlockNode = (
    HeadingBlock
    | ParagraphBlock
    | ListBlock
    | BlockquoteBlock
    | CodeBlock
    | HorizontalRuleBlock
    | TableBlock
)


_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)(?:\s+#+)?\s*$")
_HR_RE = re.compile(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$")
_UL_RE = re.compile(r"^(\s*)[-*+]\s+(.+)$")
_OL_RE = re.compile(r"^(\s*)(\d+)\.\s+(.+)$")
_TABLE_SEP_CELL_RE = re.compile(r"^:?-{3,}:?$")
_FENCE_RE = re.compile(r"^\s*```([A-Za-z0-9_+-]*)\s*$")
_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def parse_inlines(text: str) -> list[InlineNode]:
    """Parse inline Markdown (**bold**, *italic*, `code`, [label](url)) into AST nodes."""
    nodes: list[InlineNode] = []
    pos = 0
    n = len(text)

    while pos < n:
        # 1. Inline code span
        if text[pos] == "`":
            end = text.find("`", pos + 1)
            if end != -1:
                nodes.append(InlineCode(text[pos + 1 : end]))
                pos = end + 1
                continue

        # 2. Bold **...**
        if text.startswith("**", pos):
            end = text.find("**", pos + 2)
            if end != -1 and end > pos + 2:
                inner = text[pos + 2 : end]
                nodes.append(InlineBold(parse_inlines(inner)))
                pos = end + 2
                continue

        # 3. Italic *...* (only when not whitespace immediately after opening or before closing)
        if text[pos] == "*" and not text.startswith("**", pos):
            if pos + 1 < n and not text[pos + 1].isspace():
                end = pos + 1
                found = -1
                while end < n:
                    if text[end] == "*" and not text.startswith("**", end):
                        if not text[end - 1].isspace():
                            found = end
                            break
                    end += 1
                if found != -1:
                    inner = text[pos + 1 : found]
                    nodes.append(InlineItalic(parse_inlines(inner)))
                    pos = found + 1
                    continue

        # 4. Markdown link [label](url)
        if text[pos] == "[":
            m = _LINK_RE.match(text, pos)
            if m:
                nodes.append(InlineLink(parse_inlines(m.group(1)), m.group(2).strip()))
                pos = m.end()
                continue

        # 5. Consume plain text until next special token
        next_pos = pos + 1
        while next_pos < n and text[next_pos] not in "`*[":
            next_pos += 1
        chunk = text[pos:next_pos]
        if nodes and isinstance(nodes[-1], InlineText):
            nodes[-1] = InlineText(nodes[-1].text + chunk)
        else:
            nodes.append(InlineText(chunk))
        pos = next_pos

    return nodes


def _split_table_row(line: str) -> list[str]:
    """Split a GFM pipe table row cleanly, respecting escaped pipes and backticks."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]

    cells: list[str] = []
    current: list[str] = []
    in_code = False
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if ch == "\\" and i + 1 < len(stripped) and stripped[i + 1] == "|":
            current.append("|")
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
            current.append(ch)
            i += 1
            continue
        if ch == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    cells.append("".join(current).strip())
    return cells


def _parse_table_alignments(sep_line: str, expected_cols: int) -> list[str] | None:
    if "|" not in sep_line:
        return None
    cells = _split_table_row(sep_line)
    if len(cells) != expected_cols or not cells:
        return None
    alignments: list[str] = []
    for cell in cells:
        c = cell.strip()
        if not _TABLE_SEP_CELL_RE.match(c):
            return None
        if c.startswith(":") and c.endswith(":"):
            alignments.append("center")
        elif c.endswith(":"):
            alignments.append("right")
        else:
            alignments.append("left")
    return alignments


def _is_block_boundary(lines: list[str], idx: int) -> bool:
    line = lines[idx]
    if not line.strip():
        return True
    if _FENCE_RE.match(line) or _HEADING_RE.match(line) or _HR_RE.match(line):
        return True
    if line.lstrip().startswith(">"):
        return True
    if _UL_RE.match(line) or _OL_RE.match(line):
        return True
    if (
        "|" in line
        and idx + 1 < len(lines)
        and _parse_table_alignments(lines[idx + 1], len(_split_table_row(line))) is not None
    ):
        return True
    return False


def parse_markdown(markdown_text: str) -> list[BlockNode]:
    """Parse Markdown source text into a deterministic block AST."""
    lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks: list[BlockNode] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        # 1. Fenced code block
        fence_m = _FENCE_RE.match(line)
        if fence_m:
            lang = fence_m.group(1) or ""
            i += 1
            code_lines: list[str] = []
            while i < n and not re.match(r"^\s*```\s*$", lines[i]):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            blocks.append(CodeBlock(language=lang, code="\n".join(code_lines)))
            continue

        # 2. Horizontal rule
        if _HR_RE.match(line):
            blocks.append(HorizontalRuleBlock())
            i += 1
            continue

        # 3. Heading (# .. ####)
        head_m = _HEADING_RE.match(line)
        if head_m:
            level = len(head_m.group(1))
            blocks.append(HeadingBlock(level=level, inlines=parse_inlines(head_m.group(2).strip())))
            i += 1
            continue

        # 4. GFM Table
        if "|" in line and i + 1 < n:
            header_cells = _split_table_row(line)
            alignments = _parse_table_alignments(lines[i + 1], len(header_cells))
            if alignments is not None:
                i += 2
                body_rows: list[list[list[InlineNode]]] = []
                while i < n and lines[i].strip() and "|" in lines[i]:
                    row_cells = _split_table_row(lines[i])
                    if len(row_cells) < len(header_cells):
                        row_cells.extend([""] * (len(header_cells) - len(row_cells)))
                    elif len(row_cells) > len(header_cells):
                        row_cells = row_cells[: len(header_cells)]
                    body_rows.append([parse_inlines(c) for c in row_cells])
                    i += 1
                blocks.append(
                    TableBlock(
                        headers=[parse_inlines(h) for h in header_cells],
                        alignments=alignments,
                        rows=body_rows,
                    )
                )
                continue

        # 5. Blockquote
        if line.lstrip().startswith(">"):
            quote_paras: list[list[str]] = [[]]
            while i < n and lines[i].lstrip().startswith(">"):
                stripped = lines[i].lstrip()[1:]
                if stripped.startswith(" "):
                    stripped = stripped[1:]
                if not stripped.strip():
                    if quote_paras[-1]:
                        quote_paras.append([])
                else:
                    quote_paras[-1].append(stripped.strip())
                i += 1
            parsed_paras = [parse_inlines(" ".join(p)) for p in quote_paras if p]
            if parsed_paras:
                blocks.append(BlockquoteBlock(paragraphs=parsed_paras))
            continue

        # 6. Unordered or Ordered List
        ul_m = _UL_RE.match(line)
        ol_m = _OL_RE.match(line)
        if ul_m or ol_m:
            ordered = bool(ol_m)
            items: list[ListItem] = []
            while i < n:
                cur_ul = _UL_RE.match(lines[i])
                cur_ol = _OL_RE.match(lines[i])
                if ordered and cur_ol:
                    indent = len(cur_ol.group(1)) // 2
                    item_lines = [cur_ol.group(3).strip()]
                    num = cur_ol.group(2)
                    i += 1
                elif (not ordered) and cur_ul:
                    indent = len(cur_ul.group(1)) // 2
                    item_lines = [cur_ul.group(2).strip()]
                    num = None
                    i += 1
                elif not ordered and cur_ol:
                    break
                elif ordered and cur_ul and len(cur_ul.group(1)) >= 2:
                    indent = max(1, len(cur_ul.group(1)) // 2)
                    item_lines = [cur_ul.group(2).strip()]
                    num = None
                    i += 1
                else:
                    break

                # Consume wrapped continuation lines for this list item
                while i < n and lines[i].strip():
                    if _UL_RE.match(lines[i]) or _OL_RE.match(lines[i]):
                        break
                    if _is_block_boundary(lines, i):
                        break
                    if lines[i].startswith("  ") or not lines[i].startswith("#"):
                        item_lines.append(lines[i].strip())
                        i += 1
                    else:
                        break
                items.append(
                    ListItem(
                        inlines=parse_inlines(" ".join(item_lines)),
                        indent=indent,
                        number=num,
                    )
                )
            blocks.append(ListBlock(ordered=ordered, items=items))
            continue

        # 7. Paragraph
        para_lines = [line.strip()]
        i += 1
        while i < n and not _is_block_boundary(lines, i):
            para_lines.append(lines[i].strip())
            i += 1
        blocks.append(ParagraphBlock(inlines=parse_inlines(" ".join(para_lines))))

    return blocks


def inlines_to_plain_text(inlines: list[InlineNode]) -> str:
    """Flatten inline AST nodes to plain text (used for title extraction and column sizing)."""
    parts: list[str] = []
    for node in inlines:
        if isinstance(node, InlineText):
            parts.append(node.text)
        elif isinstance(node, (InlineBold, InlineItalic)):
            parts.append(inlines_to_plain_text(node.children))
        elif isinstance(node, InlineCode):
            parts.append(node.code)
        elif isinstance(node, InlineLink):
            parts.append(inlines_to_plain_text(node.label))
    return "".join(parts)


# ---------------------------------------------------------------------------
# Cross-OS Unicode TTF Font Discovery (ReportLab)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FontBundle:
    sans_regular: str
    sans_bold: str
    sans_italic: str
    sans_bold_italic: str
    mono_regular: str


_FONT_CACHE: FontBundle | None = None


def discover_and_register_fonts() -> FontBundle:
    """Discover Unicode TTF fonts across macOS/Linux/Windows and register with ReportLab."""
    global _FONT_CACHE
    if _FONT_CACHE is not None:
        return _FONT_CACHE

    candidates: list[dict[str, Path]] = [
        # macOS Supplemental
        {
            "regular": Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
            "bold": Path("/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
            "italic": Path("/System/Library/Fonts/Supplemental/Arial Italic.ttf"),
            "bold_italic": Path("/System/Library/Fonts/Supplemental/Arial Bold Italic.ttf"),
            "mono": Path("/System/Library/Fonts/Supplemental/Courier New.ttf"),
        },
        # Linux DejaVu
        {
            "regular": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            "bold": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            "italic": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"),
            "bold_italic": Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-BoldOblique.ttf"),
            "mono": Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
        },
        # Linux Liberation
        {
            "regular": Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
            "bold": Path("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
            "italic": Path("/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf"),
            "bold_italic": Path(
                "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf"
            ),
            "mono": Path("/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
        },
        # Windows
        {
            "regular": Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / "arial.ttf",
            "bold": Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / "arialbd.ttf",
            "italic": Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / "ariali.ttf",
            "bold_italic": Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / "arialbi.ttf",
            "mono": Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / "cour.ttf",
        },
    ]

    for cand in candidates:
        if cand["regular"].exists() and cand["bold"].exists() and cand["mono"].exists():
            reg_name = "AegisSans"
            bold_name = "AegisSans-Bold"
            ital_name = "AegisSans-Italic"
            bi_name = "AegisSans-BoldItalic"
            mono_name = "AegisMono"

            pdfmetrics.registerFont(TTFont(reg_name, str(cand["regular"])))
            pdfmetrics.registerFont(TTFont(bold_name, str(cand["bold"])))
            ital_path = cand["italic"] if cand["italic"].exists() else cand["regular"]
            bi_path = cand["bold_italic"] if cand["bold_italic"].exists() else cand["bold"]
            pdfmetrics.registerFont(TTFont(ital_name, str(ital_path)))
            pdfmetrics.registerFont(TTFont(bi_name, str(bi_path)))
            pdfmetrics.registerFont(TTFont(mono_name, str(cand["mono"])))

            pdfmetrics.registerFontFamily(
                reg_name,
                normal=reg_name,
                bold=bold_name,
                italic=ital_name,
                boldItalic=bi_name,
            )
            _FONT_CACHE = FontBundle(
                sans_regular=reg_name,
                sans_bold=bold_name,
                sans_italic=ital_name,
                sans_bold_italic=bi_name,
                mono_regular=mono_name,
            )
            return _FONT_CACHE

    _FONT_CACHE = FontBundle(
        sans_regular="Helvetica",
        sans_bold="Helvetica-Bold",
        sans_italic="Helvetica-Oblique",
        sans_bold_italic="Helvetica-BoldOblique",
        mono_regular="Courier",
    )
    return _FONT_CACHE


# ---------------------------------------------------------------------------
# PDF Renderer (ReportLab)
# ---------------------------------------------------------------------------


def _inlines_to_rl_xml(
    inlines: list[InlineNode],
    mono_font: str,
    *,
    code_color: str = "#0f172a",
    link_color: str = "#0369a1",
    internal_link_color: str = "#065f46",
) -> str:
    """Serialize inline AST nodes to ReportLab Paragraph XML, escaping all text first."""
    out: list[str] = []
    for node in inlines:
        if isinstance(node, InlineText):
            out.append(xml_escape(node.text))
        elif isinstance(node, InlineBold):
            inner = _inlines_to_rl_xml(
                node.children,
                mono_font,
                code_color=code_color,
                link_color=link_color,
                internal_link_color=internal_link_color,
            )
            out.append(f"<b>{inner}</b>")
        elif isinstance(node, InlineItalic):
            inner = _inlines_to_rl_xml(
                node.children,
                mono_font,
                code_color=code_color,
                link_color=link_color,
                internal_link_color=internal_link_color,
            )
            out.append(f"<i>{inner}</i>")
        elif isinstance(node, InlineCode):
            escaped_code = xml_escape(node.code)
            out.append(
                f'<font name="{xml_escape(mono_font)}" size="8.5" '
                f'color="{xml_escape(code_color)}">{escaped_code}</font>'
            )
        elif isinstance(node, InlineLink):
            label_xml = _inlines_to_rl_xml(
                node.label,
                mono_font,
                code_color=code_color,
                link_color=link_color,
                internal_link_color=internal_link_color,
            )
            url_esc = xml_escape(node.url)
            if node.url.startswith(("http://", "https://")):
                out.append(
                    f'<font color="{xml_escape(link_color)}">{label_xml}</font> ({url_esc})'
                )
            else:
                out.append(f'<font color="{xml_escape(internal_link_color)}">{label_xml}</font>')
    return "".join(out)


def _pdf_styles(fonts: FontBundle) -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "AegisCoverKicker",
            parent=base["Normal"],
            fontName=fonts.sans_bold,
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#10b981"),
            spaceAfter=4,
        ),
        "cover_title": ParagraphStyle(
            "AegisCoverTitle",
            parent=base["Title"],
            fontName=fonts.sans_bold,
            fontSize=18,
            leading=22,
            textColor=colors.white,
            spaceAfter=6,
        ),
        "cover_subtitle": ParagraphStyle(
            "AegisCoverSubtitle",
            parent=base["Normal"],
            fontName=fonts.sans_regular,
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#cbd5e1"),
            spaceAfter=4,
        ),
        "cover_meta": ParagraphStyle(
            "AegisCoverMeta",
            parent=base["Normal"],
            fontName=fonts.sans_regular,
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#94a3b8"),
        ),
        "h1": ParagraphStyle(
            "AegisH1",
            parent=base["Heading1"],
            fontName=fonts.sans_bold,
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=12,
            spaceAfter=6,
            keepWithNext=True,
        ),
        "h2": ParagraphStyle(
            "AegisH2",
            parent=base["Heading2"],
            fontName=fonts.sans_bold,
            fontSize=11.5,
            leading=15,
            textColor=colors.HexColor("#065f46"),
            spaceBefore=10,
            spaceAfter=4,
            keepWithNext=True,
        ),
        "h3": ParagraphStyle(
            "AegisH3",
            parent=base["Heading3"],
            fontName=fonts.sans_bold,
            fontSize=10,
            leading=13.5,
            textColor=colors.HexColor("#1e293b"),
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=True,
        ),
        "h4": ParagraphStyle(
            "AegisH4",
            parent=base["Heading4"],
            fontName=fonts.sans_bold,
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#334155"),
            spaceBefore=6,
            spaceAfter=2,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "AegisBody",
            parent=base["BodyText"],
            fontName=fonts.sans_regular,
            fontSize=9.2,
            leading=13.2,
            textColor=colors.HexColor("#1e293b"),
            spaceAfter=5,
        ),
        "list": ParagraphStyle(
            "AegisList",
            parent=base["BodyText"],
            fontName=fonts.sans_regular,
            fontSize=9.0,
            leading=12.8,
            textColor=colors.HexColor("#1e293b"),
            leftIndent=16,
            firstLineIndent=-10,
            spaceAfter=3,
        ),
        "quote": ParagraphStyle(
            "AegisQuote",
            parent=base["BodyText"],
            fontName=fonts.sans_regular,
            fontSize=8.8,
            leading=12.5,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=3,
        ),
        "code": ParagraphStyle(
            "AegisCode",
            parent=base["Code"],
            fontName=fonts.mono_regular,
            fontSize=7.4,
            leading=9.8,
            textColor=colors.HexColor("#0f172a"),
        ),
        "table_hdr": ParagraphStyle(
            "AegisTableHdr",
            parent=base["Normal"],
            fontName=fonts.sans_bold,
            fontSize=8.0,
            leading=10.5,
            textColor=colors.white,
        ),
        "table_cell": ParagraphStyle(
            "AegisTableCell",
            parent=base["Normal"],
            fontName=fonts.sans_regular,
            fontSize=7.8,
            leading=10.4,
            textColor=colors.HexColor("#0f172a"),
        ),
    }


def _compute_col_widths(table: TableBlock, total_width: float) -> list[float]:
    ncols = max(1, len(table.headers))
    weights: list[float] = []
    for col_idx in range(ncols):
        max_len = len(inlines_to_plain_text(table.headers[col_idx]))
        for row in table.rows:
            if col_idx < len(row):
                max_len = max(max_len, len(inlines_to_plain_text(row[col_idx])))
        weights.append(float(max(8, min(max_len, 48))))
    weight_sum = sum(weights) or float(ncols)
    raw_widths = [total_width * (w / weight_sum) for w in weights]
    min_w = 0.65 * inch
    adjusted = [max(min_w, w) for w in raw_widths]
    scale = total_width / sum(adjusted)
    return [w * scale for w in adjusted]


def _render_code_block_pdf(
    code_block: CodeBlock, st: dict[str, ParagraphStyle], width: float
) -> Table:
    wrapped_lines: list[str] = []
    for raw_line in code_block.code.split("\n"):
        if len(raw_line) <= 92:
            wrapped_lines.append(raw_line)
        else:
            wrapped = textwrap.wrap(
                raw_line,
                width=92,
                replace_whitespace=False,
                drop_whitespace=False,
                break_long_words=True,
                break_on_hyphens=False,
            )
            wrapped_lines.extend(wrapped or [""])
    if not wrapped_lines:
        wrapped_lines = [""]

    rows = [[Preformatted(line if line else " ", st["code"])] for line in wrapped_lines]
    tbl = Table(rows, colWidths=[width])
    style_cmds: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
        ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#0f172a")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 1),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 6),
    ]
    tbl.setStyle(TableStyle(style_cmds))
    return tbl


def render_pdf_from_ast(
    blocks: list[BlockNode],
    out_path: str | Path,
    *,
    title: str,
    subtitle: str | None = None,
    version: str = "1.0.0",
) -> Path:
    """Render parsed Markdown AST into a styled Letter-size PDF using ReportLab."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fonts = discover_and_register_fonts()
    st = _pdf_styles(fonts)

    left_margin = 0.65 * inch
    right_margin = 0.65 * inch
    content_width = LETTER[0] - left_margin - right_margin

    doc = SimpleDocTemplate(
        str(dest),
        pagesize=LETTER,
        leftMargin=left_margin,
        rightMargin=right_margin,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=title,
    )

    story: list[Any] = []

    # Cover banner block
    cover_flows: list[Any] = [
        Paragraph(
            xml_escape(f"AEGIS FORENSIC WRITE BLOCKER | DOCUMENTACIÓN TÉCNICA v{version}"),
            st["cover_kicker"],
        ),
        Paragraph(xml_escape(title), st["cover_title"]),
    ]
    if subtitle:
        cover_flows.append(Paragraph(xml_escape(subtitle), st["cover_subtitle"]))
    cover_flows.append(
        Paragraph(
            xml_escape(
                f"Versión: {version} | "
                "Estándares: NIST CFTT · ISO/IEC 27037 · ISO/IEC 27041 · Daubert"
            ),
            st["cover_meta"],
        )
    )
    cover_tbl = Table([[cover_flows]], colWidths=[content_width])
    cover_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("LINEBELOW", (0, 0), (-1, -1), 3.0, colors.HexColor("#10b981")),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    story.append(cover_tbl)
    story.append(Spacer(1, 12))

    skip_first_h1 = False
    if blocks and isinstance(blocks[0], HeadingBlock) and blocks[0].level == 1:
        if inlines_to_plain_text(blocks[0].inlines).strip().lower() == title.strip().lower():
            skip_first_h1 = True

    for idx, block in enumerate(blocks):
        if idx == 0 and skip_first_h1:
            continue

        if isinstance(block, HeadingBlock):
            style_key = f"h{min(max(block.level, 1), 4)}"
            xml_txt = _inlines_to_rl_xml(block.inlines, fonts.mono_regular)
            story.append(Paragraph(xml_txt, st[style_key]))
        elif isinstance(block, ParagraphBlock):
            xml_txt = _inlines_to_rl_xml(block.inlines, fonts.mono_regular)
            story.append(Paragraph(xml_txt, st["body"]))
        elif isinstance(block, HorizontalRuleBlock):
            story.append(Spacer(1, 4))
            story.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#cbd5e1")))
            story.append(Spacer(1, 6))
        elif isinstance(block, ListBlock):
            for item in block.items:
                bullet = f"{item.number}." if item.number is not None else "•"
                item_style = ParagraphStyle(
                    f"AegisListIndent{item.indent}",
                    parent=st["list"],
                    leftIndent=16 + item.indent * 14,
                    firstLineIndent=-11,
                )
                xml_txt = _inlines_to_rl_xml(item.inlines, fonts.mono_regular)
                story.append(Paragraph(f"<b>{xml_escape(bullet)}</b> {xml_txt}", item_style))
            story.append(Spacer(1, 4))
        elif isinstance(block, BlockquoteBlock):
            q_flows = [
                Paragraph(_inlines_to_rl_xml(p, fonts.mono_regular), st["quote"])
                for p in block.paragraphs
            ]
            q_tbl = Table([[q_flows]], colWidths=[content_width])
            q_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#ecfdf5")),
                        ("LINEBEFORE", (0, 0), (0, -1), 3.0, colors.HexColor("#059669")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 10),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                        ("TOPPADDING", (0, 0), (-1, -1), 7),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(q_tbl)
            story.append(Spacer(1, 6))
        elif isinstance(block, CodeBlock):
            story.append(_render_code_block_pdf(block, st, content_width))
            story.append(Spacer(1, 6))
        elif isinstance(block, TableBlock):
            col_widths = _compute_col_widths(block, content_width)
            table_data: list[list[Paragraph]] = []
            hdr_row = [
                Paragraph(
                    _inlines_to_rl_xml(
                        h,
                        fonts.mono_regular,
                        code_color="#e2e8f0",
                        link_color="#7dd3fc",
                        internal_link_color="#6ee7b7",
                    ),
                    st["table_hdr"],
                )
                for h in block.headers
            ]
            table_data.append(hdr_row)
            for row in block.rows:
                table_data.append(
                    [
                        Paragraph(_inlines_to_rl_xml(cell, fonts.mono_regular), st["table_cell"])
                        for cell in row
                    ]
                )
            tbl = Table(table_data, colWidths=col_widths, repeatRows=1)
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        (
                            "ROWBACKGROUNDS",
                            (0, 1),
                            (-1, -1),
                            [colors.white, colors.HexColor("#f8fafc")],
                        ),
                        ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(tbl)
            story.append(Spacer(1, 8))

    def _draw_footer(canvas: Any, doc_obj: Any) -> None:
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.setLineWidth(0.5)
        canvas.line(left_margin, 0.48 * inch, LETTER[0] - right_margin, 0.48 * inch)
        canvas.setFont(fonts.sans_regular, 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(
            left_margin,
            0.34 * inch,
            f"Aegis Forensic Write Blocker v{version} — Documentación Pericial",
        )
        canvas.drawRightString(
            LETTER[0] - right_margin,
            0.34 * inch,
            f"Página {doc_obj.page}",
        )
        canvas.restoreState()

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return dest


# ---------------------------------------------------------------------------
# DOCX Renderer (python-docx)
# ---------------------------------------------------------------------------


def _set_cell_shading(cell: Any, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def _set_cell_margins(
    cell: Any, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110
) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for edge, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{edge}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def _set_table_borders(table: Any, color: str = "CBD5E1") -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tbl_pr.append(borders)


def _set_repeat_header_row(row: Any) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tr_pr.append(tbl_header)


def _set_paragraph_box(
    paragraph: Any,
    *,
    fill: str,
    left_border_color: str,
    left_border_sz: str = "18",
) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    p_pr.append(shd)

    p_bdr = OxmlElement("w:pBdr")
    left = OxmlElement("w:left")
    left.set(qn("w:val"), "single")
    left.set(qn("w:sz"), left_border_sz)
    left.set(qn("w:space"), "8")
    left.set(qn("w:color"), left_border_color)
    p_bdr.append(left)
    p_pr.append(p_bdr)


def _add_inlines_to_paragraph(
    paragraph: Any,
    inlines: list[InlineNode],
    *,
    bold: bool = False,
    italic: bool = False,
    color: RGBColor | None = None,
    font_size_pt: float | None = None,
) -> None:
    for node in inlines:
        if isinstance(node, InlineText):
            run = paragraph.add_run(node.text)
            run.bold = bold
            run.italic = italic
            if color is not None:
                run.font.color.rgb = color
            if font_size_pt is not None:
                run.font.size = Pt(font_size_pt)
        elif isinstance(node, InlineBold):
            _add_inlines_to_paragraph(
                paragraph,
                node.children,
                bold=True,
                italic=italic,
                color=color,
                font_size_pt=font_size_pt,
            )
        elif isinstance(node, InlineItalic):
            _add_inlines_to_paragraph(
                paragraph,
                node.children,
                bold=bold,
                italic=True,
                color=color,
                font_size_pt=font_size_pt,
            )
        elif isinstance(node, InlineCode):
            run = paragraph.add_run(node.code)
            run.font.name = "Courier New"
            run.bold = bold
            if font_size_pt is not None:
                run.font.size = Pt(max(8.0, font_size_pt - 0.5))
            else:
                run.font.size = Pt(9.0)
            if color is not None:
                run.font.color.rgb = color
        elif isinstance(node, InlineLink):
            _add_inlines_to_paragraph(
                paragraph,
                node.label,
                bold=bold,
                italic=italic,
                color=RGBColor(0x03, 0x69, 0xA1),
                font_size_pt=font_size_pt,
            )
            if node.url.startswith(("http://", "https://")):
                r_url = paragraph.add_run(f" ({node.url})")
                r_url.font.size = Pt(font_size_pt or 9.5)
                r_url.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)


def render_docx_from_ast(
    blocks: list[BlockNode],
    out_path: str | Path,
    *,
    title: str,
    subtitle: str | None = None,
    version: str = "1.0.0",
) -> Path:
    """Render parsed Markdown AST into a styled DOCX using python-docx."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    doc = Document()
    for section in doc.sections:
        section.page_width = Inches(8.5)
        section.page_height = Inches(11.0)
        section.left_margin = Inches(0.75)
        section.right_margin = Inches(0.75)
        section.top_margin = Inches(0.75)
        section.bottom_margin = Inches(0.75)
        footer_p = section.footer.paragraphs[0]
        footer_r = footer_p.add_run(
            f"Aegis Forensic Write Blocker v{version} — Documentación Pericial"
        )
        footer_r.font.size = Pt(8.5)
        footer_r.font.color.rgb = RGBColor(0x64, 0x74, 0x8B)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Arial"
    normal_style.font.size = Pt(10)

    # Cover header table
    cover = doc.add_table(rows=1, cols=1)
    cover.alignment = WD_TABLE_ALIGNMENT.CENTER
    cover.autofit = False
    cover_cell = cover.cell(0, 0)
    cover_cell.width = Inches(7.0)
    _set_cell_shading(cover_cell, "0F172A")
    _set_cell_margins(cover_cell, top=180, bottom=180, left=200, right=200)

    p_kicker = cover_cell.paragraphs[0]
    r_kicker = p_kicker.add_run(f"AEGIS FORENSIC WRITE BLOCKER | DOCUMENTACIÓN TÉCNICA v{version}")
    r_kicker.bold = True
    r_kicker.font.size = Pt(8.5)
    r_kicker.font.color.rgb = RGBColor(0x10, 0xB9, 0x81)

    p_title = cover_cell.add_paragraph()
    r_title = p_title.add_run(title)
    r_title.bold = True
    r_title.font.size = Pt(16)
    r_title.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    if subtitle:
        p_sub = cover_cell.add_paragraph()
        r_sub = p_sub.add_run(subtitle)
        r_sub.font.size = Pt(10)
        r_sub.font.color.rgb = RGBColor(0xCB, 0xD5, 0xE1)

    p_meta = cover_cell.add_paragraph()
    r_meta = p_meta.add_run(
        f"Versión: {version} | Estándares: NIST CFTT · ISO/IEC 27037 · ISO/IEC 27041 · Daubert"
    )
    r_meta.font.size = Pt(8.5)
    r_meta.font.color.rgb = RGBColor(0x94, 0xA3, 0xB8)

    doc.add_paragraph()

    skip_first_h1 = False
    if blocks and isinstance(blocks[0], HeadingBlock) and blocks[0].level == 1:
        if inlines_to_plain_text(blocks[0].inlines).strip().lower() == title.strip().lower():
            skip_first_h1 = True

    for idx, block in enumerate(blocks):
        if idx == 0 and skip_first_h1:
            continue

        if isinstance(block, HeadingBlock):
            lvl = min(max(block.level, 1), 4)
            h_p = doc.add_heading(level=lvl)
            color = (
                RGBColor(0x06, 0x5F, 0x46)
                if lvl == 2
                else RGBColor(0x0F, 0x17, 0x2A)
            )
            _add_inlines_to_paragraph(h_p, block.inlines, bold=True, color=color)
        elif isinstance(block, ParagraphBlock):
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(6)
            _add_inlines_to_paragraph(p, block.inlines, font_size_pt=10)
        elif isinstance(block, HorizontalRuleBlock):
            p = doc.add_paragraph()
            p_pr = p._p.get_or_add_pPr()
            p_bdr = OxmlElement("w:pBdr")
            bot = OxmlElement("w:bottom")
            bot.set(qn("w:val"), "single")
            bot.set(qn("w:sz"), "6")
            bot.set(qn("w:space"), "1")
            bot.set(qn("w:color"), "CBD5E1")
            p_bdr.append(bot)
            p_pr.append(p_bdr)
        elif isinstance(block, ListBlock):
            for item in block.items:
                style_name = "List Number" if item.number is not None else "List Bullet"
                p = doc.add_paragraph(style=style_name)
                if item.indent > 0:
                    p.paragraph_format.left_indent = Inches(0.25 * (item.indent + 1))
                p.paragraph_format.space_after = Pt(3)
                _add_inlines_to_paragraph(p, item.inlines, font_size_pt=9.8)
        elif isinstance(block, BlockquoteBlock):
            for q_para in block.paragraphs:
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Inches(0.18)
                p.paragraph_format.space_before = Pt(4)
                p.paragraph_format.space_after = Pt(4)
                _set_paragraph_box(
                    p, fill="ECFDF5", left_border_color="059669", left_border_sz="24"
                )
                _add_inlines_to_paragraph(
                    p, q_para, color=RGBColor(0x0F, 0x17, 0x2A), font_size_pt=9.5
                )
        elif isinstance(block, CodeBlock):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.12)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(6)
            _set_paragraph_box(p, fill="F8FAFC", left_border_color="0F172A", left_border_sz="16")
            run = p.add_run(block.code)
            run.font.name = "Courier New"
            run.font.size = Pt(8.5)
            run.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
        elif isinstance(block, TableBlock):
            ncols = len(block.headers)
            tbl = doc.add_table(rows=1 + len(block.rows), cols=ncols)
            tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
            _set_table_borders(tbl, color="CBD5E1")
            _set_repeat_header_row(tbl.rows[0])

            for c_idx, h_inlines in enumerate(block.headers):
                cell = tbl.cell(0, c_idx)
                _set_cell_shading(cell, "0F172A")
                _set_cell_margins(cell)
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                _add_inlines_to_paragraph(
                    p,
                    h_inlines,
                    bold=True,
                    color=RGBColor(0xFF, 0xFF, 0xFF),
                    font_size_pt=8.5,
                )

            for r_idx, row_cells in enumerate(block.rows, start=1):
                bg = "F8FAFC" if r_idx % 2 == 0 else "FFFFFF"
                for c_idx, cell_inlines in enumerate(row_cells):
                    cell = tbl.cell(r_idx, c_idx)
                    _set_cell_shading(cell, bg)
                    _set_cell_margins(cell)
                    p = cell.paragraphs[0]
                    p.paragraph_format.space_after = Pt(0)
                    _add_inlines_to_paragraph(
                        p,
                        cell_inlines,
                        color=RGBColor(0x0F, 0x17, 0x2A),
                        font_size_pt=8.5,
                    )
            doc.add_paragraph()

    doc.save(str(dest))
    return dest


# ---------------------------------------------------------------------------
# Public High-Level API & CLI Entrypoint
# ---------------------------------------------------------------------------


def build_documents_from_markdown(
    input_md: str | Path,
    *,
    pdf_out: str | Path | None = None,
    docx_out: str | Path | None = None,
    title: str | None = None,
    subtitle: str | None = None,
    version: str = "1.0.0",
) -> tuple[Path | None, Path | None]:
    """Parse a Markdown file and render requested PDF and/or DOCX outputs."""
    src = Path(input_md)
    md_text = src.read_text(encoding="utf-8")
    blocks = parse_markdown(md_text)

    resolved_title = title
    if not resolved_title:
        for b in blocks:
            if isinstance(b, HeadingBlock) and b.level == 1:
                resolved_title = inlines_to_plain_text(b.inlines).strip()
                break
        if not resolved_title:
            resolved_title = src.stem.replace("-", " ").title()

    pdf_path = (
        render_pdf_from_ast(
            blocks, pdf_out, title=resolved_title, subtitle=subtitle, version=version
        )
        if pdf_out is not None
        else None
    )
    docx_path = (
        render_docx_from_ast(
            blocks, docx_out, title=resolved_title, subtitle=subtitle, version=version
        )
        if docx_out is not None
        else None
    )
    return pdf_path, docx_path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="aegis-doc",
        description="Deterministic Markdown -> PDF & DOCX documentation builder for Aegis.",
    )
    parser.add_argument("--input", type=Path, required=True, help="Source Markdown (.md) file")
    parser.add_argument("--pdf", type=Path, default=None, help="Output PDF path")
    parser.add_argument("--docx", type=Path, default=None, help="Output DOCX path")
    parser.add_argument("--title", type=str, default=None, help="Document cover title")
    parser.add_argument("--subtitle", type=str, default=None, help="Document cover subtitle")
    parser.add_argument("--version", type=str, default="1.0.0", help="Release version string")
    args = parser.parse_args(argv)

    if args.pdf is None and args.docx is None:
        parser.error("At least one of --pdf or --docx must be specified.")

    pdf_path, docx_path = build_documents_from_markdown(
        args.input,
        pdf_out=args.pdf,
        docx_out=args.docx,
        title=args.title,
        subtitle=args.subtitle,
        version=args.version,
    )
    generated = [str(p) for p in (pdf_path, docx_path) if p is not None]
    print("Generated: " + ", ".join(generated))


if __name__ == "__main__":
    main()
