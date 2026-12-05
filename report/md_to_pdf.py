"""README.md -> report/Security_Report.pdf (kiçik, asılılıqsız Markdown çevirici; reportlab lazımdır)."""
import os
import re
import textwrap

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (HRFlowable, PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle, KeepTogether)

HERE = os.path.dirname(os.path.abspath(__file__))
SRC, OUT = os.path.join(HERE, "..", "README.md"), os.path.join(HERE, "Security_Report.pdf")
FONT_DIR = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("Sans", FONT_DIR + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("Sans-B", FONT_DIR + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("Sans-I", FONT_DIR + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFont(TTFont("Mono", FONT_DIR + "DejaVuSansMono.ttf"))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-B", italic="Sans-I", boldItalic="Sans-B")

NAVY, GREY, LIGHT = colors.HexColor("#1f2d4d"), colors.HexColor("#555555"), colors.HexColor("#f2f4f8")
RISK = {"Critical": "#b00020", "High": "#d9480f", "Medium": "#b7791f", "Low": "#2f855a"}

S = {
    "title": ParagraphStyle("t", fontName="Sans-B", fontSize=20, leading=25, textColor=NAVY, spaceAfter=4),
    "h2": ParagraphStyle("h2", fontName="Sans-B", fontSize=14, leading=18, textColor=NAVY, spaceBefore=14, spaceAfter=6),
    "h3": ParagraphStyle("h3", fontName="Sans-B", fontSize=11, leading=14, textColor=NAVY, spaceBefore=10, spaceAfter=4),
    "p": ParagraphStyle("p", fontName="Sans", fontSize=9, leading=13, spaceAfter=5, alignment=TA_LEFT),
    "li": ParagraphStyle("li", fontName="Sans", fontSize=9, leading=13, leftIndent=14, bulletIndent=3, spaceAfter=2),
    "quote": ParagraphStyle("q", fontName="Sans-I", fontSize=8.5, leading=12, leftIndent=8, textColor=GREY,
                            borderPadding=(4, 4, 4, 6), backColor=LIGHT, spaceBefore=3, spaceAfter=8),
    "cell": ParagraphStyle("c", fontName="Sans", fontSize=7.6, leading=10),
    "cellh": ParagraphStyle("ch", fontName="Sans-B", fontSize=7.6, leading=10, textColor=colors.white),
    "code": ParagraphStyle("code", fontName="Mono", fontSize=7, leading=9, backColor=LIGHT, borderPadding=5,
                           leftIndent=4, spaceBefore=3, spaceAfter=9),
}


def inline(text):
    """Markdown inline -> reportlab mini-HTML (**qalın**, `kod`)."""
    parts = re.split(r"(`[^`]+`)", text)
    out = []
    for part in parts:
        if part.startswith("`") and part.endswith("`") and len(part) > 1:
            code = part[1:-1].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            out.append(f'<font name="Mono" size="7.8" color="#8a1c4a">{code}</font>')
        else:
            t = part.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
            for level, col in RISK.items():                       # risk sözlərini rəngləndir
                t = t.replace(f"<b>{level}</b>", f'<b><font color="{col}">{level}</font></b>')
            out.append(t)
    return "".join(out)


def build_table(rows, width):
    header, body = rows[0], rows[1:]
    ncol = len(header)
    clean = lambda c: re.sub(r"[`*]", "", c)
    longest_word = [max(len(w) for r in rows for w in clean(r[i]).split() or [""]) for i in range(ncol)]
    maxlen = [max(len(clean(r[i])) for r in rows) for i in range(ncol)]
    weights = [max(longest_word[i] + 3, min(maxlen[i], 45)) for i in range(ncol)]
    total = sum(weights)
    widths = [width * w / total for w in weights]
    data = [[Paragraph(inline(c), S["cellh"]) for c in header]]
    data += [[Paragraph(inline(c), S["cell"]) for c in r] for r in body]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9ced8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Sans", 7)
    canvas.setFillColor(GREY)
    canvas.drawString(18 * mm, 10 * mm, "NV ProjectLab — Login Security Review")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Səhifə {doc.page}")
    canvas.restoreState()


def convert():
    lines = open(SRC, encoding="utf-8").read().split("\n")
    doc = SimpleDocTemplate(OUT, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title="Login Səhifəsinin Təhlükəsizlik Analizi",
                            author="NV ProjectLab Cybersecurity Task")
    width = A4[0] - 36 * mm
    story, i, first_h1 = [], 0, True
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):                                   # kod bloku
            i += 1
            code = []
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i])
                i += 1
            wrapped = []
            for c in code:
                wrapped += textwrap.wrap(c, 105, subsequent_indent="    ", replace_whitespace=False,
                                         drop_whitespace=False) or [""]
            story.append(Preformatted("\n".join(wrapped), S["code"]))
        elif ln.startswith("# "):
            story.append(Paragraph(inline(ln[2:]), S["title"]))
            story.append(HRFlowable(width="100%", thickness=1.2, color=NAVY, spaceAfter=6))
        elif ln.startswith("## "):
            story.append(Paragraph(inline(ln[3:]), S["h2"]))
        elif ln.startswith("### "):
            story.append(Paragraph(inline(ln[4:]), S["h3"]))
        elif ln.startswith("|"):                                   # cədvəl
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            i -= 1
            story.append(build_table(rows, width))
            story.append(Spacer(1, 8))
        elif ln.startswith("> "):
            story.append(Paragraph(inline(ln[2:]), S["quote"]))
        elif re.match(r"^- ", ln):
            story.append(Paragraph(inline(ln[2:]), S["li"], bulletText="•"))
        elif re.match(r"^\d+\. ", ln):
            num, rest = ln.split(". ", 1)
            story.append(Paragraph(inline(rest), S["li"], bulletText=f"{num}."))
        elif ln.strip():
            story.append(Paragraph(inline(ln), S["p"]))
        i += 1
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    print("yaradıldı:", os.path.abspath(OUT))


if __name__ == "__main__":
    convert()
