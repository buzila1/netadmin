"""Минимальный генератор DOCX (OOXML) без сторонних библиотек.

Поддерживает заголовки, абзацы, таблицы и разрывы страниц — этого достаточно
для паспорта рабочего места и кабельного журнала.
"""

from __future__ import annotations

import html
import os
import zipfile
from datetime import datetime, timezone

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"""

ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"""

DOC_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{W}">
<w:docDefaults>
  <w:rPrDefault><w:rPr>
    <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>
    <w:sz w:val="24"/><w:szCs w:val="24"/><w:lang w:val="ru-RU"/>
  </w:rPr></w:rPrDefault>
  <w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault>
</w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal">
  <w:name w:val="Normal"/><w:qFormat/>
</w:style>
<w:style w:type="paragraph" w:styleId="Heading1">
  <w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
  <w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr>
  <w:rPr><w:b/><w:sz w:val="32"/><w:szCs w:val="32"/></w:rPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Heading2">
  <w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
  <w:pPr><w:keepNext/><w:spacing w:before="200" w:after="100"/><w:outlineLvl w:val="1"/></w:pPr>
  <w:rPr><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr>
</w:style>
</w:styles>"""

APP = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>netadmin</Application>
</Properties>"""


def esc(text) -> str:
    return html.escape("" if text is None else str(text))


def _run(text, bold=False, italic=False, size=24, color=None) -> str:
    rpr = ["<w:rPr>"]
    if bold:
        rpr.append("<w:b/>")
    if italic:
        rpr.append("<w:i/>")
    if color:
        rpr.append(f'<w:color w:val="{color}"/>')
    rpr.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
    rpr.append("</w:rPr>")
    lines = str(text).split("\n")
    inner = "<w:br/>".join(
        f'<w:t xml:space="preserve">{esc(line)}</w:t>' for line in lines
    )
    return f"<w:r>{''.join(rpr)}{inner}</w:r>"


def _paragraph(text, bold=False, italic=False, size=24, align=None,
               style=None, space_after=120, color=None) -> str:
    ppr = ["<w:pPr>"]
    if style:
        ppr.append(f'<w:pStyle w:val="{style}"/>')
    if align:
        ppr.append(f'<w:jc w:val="{align}"/>')
    ppr.append(f'<w:spacing w:after="{space_after}"/>')
    ppr.append("</w:pPr>")
    return f"<w:p>{''.join(ppr)}{_run(text, bold, italic, size, color)}</w:p>"


def _cell(text, bold=False, shade=None, width=2500, size=20, align=None) -> str:
    tcpr = [f'<w:tcPr><w:tcW w:w="{width}" w:type="pct"/>']
    if shade:
        tcpr.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{shade}"/>')
    tcpr.append('<w:vAlign w:val="center"/></w:tcPr>')
    para = _paragraph(text, bold=bold, size=size, align=align, space_after=20)
    return f"<w:tc>{''.join(tcpr)}{para}</w:tc>"


def _table(headers, rows, widths=None) -> str:
    ncols = len(headers) if headers else (len(rows[0]) if rows else 1)
    widths = widths or [max(1, 5000 // ncols)] * ncols
    borders = (
        '<w:tblBorders>'
        + "".join(
            f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="8A93A6"/>'
            for side in ("top", "left", "bottom", "right", "insideH", "insideV")
        )
        + "</w:tblBorders>"
    )
    parts = [
        '<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/>',
        borders,
        '<w:tblLayout w:type="autofit"/></w:tblPr>',
    ]
    if headers:
        parts.append('<w:tr><w:trPr><w:tblHeader/></w:trPr>')
        for i, head in enumerate(headers):
            parts.append(_cell(head, bold=True, shade="DCE6F5", width=widths[i]))
        parts.append("</w:tr>")
    for row in rows:
        parts.append("<w:tr>")
        for i in range(ncols):
            value = row[i] if i < len(row) else ""
            parts.append(_cell(value, width=widths[i]))
        parts.append("</w:tr>")
    parts.append("</w:tbl>")
    return "".join(parts)


def _sect_pr(landscape: bool = False) -> str:
    if landscape:
        return (
            "<w:sectPr>"
            '<w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>'
            '<w:pgMar w:top="850" w:right="1134" w:bottom="850" w:left="1134" '
            'w:header="708" w:footer="708" w:gutter="0"/>'
            "</w:sectPr>"
        )
    return (
        "<w:sectPr>"
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="850" w:bottom="1134" w:left="1701" '
        'w:header="708" w:footer="708" w:gutter="0"/>'
        "</w:sectPr>"
    )


class DocxBuilder:
    def __init__(self, title: str = "", author: str = "netadmin",
                 landscape: bool = False):
        self.title = title
        self.author = author
        self.landscape = landscape
        self.blocks: list[str] = []

    # --- содержимое -------------------------------------------------------
    def heading(self, text: str, level: int = 1) -> "DocxBuilder":
        style = "Heading1" if level == 1 else "Heading2"
        size = 32 if level == 1 else 28
        self.blocks.append(
            _paragraph(text, bold=True, size=size, style=style, space_after=120)
        )
        return self

    def paragraph(self, text: str = "", bold: bool = False, italic: bool = False,
                  size: int = 24, align: str | None = None,
                  color: str | None = None) -> "DocxBuilder":
        self.blocks.append(
            _paragraph(text, bold=bold, italic=italic, size=size,
                       align=align, color=color)
        )
        return self

    def spacer(self, size: int = 12) -> "DocxBuilder":
        self.blocks.append(_paragraph("", size=size, space_after=0))
        return self

    def table(self, headers, rows, widths=None) -> "DocxBuilder":
        self.blocks.append(_table(headers, rows, widths))
        self.blocks.append(_paragraph("", size=12, space_after=0))
        return self

    def page_break(self) -> "DocxBuilder":
        self.blocks.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
        return self

    # --- сохранение -------------------------------------------------------
    def save(self, path: str) -> str:
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)
        body = "".join(self.blocks) + _sect_pr(self.landscape)
        document = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>'
        )
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        core = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{esc(self.title)}</dc:title>"
            f"<dc:creator>{esc(self.author)}</dc:creator>"
            f"<cp:lastModifiedBy>{esc(self.author)}</cp:lastModifiedBy>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{created}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{created}</dcterms:modified>'
            "</cp:coreProperties>"
        )
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", CONTENT_TYPES)
            z.writestr("_rels/.rels", ROOT_RELS)
            z.writestr("docProps/core.xml", core)
            z.writestr("docProps/app.xml", APP)
            z.writestr("word/document.xml", document)
            z.writestr("word/styles.xml", STYLES)
            z.writestr("word/_rels/document.xml.rels", DOC_RELS)
        return path
