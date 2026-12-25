"""Построение HTML-отчётов: страницы, карточки, таблицы, значки, графики."""

from __future__ import annotations

import html
import os

from . import util

CSS = """
:root{
  --bg:#f5f7fb; --panel:#ffffff; --ink:#172033; --muted:#6b7688;
  --line:#e3e8f0; --brand:#2f6fed; --ok:#1a7f37; --warn:#b26a00; --err:#c62828;
  --ok-bg:#e8f5ec; --warn-bg:#fff4e0; --err-bg:#fdecec; --info-bg:#eaf1ff;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:15px/1.55 "Segoe UI",Roboto,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:24px 20px 56px}
header.top{background:linear-gradient(120deg,#12213d,#2f6fed);color:#fff;
  border-radius:14px;padding:26px 28px;margin-bottom:22px;
  box-shadow:0 10px 26px rgba(30,60,130,.18)}
header.top h1{margin:0 0 6px;font-size:26px;letter-spacing:.2px}
header.top .sub{opacity:.85;font-size:14px}
header.top .meta{margin-top:14px;font-size:12.5px;opacity:.8}
section{margin:22px 0}
h2{font-size:18px;margin:0 0 12px;padding-left:10px;border-left:4px solid var(--brand)}
h3{font-size:15px;margin:18px 0 8px;color:#2a3852}
.cards{display:flex;flex-wrap:wrap;gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;
  padding:14px 16px;min-width:150px;flex:1 1 150px;
  box-shadow:0 2px 6px rgba(20,40,80,.04)}
.card .label{font-size:11.5px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.card .value{font-size:22px;font-weight:650;margin-top:4px}
.card .hint{font-size:12px;color:var(--muted);margin-top:2px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;
  padding:16px 18px;box-shadow:0 2px 6px rgba(20,40,80,.04);overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{background:#f0f4fb;font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:#46536b;
  position:sticky;top:0}
tr:hover td{background:#fafcff}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;
  font-weight:600;white-space:nowrap}
.badge.ok{background:var(--ok-bg);color:var(--ok)}
.badge.err{background:var(--err-bg);color:var(--err)}
.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.info{background:var(--info-bg);color:var(--brand)}
.badge.mute{background:#eef1f6;color:var(--muted)}
.muted{color:var(--muted)}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}
.bar{height:8px;background:#edf1f8;border-radius:6px;overflow:hidden;min-width:90px}
.bar > span{display:block;height:100%;background:var(--brand);border-radius:6px}
.bar.ok > span{background:var(--ok)}
.bar.warn > span{background:#e0a100}
.bar.err > span{background:var(--err)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media (max-width:860px){.grid2{grid-template-columns:1fr}}
.kv{width:100%;font-size:13.5px}
.kv td:first-child{width:38%;color:var(--muted)}
footer{margin-top:32px;font-size:12px;color:var(--muted);text-align:center}
.legend{display:flex;flex-wrap:wrap;gap:14px;margin:8px 0 2px;font-size:13px}
.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px}
a{color:var(--brand);text-decoration:none}
a:hover{text-decoration:underline}
.note{background:#fffbe8;border:1px solid #f3e3a6;border-radius:10px;padding:10px 14px;
  font-size:13px;color:#6a5310}
@media print{
  body{background:#fff}
  header.top{box-shadow:none;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .panel,.card{box-shadow:none}
  section{break-inside:avoid}
}
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def page(title: str, body: str, subtitle: str = "", meta: str = "") -> str:
    meta = meta or f"Сформировано: {util.now_iso()} · netadmin"
    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
<header class="top">
  <h1>{esc(title)}</h1>
  {f'<div class="sub">{esc(subtitle)}</div>' if subtitle else ''}
  <div class="meta">{esc(meta)}</div>
</header>
{body}
<footer>Отчёт создан программой netadmin · {util.now_iso()}</footer>
</div>
</body>
</html>
"""


def cards(items) -> str:
    """items: [(label, value, hint), ...]"""
    parts = ['<div class="cards">']
    for item in items:
        label, value = item[0], item[1]
        hint = item[2] if len(item) > 2 else ""
        parts.append(
            '<div class="card">'
            f'<div class="label">{esc(label)}</div>'
            f'<div class="value">{value}</div>'
            f'<div class="hint">{esc(hint)}</div>'
            "</div>"
        )
    parts.append("</div>")
    return "\n".join(parts)


def badge(text: str, kind: str = "ok") -> str:
    return f'<span class="badge {esc(kind)}">{esc(text)}</span>'


def bar(value: float, maximum: float = 100.0, kind: str = "") -> str:
    pct = 0.0 if not maximum else max(0.0, min(100.0, value * 100.0 / maximum))
    cls = f"bar {kind}".strip()
    return f'<div class="{cls}"><span style="width:{pct:.1f}%"></span></div>'


def table(headers, rows, num_cols=(), empty: str = "Нет данных") -> str:
    """rows: список списков, элементы уже HTML-безопасные строки."""
    if not rows:
        return f'<div class="panel muted">{esc(empty)}</div>'
    head = "".join(
        f'<th class="num">{h}</th>' if i in num_cols else f"<th>{h}</th>"
        for i, h in enumerate(headers)
    )
    body = []
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            cls = ' class="num"' if i in num_cols else ""
            cells.append(f"<td{cls}>{cell}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return (
        '<div class="panel"><table><thead><tr>'
        + head
        + "</tr></thead><tbody>"
        + "".join(body)
        + "</tbody></table></div>"
    )


def kv_table(pairs) -> str:
    rows = "".join(f"<tr><td>{esc(k)}</td><td>{v}</td></tr>" for k, v in pairs)
    return f'<div class="panel"><table class="kv">{rows}</table></div>'


def sparkline(values, width: int = 720, height: int = 90, color: str = "#2f6fed") -> str:
    """Простой линейный график в SVG по списку чисел."""
    values = [float(v or 0) for v in values]
    if len(values) < 2:
        return '<div class="muted">Недостаточно данных для графика</div>'
    peak = max(values) or 1.0
    step = width / (len(values) - 1)
    pts = []
    for i, v in enumerate(values):
        x = i * step
        y = height - (v / peak) * (height - 8) - 4
        pts.append(f"{x:.1f},{y:.1f}")
    poly = " ".join(pts)
    area = f"0,{height} " + poly + f" {width},{height}"
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        'preserveAspectRatio="none" role="img">'
        f'<polygon points="{area}" fill="{color}" opacity="0.10"/>'
        f'<polyline points="{poly}" fill="none" stroke="{color}" stroke-width="2"/>'
        "</svg>"
        f'<div class="muted" style="font-size:12px">Максимум: {util.human_bps(peak)}</div>'
    )


def panel(body: str) -> str:
    return f'<div class="panel">{body}</div>'


def note(text: str) -> str:
    return f'<div class="note">{text}</div>'


def save(path: str, title: str, body: str, subtitle: str = "") -> str:
    util.ensure_dir(os.path.dirname(os.path.abspath(path)))
    util.write_text(path, page(title, body, subtitle))
    return path


def rel(path: str) -> str:
    return esc(os.path.basename(path))
