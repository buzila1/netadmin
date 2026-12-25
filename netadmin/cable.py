"""Задание 9. Составление кабельного журнала.

Кабельный журнал ведётся в SQLite: код кабеля, узел/порт с обеих сторон,
тип кабеля, длина, цвет, даты прокладки и проверки, статус, примечание.
Есть добавление/изменение/удаление, фильтры, статистика и экспорт
в HTML, DOCX, CSV.
"""

from __future__ import annotations

import csv
import os
import re

from . import db as dbmod
from . import docx as docxmod
from . import report, util

CABLE_TYPES = [
    "U/UTP cat5e", "F/UTP cat6", "U/FTP cat6a", "оптика OM3", "оптика OM4",
    "оптика OS2", "коаксиал", "телефонный",
]
STATUSES = ["проложен", "резерв", "неисправен", "демонтирован"]
STATUS_KIND = {"проложен": "ok", "резерв": "info", "неисправен": "err", "демонтирован": "mute"}
COLORS = ["серый", "синий", "белый", "жёлтый", "оранжевый", "зелёный",
          "красный", "фиолетовый", "чёрный"]

COLUMNS = [
    "id", "code", "from_node", "from_port", "to_node", "to_port", "cable_type",
    "length_m", "color", "laid_on", "status", "tested_on", "notes",
]


# --------------------------------------------------------------------------
# Валидация
# --------------------------------------------------------------------------


def _is_date(value: str) -> bool:
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value))


def validate(data: dict, conn=None, exclude_id: int | None = None) -> list[str]:
    errors: list[str] = []
    code = (data.get("code") or "").strip()
    if not code:
        errors.append("Не указан код (номер) кабеля.")
    elif conn is not None:
        row = conn.execute(
            "SELECT id FROM cables WHERE lower(code)=lower(?) AND id<>?",
            (code, exclude_id or -1),
        ).fetchone()
        if row:
            errors.append(f"Кабель с кодом «{code}» уже есть в журнале (id={row['id']}).")

    for key, title in (("from_node", "узел А"), ("from_port", "порт А"),
                       ("to_node", "узел Б"), ("to_port", "порт Б")):
        if not str(data.get(key) or "").strip():
            errors.append(f"Не заполнено поле «{title}» ({key}).")

    if str(data.get("from_node") or "").strip().lower() == str(data.get("to_node") or "").strip().lower() \
            and str(data.get("from_port") or "").strip().lower() == str(data.get("to_port") or "").strip().lower():
        errors.append("Начало и конец кабеля совпадают (узел и порт).")

    length_raw = data.get("length_m")
    try:
        length = float(str(length_raw).replace(",", "."))
    except (TypeError, ValueError):
        errors.append("Длина кабеля должна быть числом (метры).")
    else:
        if length <= 0:
            errors.append("Длина кабеля должна быть больше нуля.")
        elif length > 5000:
            errors.append("Длина кабеля больше 5000 м — проверьте значение.")

    cable_type = str(data.get("cable_type") or "").strip()
    if cable_type not in CABLE_TYPES:
        errors.append("Тип кабеля должен быть одним из: " + ", ".join(CABLE_TYPES) + ".")

    status = str(data.get("status") or "").strip()
    if status not in STATUSES:
        errors.append("Статус должен быть одним из: " + ", ".join(STATUSES) + ".")

    for key, title in (("laid_on", "дата прокладки"), ("tested_on", "дата проверки")):
        value = str(data.get(key) or "").strip()
        if value and not _is_date(value):
            errors.append(f"Поле «{title}» должно быть в формате ГГГГ-ММ-ДД.")
    return errors


def _normalize(data: dict) -> dict:
    clean = {}
    for key in COLUMNS:
        if key == "id":
            continue
        value = data.get(key)
        if isinstance(value, str):
            value = value.strip()
        clean[key] = value
    try:
        clean["length_m"] = float(str(clean.get("length_m")).replace(",", "."))
    except (TypeError, ValueError):
        pass
    return clean


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------


def add_cable(conn, data: dict) -> int:
    clean = _normalize(data)
    errors = validate(clean, conn)
    if errors:
        raise ValueError("\n".join(errors))
    cur = conn.execute(
        "INSERT INTO cables(code, from_node, from_port, to_node, to_port, cable_type, "
        "length_m, color, laid_on, status, tested_on, notes) "
        "VALUES (:code,:from_node,:from_port,:to_node,:to_port,:cable_type,"
        ":length_m,:color,:laid_on,:status,:tested_on,:notes)",
        clean,
    )
    conn.commit()
    return int(cur.lastrowid)


def get_cable(conn, cable_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM cables WHERE id=?", (cable_id,)).fetchone()
    return dict(row) if row else None


def update_cable(conn, cable_id: int, changes: dict) -> dict:
    existing = get_cable(conn, cable_id)
    if not existing:
        raise ValueError(f"Кабель id={cable_id} не найден.")
    merged = dict(existing)
    for key, value in changes.items():
        if key in COLUMNS and value is not None:
            merged[key] = value
    clean = _normalize(merged)
    errors = validate(clean, conn, exclude_id=cable_id)
    if errors:
        raise ValueError("\n".join(errors))
    conn.execute(
        "UPDATE cables SET code=:code, from_node=:from_node, from_port=:from_port, "
        "to_node=:to_node, to_port=:to_port, cable_type=:cable_type, length_m=:length_m, "
        "color=:color, laid_on=:laid_on, status=:status, tested_on=:tested_on, notes=:notes "
        "WHERE id=:id",
        {**clean, "id": cable_id},
    )
    conn.commit()
    return get_cable(conn, cable_id) or merged


def delete_cable(conn, cable_id: int) -> bool:
    cur = conn.execute("DELETE FROM cables WHERE id=?", (cable_id,))
    conn.commit()
    return cur.rowcount > 0


def list_cables(conn, status: str | None = None, cable_type: str | None = None,
                node: str | None = None, search: str | None = None) -> list[dict]:
    sql = "SELECT * FROM cables WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if cable_type:
        sql += " AND cable_type=?"
        params.append(cable_type)
    if node:
        sql += " AND (from_node LIKE ? OR to_node LIKE ?)"
        params += [f"%{node}%", f"%{node}%"]
    if search:
        sql += (" AND (code LIKE ? OR from_node LIKE ? OR to_node LIKE ? OR notes LIKE ? "
                "OR from_port LIKE ? OR to_port LIKE ?)")
        params += [f"%{search}%"] * 6
    sql += " ORDER BY code"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def stats(cables: list[dict]) -> dict:
    by_status: dict[str, int] = {}
    by_type: dict[str, dict] = {}
    total_length = 0.0
    tested = 0
    for c in cables:
        by_status[c["status"]] = by_status.get(c["status"], 0) + 1
        item = by_type.setdefault(c["cable_type"], {"count": 0, "length": 0.0})
        item["count"] += 1
        item["length"] += float(c["length_m"] or 0)
        total_length += float(c["length_m"] or 0)
        if c.get("tested_on"):
            tested += 1
    return {
        "total": len(cables),
        "by_status": by_status,
        "by_type": by_type,
        "total_length": total_length,
        "tested": tested,
        "untested": len(cables) - tested,
    }


# --------------------------------------------------------------------------
# Демонстрационные данные
# --------------------------------------------------------------------------

DEMO_CABLES = [
    # code, from_node, from_port, to_node, to_port, type, length, color, laid, status, tested, notes
    ("C-001", "Шкаф ШР-1 (серверная)", "Порт 1", "SW-01", "Gi0/1", "U/UTP cat5e", 3.5, "синий", "2026-09-02", "проложен", "2026-09-03", "Магистраль к коммутатору этажа"),
    ("C-002", "Шкаф ШР-1 (серверная)", "Порт 2", "SW-01", "Gi0/2", "U/UTP cat5e", 4.0, "синий", "2026-09-02", "проложен", "2026-09-03", "Резервный канал"),
    ("C-003", "Шкаф ШР-1 (серверная)", "Порт 3", "SW-02", "Gi0/1", "F/UTP cat6", 12.5, "серый", "2026-09-04", "проложен", "2026-09-05", "Шкаф ШР-2, каб. 105"),
    ("C-004", "Шкаф ШР-1 (серверная)", "Порт 4", "SRV-01", "eth0", "F/UTP cat6", 5.0, "синий", "2026-09-04", "проложен", "2026-09-05", "Файловый сервер"),
    ("C-005", "Шкаф ШР-1 (серверная)", "Порт 5", "SRV-02", "eth0", "F/UTP cat6", 5.5, "синий", "2026-09-04", "проложен", "2026-09-05", "Сервер 1С"),
    ("C-006", "SW-01", "Gi0/10", "АРМ-01 (каб. 101)", "eth0", "U/UTP cat5e", 18.0, "белый", "2026-09-08", "проложен", "2026-09-09", "Трасса по лотку, стояк 1"),
    ("C-007", "SW-01", "Gi0/11", "АРМ-02 (каб. 101)", "eth0", "U/UTP cat5e", 19.5, "белый", "2026-09-08", "проложен", "2026-09-09", ""),
    ("C-008", "SW-01", "Gi0/12", "АРМ-03 (каб. 101)", "eth0", "U/UTP cat5e", 21.0, "белый", "2026-09-08", "проложен", "2026-09-09", ""),
    ("C-009", "SW-01", "Gi0/13", "АРМ-04 (каб. 102)", "eth0", "U/UTP cat5e", 25.0, "белый", "2026-09-08", "проложен", "2026-09-09", ""),
    ("C-010", "SW-02", "Gi0/10", "АРМ-05 (каб. 105)", "eth0", "U/UTP cat5e", 15.0, "белый", "2026-09-10", "проложен", "2026-09-11", ""),
    ("C-011", "SW-02", "Gi0/11", "АРМ-06 (каб. 105)", "eth0", "U/UTP cat5e", 16.5, "белый", "2026-09-10", "проложен", "2026-09-11", "Пережат коннектор, переделан 12.09"),
    ("C-012", "SW-02", "Gi0/12", "Принтер HP LJ (каб. 105)", "LAN", "U/UTP cat5e", 8.0, "серый", "2026-09-10", "проложен", "2026-09-11", "Принтер МФУ"),
    ("C-013", "SW-01", "Gi0/14", "AP-01 (каб. 101)", "eth0", "F/UTP cat6", 22.0, "оранжевый", "2026-09-12", "проложен", "2026-09-13", "Точка доступа Wi-Fi, PoE"),
    ("C-014", "SW-01", "Gi0/15", "AP-02 (каб. 105)", "eth0", "F/UTP cat6", 17.0, "оранжевый", "2026-09-12", "проложен", "2026-09-13", "Точка доступа Wi-Fi, PoE"),
    ("C-015", "Шкаф ШР-1 (серверная)", "Порт 6", "Шкаф ШР-2 (каб. 105)", "Порт 1", "оптика OM3", 42.0, "жёлтый", "2026-09-15", "проложен", "2026-09-16", "Магистраль MM, SC-SC, 2 волокна"),
    ("C-016", "Шкаф ШР-2 (каб. 105)", "Порт 2", "SW-03", "Gi0/1", "U/UTP cat5e", 2.5, "серый", "2026-09-16", "резерв", "", "Резервный коммутатор"),
    ("C-017", "SW-02", "Gi0/13", "АРМ-07 (каб. 103)", "eth0", "U/UTP cat5e", 27.0, "белый", "2026-09-18", "неисправен", "", "Обрыв жилы 7-8, требуется замена"),
    ("C-018", "SW-02", "Gi0/14", "АРМ-08 (каб. 103)", "eth0", "U/UTP cat5e", 14.0, "белый", "2026-09-19", "проложен", "2026-09-20", ""),
    ("C-019", "SW-03", "Gi0/2", "АРМ-09 (каб. 106)", "eth0", "U/UTP cat5e", 12.0, "белый", "2026-10-01", "проложен", "2026-10-02", ""),
    ("C-020", "Шкаф ШР-1 (серверная)", "Порт 7", "ИБП APC (серверная)", "COM", "телефонный", 1.8, "серый", "2026-09-02", "демонтирован", "", "Заменён на USB-кабель"),
]


def seed_demo(conn) -> int:
    added = 0
    for row in DEMO_CABLES:
        data = dict(zip(COLUMNS[1:], row))
        exists = conn.execute(
            "SELECT 1 FROM cables WHERE lower(code)=lower(?)", (data["code"],)
        ).fetchone()
        if exists:
            continue
        errors = validate(data, conn)
        if errors:
            raise ValueError(f"{data['code']}: " + "; ".join(errors))
        add_cable(conn, data)
        added += 1
    return added


# --------------------------------------------------------------------------
# Вывод
# --------------------------------------------------------------------------


def print_list(cables: list[dict]) -> None:
    if not cables:
        print("  Журнал пуст (или ничего не найдено).")
        return
    rows = []
    for c in cables:
        rows.append([
            c["code"], f'{c["from_node"]} / {c["from_port"]}',
            f'{c["to_node"]} / {c["to_port"]}', c["cable_type"],
            f'{float(c["length_m"]):.1f}', c["status"], c.get("laid_on") or "—",
        ])
    print()
    print(util.table(["Код", "Откуда (узел/порт)", "Куда (узел/порт)", "Тип", "Длина, м", "Статус", "Проложен"],
                     rows, aligns=["<", "<", "<", "<", ">", "<", "<"], max_width=34))


def print_stats(st: dict) -> None:
    print()
    print(util.header("Статистика кабельного журнала"))
    print(f"  Всего кабелей: {st['total']} · суммарная длина: {st['total_length']:.1f} м")
    print(f"  Проверено: {st['tested']} · без отметки о проверке: {st['untested']}")
    print("  По статусам:")
    for status in STATUSES:
        print(f"    {status}: {st['by_status'].get(status, 0)}")
    print("  По типам:")
    for ctype, item in sorted(st["by_type"].items(), key=lambda x: -x[1]["length"]):
        print(f"    {ctype}: {item['count']} шт., {item['length']:.1f} м")


def export_csv(cables: list[dict], path: str) -> str:
    util.ensure_dir(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, delimiter=";")
        writer.writerow(["ID", "Код", "Узел А", "Порт А", "Узел Б", "Порт Б", "Тип кабеля",
                         "Длина, м", "Цвет", "Дата прокладки", "Статус", "Дата проверки",
                         "Примечание"])
        for c in cables:
            writer.writerow([
                c["id"], c["code"], c["from_node"], c["from_port"], c["to_node"],
                c["to_port"], c["cable_type"], f'{float(c["length_m"]):.2f}',
                c.get("color") or "", c.get("laid_on") or "", c["status"],
                c.get("tested_on") or "", c.get("notes") or "",
            ])
    return path


def render_html(cables: list[dict]) -> str:
    st = stats(cables)
    cards = report.cards([
        ("Кабелей в журнале", str(st["total"]), "учётных записей"),
        ("Суммарная длина", f'{st["total_length"]:.1f} м', "по всем кабелям"),
        ("Проложено", str(st["by_status"].get("проложен", 0)), "действующие линии"),
        ("Неисправно", str(st["by_status"].get("неисправен", 0)), "требуют ремонта/замены"),
        ("Проверено", f'{st["tested"]} из {st["total"]}', "есть дата проверки"),
    ])

    rows = []
    for c in cables:
        kind = STATUS_KIND.get(c["status"], "mute")
        rows.append([
            f'<b class="mono">{report.esc(c["code"])}</b>',
            f'{report.esc(c["from_node"])}<div class="muted" style="font-size:12px">{report.esc(c["from_port"])}</div>',
            f'{report.esc(c["to_node"])}<div class="muted" style="font-size:12px">{report.esc(c["to_port"])}</div>',
            report.esc(c["cable_type"]),
            f'{float(c["length_m"]):.1f}',
            report.esc(c.get("color") or "—"),
            report.esc(c.get("laid_on") or "—"),
            report.esc(c.get("tested_on") or "—"),
            report.badge(c["status"], kind),
            report.esc(c.get("notes") or ""),
        ])
    table = report.table(
        ["Код", "Откуда (узел, порт)", "Куда (узел, порт)", "Тип кабеля", "Длина, м",
         "Цвет", "Проложен", "Проверен", "Статус", "Примечание"],
        rows, num_cols=(4,),
    )

    type_rows = []
    max_len = max((item["length"] for item in st["by_type"].values()), default=1.0) or 1.0
    for ctype, item in sorted(st["by_type"].items(), key=lambda x: -x[1]["length"]):
        type_rows.append([
            report.esc(ctype), str(item["count"]), f'{item["length"]:.1f} м',
            report.bar(item["length"], max_len),
        ])
    types_table = report.table(["Тип кабеля", "Количество", "Суммарная длина", "Доля по длине"],
                               type_rows, num_cols=(1, 2))

    status_rows = [
        [report.badge(s, STATUS_KIND[s]), str(st["by_status"].get(s, 0))]
        for s in STATUSES
    ]
    status_table = report.table(["Статус", "Количество"], status_rows, num_cols=(1,))

    body = "\n".join([
        cards,
        "<section><h2>Кабельный журнал</h2>",
        table,
        "</section>",
        '<div class="grid2">',
        f"<section><h2>По типам кабеля</h2>{types_table}</section>",
        f"<section><h2>По статусам</h2>{status_table}</section>",
        "</div>",
        "<section><h2>Порядок ведения журнала</h2>",
        report.note(
            "Каждая запись описывает один физический кабель: уникальный код, узел и порт "
            "с обеих сторон, тип (U/UTP cat5e, F/UTP cat6, оптика OM3/OM4/OS2 и др.), длину "
            "в метрах, цвет, даты прокладки и проверки, статус (проложен / резерв / "
            "неисправен / демонтирован) и примечание. Программа проверяет уникальность кода, "
            "заполненность узлов и портов, положительную длину, допустимый тип и статус, "
            "формат дат, а также запрещает кабель, начинающийся и заканчивающийся в одной "
            "и той же точке. Данные хранятся в таблице cables базы SQLite; экспорт — HTML, "
            "DOCX (альбомная ориентация) и CSV."
        ),
        "</section>",
    ])
    return report.page(
        "Кабельный журнал",
        body,
        subtitle="Задание 9 · учёт кабельных линий: узлы, порты, типы, длина, статусы",
        meta=f"Сформировано: {util.now_iso()} · записей: {st['total']}",
    )


def render_docx(cables: list[dict], path: str) -> str:
    st = stats(cables)
    b = docxmod.DocxBuilder(title="Кабельный журнал", author="netadmin", landscape=True)
    b.heading("КАБЕЛЬНЫЙ ЖУРНАЛ", 1)
    b.paragraph(
        f"Записей: {st['total']} · суммарная длина: {st['total_length']:.1f} м · "
        f"проложено: {st['by_status'].get('проложен', 0)} · "
        f"неисправно: {st['by_status'].get('неисправен', 0)} · дата: {util.today()}",
        italic=True, size=20, align="center",
    )
    widths = [330, 720, 720, 560, 300, 340, 420, 420, 450, 740]
    rows = []
    for c in cables:
        rows.append([
            c["code"],
            f'{c["from_node"]} / {c["from_port"]}',
            f'{c["to_node"]} / {c["to_port"]}',
            c["cable_type"],
            f'{float(c["length_m"]):.1f}',
            c.get("color") or "",
            c.get("laid_on") or "",
            c.get("tested_on") or "",
            c["status"],
            c.get("notes") or "",
        ])
    b.table(["Код", "Откуда (узел / порт)", "Куда (узел / порт)", "Тип кабеля",
             "Длина, м", "Цвет", "Проложен", "Проверен", "Статус", "Примечание"],
            rows, widths=widths)
    b.paragraph("")
    b.table(["Тип кабеля", "Кол-во", "Длина, м"], [
        [ctype, str(item["count"]), f'{item["length"]:.1f}']
        for ctype, item in sorted(st["by_type"].items(), key=lambda x: -x[1]["length"])
    ], widths=[2400, 900, 1700])
    return b.save(path)


def export_html(cables: list[dict], path: str) -> str:
    util.ensure_dir(os.path.dirname(os.path.abspath(path)))
    util.write_text(path, render_html(cables))
    return path


def save_artifacts(cables: list[dict], out_dir: str) -> dict:
    util.ensure_dir(out_dir)
    paths = {
        "html": export_html(cables, os.path.join(out_dir, "cable_journal.html")),
        "docx": os.path.join(out_dir, "cable_journal.docx"),
        "csv": export_csv(cables, os.path.join(out_dir, "cable_journal.csv")),
    }
    render_docx(cables, paths["docx"])
    return paths
