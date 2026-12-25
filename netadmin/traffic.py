"""Задание 7. Учёт трафика сети.

Два режима:
  * SNMP — опрос счётчиков ifHCInOctets / ifHCOutOctets (и 32-битных
    ifInOctets / ifOutOctets как резерв) с расчётом скорости и загрузки;
  * локальный — счётчики сетевых интерфейсов машины (psutil, иначе netstat -e).

Скорость: V = Δбайт × 8 / Δt. Загрузка: U = V / скорость_интерфейса × 100 %.
История пишется в SQLite, итог — в HTML и CSV.
"""

from __future__ import annotations

import csv
import os
import re
import time

from . import db as dbmod
from . import report, snmp, util


def _netstat_counters():
    rc, out = util.run(["netstat", "-e"], timeout=5)
    if rc != 0:
        return None
    for line in out.splitlines():
        if re.search(r"(?i)bytes|байт", line):
            numbers = [int(n) for n in re.findall(r"\d+", line)]
            if len(numbers) >= 2:
                return {"rx_bytes": numbers[0], "tx_bytes": numbers[1]}
    return None


def local_counters() -> dict | None:
    """Счётчики локальной машины: {'rx_bytes':..., 'tx_bytes':...}."""
    try:
        import psutil  # type: ignore

        counters = psutil.net_io_counters()
        return {"rx_bytes": int(counters.bytes_recv), "tx_bytes": int(counters.bytes_sent)}
    except Exception:  # noqa: BLE001 - psutil может отсутствовать
        return _netstat_counters()


def snapshot(host: str, community: str, port: int = snmp.DEFAULT_PORT,
             timeout: float = 1.5) -> list[dict]:
    interfaces = snmp.collect_interfaces(host, community, port, timeout)
    return [
        {
            "ifindex": i["ifindex"],
            "name": i["name"],
            "alias": i["alias"],
            "speed_mbps": i["speed_mbps"],
            "oper": i["oper"],
            "in_octets": i["in_octets"],
            "out_octets": i["out_octets"],
            "in_errors": i["in_errors"],
            "out_errors": i["out_errors"],
        }
        for i in interfaces
    ]


def _rates(prev: list[dict], cur: list[dict], dt: float, host: str) -> list[dict]:
    prev_map = {p["ifindex"]: p for p in prev}
    rows = []
    for item in cur:
        old = prev_map.get(item["ifindex"])
        if not old or dt <= 0:
            continue
        if item["in_octets"] is None or item["out_octets"] is None:
            continue
        d_in = item["in_octets"] - (old["in_octets"] or 0)
        d_out = item["out_octets"] - (old["out_octets"] or 0)
        if d_in < 0 or d_out < 0:
            continue  # счётчик сбросился/переполнился — пропускаем интервал
        in_bps = d_in * 8 / dt
        out_bps = d_out * 8 / dt
        speed = item.get("speed_mbps") or 0
        util_pct = None
        if speed > 0:
            util_pct = max(in_bps, out_bps) / (speed * 1_000_000) * 100
        rows.append({
            "ts": util.now_iso_ms(),
            "host": host,
            "ifindex": item["ifindex"],
            "ifname": item["name"],
            "alias": item.get("alias"),
            "speed_mbps": speed,
            "oper": item.get("oper"),
            "in_octets": item["in_octets"],
            "out_octets": item["out_octets"],
            "in_bps": in_bps,
            "out_bps": out_bps,
            "util_pct": util_pct,
            "in_errors": item.get("in_errors"),
            "out_errors": item.get("out_errors"),
        })
    return rows


def aggregate(samples: list[dict]) -> list[dict]:
    per: dict[int, dict] = {}
    for s in samples:
        row = per.setdefault(s["ifindex"], {
            "ifindex": s["ifindex"],
            "name": s["ifname"],
            "alias": s.get("alias") or "",
            "speed_mbps": s.get("speed_mbps") or 0,
            "oper": s.get("oper"),
            "in": [],
            "out": [],
            "util": [],
            "in_errors": s.get("in_errors"),
            "out_errors": s.get("out_errors"),
        })
        row["in"].append(s["in_bps"] or 0)
        row["out"].append(s["out_bps"] or 0)
        if s.get("util_pct") is not None:
            row["util"].append(s["util_pct"])
        row["in_errors"] = s.get("in_errors")
        row["out_errors"] = s.get("out_errors")
    result = []
    for row in per.values():
        row["avg_in"] = sum(row["in"]) / len(row["in"]) if row["in"] else 0
        row["avg_out"] = sum(row["out"]) / len(row["out"]) if row["out"] else 0
        row["max_in"] = max(row["in"]) if row["in"] else 0
        row["max_out"] = max(row["out"]) if row["out"] else 0
        row["avg_util"] = sum(row["util"]) / len(row["util"]) if row["util"] else None
        row["max_util"] = max(row["util"]) if row["util"] else None
        result.append(row)
    result.sort(key=lambda r: r["avg_in"] + r["avg_out"], reverse=True)
    return result


def run_traffic(host: str | None, community: str = snmp.DEFAULT_COMMUNITY,
                port: int = snmp.DEFAULT_PORT, interval: float = 2.0,
                count: int = 5, conn=None, simulate: bool = False,
                local: bool = False, quiet: bool = False):
    """Снимает несколько замеров. Возвращает (samples, meta)."""
    if count < 2:
        raise ValueError("Нужно минимум 2 замера (--count 2), иначе скорость не вычислить")
    if interval < 0.5:
        raise ValueError("Интервал должен быть не меньше 0.5 с")

    agent = None
    mode = "snmp"
    if simulate:
        agent = snmp.MockAgent()
        agent.start()
        host, port = "127.0.0.1", agent.port
        mode = "simulate"
        if not quiet:
            print(util.info(f"Запущен имитатор SNMP-агента на 127.0.0.1:{port} (community {community})"))
    elif local:
        mode = "local"
        host = host or "local"

    samples: list[dict] = []
    prev: list[dict] | None = None
    prev_ts = 0.0
    try:
        for index in range(1, count + 1):
            if mode == "local":
                counters = local_counters()
                if counters is None:
                    raise RuntimeError(
                        "Не удалось получить локальные счётчики: установите psutil "
                        "или проверьте вывод netstat -e"
                    )
                cur = [{
                    "ifindex": 1,
                    "name": "local",
                    "alias": "локальный интерфейс",
                    "speed_mbps": 0,
                    "oper": "up",
                    "in_octets": counters["rx_bytes"],
                    "out_octets": counters["tx_bytes"],
                    "in_errors": 0,
                    "out_errors": 0,
                }]
            else:
                cur = snapshot(host, community, port)

            now = time.monotonic()
            if prev is not None:
                dt = now - prev_ts
                rows = _rates(prev, cur, dt, host or "local")
                for row in rows:
                    row["alias"] = row.get("alias") or ""
                samples.extend(rows)
                if conn is not None and rows:
                    dbmod.log_traffic(conn, rows)
                if not quiet:
                    total_in = sum(r["in_bps"] for r in rows)
                    total_out = sum(r["out_bps"] for r in rows)
                    print(f"  замер {index}/{count}: вход {util.human_bps(total_in)}, "
                          f"выход {util.human_bps(total_out)}, интерфейсов {len(rows)}")
            elif not quiet:
                print(f"  замер 1/{count}: сняты счётчики ({len(cur)} интерфейсов), ожидание {interval:g} с")
            prev, prev_ts = cur, now
            if index < count:
                time.sleep(interval)
    finally:
        if agent is not None:
            agent.stop()

    meta = {
        "mode": mode,
        "host": host or "local",
        "community": community if mode != "local" else "—",
        "interval": interval,
        "count": count,
        "started": util.now_iso(),
        "interfaces": prev or [],
    }
    return samples, meta


def render_html(samples: list[dict], meta: dict) -> str:
    agg = aggregate(samples)
    total_in = sum(s["in_bps"] or 0 for s in samples) / max(1, len({s["ts"] for s in samples}))
    total_out = sum(s["out_bps"] or 0 for s in samples) / max(1, len({s["ts"] for s in samples}))
    max_util = max((r["max_util"] or 0) for r in agg) if agg else 0

    cards = report.cards([
        ("Режим", {"snmp": "SNMP", "simulate": "имитатор SNMP", "local": "локальные счётчики"}.get(meta["mode"], meta["mode"]), meta["host"]),
        ("Замеров", str(meta["count"]), f"интервал {meta['interval']:g} с"),
        ("Интерфейсов", str(len(agg)), "с ненулевым трафиком"),
        ("Суммарный вход", util.human_bps(total_in), "среднее по замерам"),
        ("Суммарный выход", util.human_bps(total_out), "среднее по замерам"),
        ("Макс. загрузка", f"{max_util:.1f} %", "от скорости интерфейса"),
    ])

    # График суммарного трафика по времени
    by_ts: dict[str, dict[str, float]] = {}
    for s in samples:
        row = by_ts.setdefault(s["ts"], {"in": 0.0, "out": 0.0})
        row["in"] += s["in_bps"] or 0
        row["out"] += s["out_bps"] or 0
    series = list(by_ts.values())
    chart_in = report.sparkline([r["in"] for r in series], color="#2f6fed")
    chart_out = report.sparkline([r["out"] for r in series], color="#e08a00")
    charts = (
        '<div class="grid2">'
        f'<div class="panel"><h3>Входящий трафик</h3>{chart_in}</div>'
        f'<div class="panel"><h3>Исходящий трафик</h3>{chart_out}</div>'
        "</div>"
    )

    rows = []
    for r in agg:
        util_pct = r["max_util"] or 0
        bar_kind = "ok" if util_pct < 50 else "warn" if util_pct < 80 else "err"
        oper = r.get("oper") or "—"
        oper_kind = "ok" if oper == "up" else "err"
        rows.append([
            f"<b>{report.esc(r['name'])}</b>",
            report.esc(r["alias"]),
            report.esc(oper) + " " + report.badge(oper, oper_kind),
            f'{r["speed_mbps"]:.0f} Мбит/с' if r["speed_mbps"] else "—",
            util.human_bps(r["avg_in"]),
            util.human_bps(r["avg_out"]),
            util.human_bps(r["max_in"]),
            f'{util_pct:.1f} % {report.bar(util_pct, 100, bar_kind)}',
            f'{r["in_errors"] or 0} / {r["out_errors"] or 0}',
        ])
    table = report.table(
        ["Интерфейс", "Описание", "Состояние", "Скорость", "Вход (сред.)",
         "Выход (сред.)", "Вход (макс.)", "Загрузка (макс.)", "Ошибки in/out"],
        rows, num_cols=(3, 4, 5, 6, 7, 8),
    )

    # Мини-графики по интерфейсам
    per_if: dict[int, dict] = {}
    for s in samples:
        item = per_if.setdefault(s["ifindex"], {"name": s["ifname"], "in": [], "out": []})
        item["in"].append(s["in_bps"] or 0)
        item["out"].append(s["out_bps"] or 0)
    mini = []
    for item in per_if.values():
        mini.append(
            '<div class="panel" style="margin-bottom:12px">'
            f"<h3>{report.esc(item['name'])}</h3>"
            f"<div class='muted' style='font-size:12px'>вход</div>{report.sparkline(item['in'], height=60)}"
            f"<div class='muted' style='font-size:12px'>выход</div>{report.sparkline(item['out'], height=60, color='#e08a00')}"
            "</div>"
        )

    body = "\n".join([
        cards,
        "<section><h2>Динамика суммарного трафика</h2>",
        charts,
        "</section>",
        "<section><h2>Сводка по интерфейсам</h2>",
        table,
        "</section>",
        "<section><h2>Трафик по интерфейсам</h2>",
        "".join(mini),
        "</section>",
        "<section><h2>Методика расчёта</h2>",
        report.note(
            "Скорость на интерфейсе: V = (Δ октетов × 8) / Δt, где Δ октетов — приращение "
            "счётчиков ifHCInOctets / ifHCOutOctets между замерами. Загрузка: "
            "U = max(Vвх, Vвых) / скорость_интерфейса × 100 %. "
            "Счётчики монотонны; при отрицательной разности (перезагрузка устройства или "
            "переполнение 32-битного счётчика) интервал пропускается. "
            "Данные сохраняются в таблицу traffic_samples базы SQLite."
        ),
        "</section>",
    ])
    return report.page(
        "Учёт трафика сети",
        body,
        subtitle="Задание 7 · снятие счётчиков, расчёт скорости и загрузки интерфейсов",
        meta=f"Сформировано: {util.now_iso()} · режим: {meta['mode']} · узел: {meta['host']}",
    )


def export_csv(samples: list[dict], path: str) -> str:
    util.ensure_dir(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, delimiter=";")
        writer.writerow(["Время", "Узел", "Индекс", "Интерфейс", "Скорость Мбит/с",
                         "Вход бит/с", "Выход бит/с", "Загрузка %"])
        for s in samples:
            writer.writerow([
                s["ts"], s["host"], s["ifindex"], s["ifname"],
                f'{s["speed_mbps"]:.0f}' if s.get("speed_mbps") else "",
                f'{s["in_bps"]:.0f}' if s.get("in_bps") is not None else "",
                f'{s["out_bps"]:.0f}' if s.get("out_bps") is not None else "",
                f'{s["util_pct"]:.1f}' if s.get("util_pct") is not None else "",
            ])
    return path


def print_table(samples: list[dict]) -> None:
    rows = []
    for r in aggregate(samples):
        rows.append([
            r["name"], util.human_bps(r["avg_in"]), util.human_bps(r["avg_out"]),
            f'{r["max_util"]:.1f}%' if r["max_util"] is not None else "—",
            f'{r["speed_mbps"]:.0f}',
        ])
    print()
    print(util.table(["Интерфейс", "Вход ср.", "Выход ср.", "Загрузка", "Мбит/с"], rows,
                     aligns=["<", ">", ">", ">", ">"]))
