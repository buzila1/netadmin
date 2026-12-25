"""Задание 4. Мониторинг локальной сети: проверка работоспособности хостов.

Поддерживаются три вида проверок:
  * icmp — эхо-запрос (ping);
  * tcp  — установление TCP-соединения с портом;
  * http — HTTP/HTTPS-запрос.

По нескольким попыткам считаются доступность (%), потери (%), RTT
(min/avg/max) и джиттер. Результаты пишутся в SQLite и HTML-отчёт.
"""

from __future__ import annotations

import csv
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlparse

from . import db as dbmod
from . import report, util


@dataclass
class Target:
    name: str
    address: str
    kind: str = "icmp"  # icmp | tcp | http
    port: int | None = None
    url: str | None = None

    @property
    def kind_label(self) -> str:
        if self.kind == "tcp":
            return f"TCP/{self.port}"
        return self.kind.upper()


_ADDRESS_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$|^https?://|^[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}(?::\d+)?$")
_KINDS = {"icmp": "icmp", "ping": "icmp", "tcp": "tcp", "http": "http", "https": "http"}


def _looks_like_address(token: str) -> bool:
    return bool(_ADDRESS_RE.match(token)) or token.lower() == "localhost"


def parse_target_line(line: str) -> Target | None:
    """Разбирает строку файла хостов.

    Форматы:
        host.example.ru
        router, 192.168.1.1
        web, 192.168.1.20, tcp, 443
        site, https://example.ru
        api, 10.0.0.5:8080, tcp
    """
    text = line.split("#", 1)[0].strip()
    if not text:
        return None
    tokens = [t for t in re.split(r"[,\s]+", text) if t]
    if not tokens:
        return None

    name = None
    if len(tokens) >= 2 and _looks_like_address(tokens[1]):
        name, address = tokens[0], tokens[1]
        rest = tokens[2:]
    else:
        address = tokens[0]
        name = None
        rest = tokens[1:]

    kind = None
    port = None
    for token in rest:
        low = token.lower()
        if low in _KINDS:
            kind = _KINDS[low]
        elif token.isdigit():
            port = int(token)
        elif low.startswith("http"):
            kind = "http"
            address = token

    url = None
    if kind == "http" or (kind is None and address.lower().startswith(("http://", "https://"))):
        kind = "http"
        url = address if address.lower().startswith("http") else "http://" + address
        parsed = urlparse(url)
        if name is None:
            name = parsed.hostname or address
        address = parsed.hostname or address
    else:
        if "://" not in address and ":" in address and address.count(":") == 1:
            host, maybe_port = address.rsplit(":", 1)
            if maybe_port.isdigit():
                address, port = host, int(maybe_port)
        if kind is None:
            kind = "tcp" if port else "icmp"
        if kind == "tcp" and port is None:
            port = 80

    if name is None:
        name = address if kind == "icmp" else f"{address}:{port}" if kind == "tcp" else address
    return Target(name=name, address=address, kind=kind or "icmp", port=port, url=url)


def load_targets(path: str) -> list[Target]:
    targets = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            target = parse_target_line(line)
            if target:
                targets.append(target)
    return targets


def default_targets() -> list[Target]:
    targets = [
        Target("localhost", "127.0.0.1", "icmp"),
    ]
    gw = util.default_gateway()
    if gw:
        targets.append(Target("gateway", gw, "icmp"))
    targets.append(Target("dns-google", "8.8.8.8", "icmp"))
    targets.append(Target("example-http", "example.com", "http", url="http://example.com"))
    return targets


# --------------------------------------------------------------------------
# Проверки
# --------------------------------------------------------------------------


def probe(target: Target) -> dict:
    ts = util.now_iso()
    if target.kind == "icmp":
        ok_, rtt, _out = util.ping(target.address, timeout_ms=1000)
        detail = "эхо-ответ получен" if ok_ else "нет ответа"
    elif target.kind == "tcp":
        ok_, rtt, detail = util.tcp_check(target.address, int(target.port or 80), timeout=1.5)
    else:
        url = target.url or f"http://{target.address}"
        ok_, rtt, detail = util.http_check(url, timeout=3.0)
    return {
        "ts": ts,
        "target": target.name,
        "address": target.address,
        "kind": target.kind_label,
        "ok": bool(ok_),
        "rtt_ms": rtt,
        "detail": detail,
    }


def summarize(targets: list[Target], results: list[dict], attempts: int) -> list[dict]:
    summary = []
    for target in targets:
        own = [r for r in results if r["target"] == target.name]
        ok_rows = [r for r in own if r["ok"]]
        rtts = [r["rtt_ms"] for r in ok_rows if r["rtt_ms"] is not None]
        sent = len(own)
        ok_count = len(ok_rows)
        availability = ok_count / sent * 100 if sent else 0.0
        loss = 100.0 - availability if sent else 100.0
        jitter = None
        if len(rtts) > 1:
            jitter = sum(abs(b - a) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1)
        if ok_count == 0:
            status = "down"
        elif ok_count < sent:
            status = "degraded"
        else:
            status = "up"
        summary.append({
            "target": target.name,
            "address": target.address,
            "kind": target.kind_label,
            "port": target.port,
            "sent": sent,
            "ok": ok_count,
            "availability": availability,
            "loss": loss,
            "rtt_min": min(rtts) if rtts else None,
            "rtt_avg": sum(rtts) / len(rtts) if rtts else None,
            "rtt_max": max(rtts) if rtts else None,
            "jitter": jitter,
            "last_detail": own[-1]["detail"] if own else "",
            "status": status,
        })
    return summary


def run_monitor(targets: list[Target], attempts: int = 3, interval: float = 1.0,
                workers: int = 16, conn=None, label: str = "Мониторинг",
                quiet: bool = False, on_round=None):
    """Выполняет проверки. conn — открытое соединение SQLite или None.

    Возвращает (summary, results).
    """
    if not targets:
        raise ValueError("Список хостов пуст")
    results: list[dict] = []
    if not quiet:
        print(util.header(f"{label}: {len(targets)} хост(ов), {attempts} попыт(ок), интервал {interval:g} с"))
    for attempt in range(1, attempts + 1):
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
            round_rows = list(pool.map(probe, targets))
        results.extend(round_rows)
        if conn is not None:
            dbmod.log_monitor(conn, round_rows)
        up = sum(1 for r in round_rows if r["ok"])
        if not quiet:
            print(f"  раунд {attempt}/{attempts}: доступно {up}/{len(targets)} "
                  f"({time.perf_counter() - started:.1f} с)")
        if on_round:
            on_round(attempt, round_rows)
        if attempt < attempts:
            time.sleep(max(0.0, interval))
    return summarize(targets, results, attempts), results


# --------------------------------------------------------------------------
# Отчёты
# --------------------------------------------------------------------------

STATUS_LABEL = {"up": ("доступен", "ok"), "degraded": ("нестабилен", "warn"), "down": ("недоступен", "err")}


def _fmt_ms(value) -> str:
    return "—" if value is None else f"{value:.1f} мс"


def render_html(summary: list[dict], results: list[dict], attempts: int) -> str:
    total = len(summary)
    up = sum(1 for s in summary if s["status"] == "up")
    down = sum(1 for s in summary if s["status"] == "down")
    degraded = total - up - down
    avg_avail = sum(s["availability"] for s in summary) / total if total else 0.0

    cards = report.cards([
        ("Хостов на контроле", str(total), "уникальных целей"),
        ("Доступны", str(up), "100% успешных попыток"),
        ("Нестабильны", str(degraded), "часть попыток неудачна"),
        ("Недоступны", str(down), "ни одной успешной попытки"),
        ("Средняя доступность", f"{avg_avail:.1f} %", f"за {attempts} попыт(ки)"),
    ])

    rows = []
    for s in summary:
        label, kind = STATUS_LABEL[s["status"]]
        bar_kind = {"ok": "ok", "warn": "warn", "err": "err"}[kind]
        rows.append([
            f"<b>{report.esc(s['target'])}</b>",
            f'<span class="mono">{report.esc(s["address"])}</span>',
            report.esc(s["kind"]),
            f'{s["availability"]:.0f} % {report.bar(s["availability"], 100, bar_kind)}',
            f'{s["loss"]:.0f} %',
            _fmt_ms(s["rtt_min"]),
            _fmt_ms(s["rtt_avg"]),
            _fmt_ms(s["rtt_max"]),
            _fmt_ms(s["jitter"]),
            f'<span class="mono muted">{report.esc(s["last_detail"])}</span>',
            report.badge(label, kind),
        ])
    table = report.table(
        ["Хост", "Адрес", "Проверка", "Доступность", "Потери", "RTT min", "RTT avg",
         "RTT max", "Джиттер", "Последний результат", "Статус"],
        rows, num_cols=(3, 4, 5, 6, 7, 8),
    )

    # Матрица попыток: строки — хосты, столбцы — раунды
    names = [s["target"] for s in summary]
    matrix: dict[str, dict[int, dict]] = {n: {} for n in names}
    per_target_round: dict[str, int] = {n: 0 for n in names}
    for r in results:
        n = r["target"]
        per_target_round[n] = per_target_round.get(n, 0) + 1
        matrix.setdefault(n, {})[per_target_round[n]] = r
    head = ["Хост"] + [f"Попытка {i}" for i in range(1, attempts + 1)]
    mrows = []
    for n in names:
        cells = [f"<b>{report.esc(n)}</b>"]
        for i in range(1, attempts + 1):
            r = matrix.get(n, {}).get(i)
            if not r:
                cells.append('<span class="muted">—</span>')
            elif r["ok"]:
                cells.append(report.badge(f"OK {r['rtt_ms']:.1f} мс" if r["rtt_ms"] is not None else "OK", "ok"))
            else:
                title = report.esc(r["detail"])
                cells.append(f'<span title="{title}">{report.badge("FAIL", "err")}</span>')
        mrows.append(cells)

    body = "\n".join([
        cards,
        "<section><h2>Сводка по хостам</h2>",
        table,
        "</section>",
        "<section><h2>Матрица проверок</h2>",
        report.table(head, mrows),
        "</section>",
        "<section><h2>Методика</h2>",
        report.note(
            "Доступность = число успешных попыток / общее число попыток × 100 %. "
            "Потери = 100 % − доступность. RTT — время отклика (для ICMP — из вывода ping, "
            "для TCP — время установления соединения, для HTTP — время получения ответа). "
            "Джиттер — среднее абсолютное отклонение между соседними измерениями RTT. "
            "Хост считается недоступным, если не ответил ни на одну попытку."
        ),
        "</section>",
    ])
    return report.page(
        "Мониторинг хостов локальной сети",
        body,
        subtitle="Задание 4 · проверка работоспособности хостов (ICMP / TCP / HTTP)",
        meta=f"Сформировано: {util.now_iso()} · попыток: {attempts}",
    )


def export_csv(summary: list[dict], path: str) -> str:
    util.ensure_dir(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, delimiter=";")
        writer.writerow(["Хост", "Адрес", "Проверка", "Попыток", "Успешно",
                         "Доступность %", "Потери %", "RTT min мс", "RTT avg мс",
                         "RTT max мс", "Джиттер мс", "Статус"])
        for s in summary:
            writer.writerow([
                s["target"], s["address"], s["kind"], s["sent"], s["ok"],
                f'{s["availability"]:.1f}', f'{s["loss"]:.1f}',
                "" if s["rtt_min"] is None else f'{s["rtt_min"]:.2f}',
                "" if s["rtt_avg"] is None else f'{s["rtt_avg"]:.2f}',
                "" if s["rtt_max"] is None else f'{s["rtt_max"]:.2f}',
                "" if s["jitter"] is None else f'{s["jitter"]:.2f}',
                s["status"],
            ])
    return path


def print_summary(summary: list[dict]) -> None:
    rows = []
    for s in summary:
        label, _ = STATUS_LABEL[s["status"]]
        rows.append([
            s["target"], s["address"], s["kind"],
            f'{s["availability"]:.0f}%', f'{s["loss"]:.0f}%',
            _fmt_ms(s["rtt_avg"]), label,
        ])
    print()
    print(util.table(["Хост", "Адрес", "Проверка", "Доступ.", "Потери", "RTT ср.", "Статус"], rows,
                     aligns=["<", "<", "<", ">", ">", ">", "<"]))
