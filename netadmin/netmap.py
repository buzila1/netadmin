"""Задание 6. Составление карты сети.

Этапы:
  1) ping-опрос диапазона (обнаружение активных хостов);
  2) чтение ARP-таблицы (MAC-адреса и производители по OUI);
  3) быстрое сканирование типовых TCP-портов;
  4) эвристическая классификация устройств;
  5) построение карты: SVG-схема «Интернет → шлюз → устройства»,
     HTML-отчёт, Mermaid-диаграмма и JSON-инвентаризация.

Если сеть недоступна для сканирования, предусмотрен демонстрационный
набор данных (--demo).
"""

from __future__ import annotations

import csv
import ipaddress
import json
import math
import os
import socket
from concurrent.futures import ThreadPoolExecutor

from . import report, snmp, util

COMMON_PORTS = [22, 53, 80, 135, 139, 443, 445, 3389, 5900, 8080, 9100, 631]

# Таблица OUI (префикс MAC → производитель) — небольшая, для учебных целей
OUI = {
    "00:00:0C": "Cisco", "00:1B:0D": "Cisco", "00:1E:13": "Cisco", "00:25:45": "Cisco",
    "00:1B:11": "D-Link", "00:21:91": "D-Link", "00:24:01": "D-Link", "1C:BD:B9": "D-Link",
    "00:27:19": "TP-Link", "50:C7:BF": "TP-Link", "EC:08:6B": "TP-Link", "98:DA:C4": "TP-Link",
    "00:0C:42": "MikroTik", "08:55:31": "MikroTik", "4C:5E:0C": "MikroTik", "D4:CA:6D": "MikroTik",
    "00:13:49": "ZyXEL/Keenetic", "50:FF:20": "ZyXEL/Keenetic", "00:22:15": "ZyXEL/Keenetic",
    "00:15:6D": "Ubiquiti", "24:A4:3C": "Ubiquiti", "78:8A:20": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
    "04:18:D6": "Ubiquiti",
    "00:E0:FC": "Huawei", "00:18:82": "Huawei", "48:46:FB": "Huawei", "70:72:3C": "Huawei",
    "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi", "50:8F:4C": "Xiaomi", "8C:53:C3": "Xiaomi",
    "00:1B:63": "Apple", "3C:07:54": "Apple", "A4:5E:60": "Apple", "F0:18:98": "Apple",
    "00:1B:21": "Intel", "00:15:17": "Intel", "3C:97:0E": "Intel", "7C:7A:91": "Intel",
    "00:14:22": "Dell", "00:21:9B": "Dell", "B8:2A:72": "Dell", "F8:BC:12": "Dell",
    "00:1F:29": "HP", "3C:D9:2B": "HP", "70:5A:0F": "HP", "94:57:A5": "HP",
    "00:E0:4C": "Realtek", "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:1B:FC": "ASUS", "00:24:8C": "ASUS", "2C:56:DC": "ASUS", "04:D4:C4": "ASUS",
    "00:1A:2B": "Ayecom", "00:0D:93": "Apple", "00:17:88": "Philips Hue",
}

NETWORK_VENDORS = {"Cisco", "D-Link", "TP-Link", "MikroTik", "ZyXEL/Keenetic",
                   "Ubiquiti", "Huawei", "Eltex"}

ROLES = {
    "router": "Маршрутизатор",
    "switch": "Коммутатор / точка доступа",
    "server": "Сервер",
    "printer": "Принтер / МФУ",
    "workstation": "Рабочая станция",
    "other": "Прочее устройство",
}

ROLE_ORDER = ["switch", "server", "printer", "workstation", "other"]

ROLE_STYLE = {
    "router": ("#2f6fed", "#eaf1ff", "R"),
    "switch": ("#7b3fe4", "#f1eaff", "SW"),
    "server": ("#0f8a8a", "#e3f6f6", "S"),
    "printer": ("#b26a00", "#fff3df", "P"),
    "workstation": ("#1a7f37", "#e8f5ec", "PC"),
    "other": ("#5b667a", "#eef1f6", "?"),
}


# --------------------------------------------------------------------------
# Классификация
# --------------------------------------------------------------------------


def vendor_of(mac: str | None) -> str:
    if not mac:
        return ""
    prefix = mac.upper().replace("-", ":")[:8]
    return OUI.get(prefix, "")


def classify(ip: str, ports, vendor: str, is_gateway: bool) -> str:
    if is_gateway:
        return "router"
    p = set(ports or [])
    if p & {9100, 515, 631}:
        return "printer"
    if p and p <= {135, 139, 445, 3389, 5985, 5986, 5357, 5900}:
        return "workstation"
    win = p & {135, 139, 445, 3389, 5900}
    srv = p & {22, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 5432, 8080}
    if srv:
        if vendor in NETWORK_VENDORS and not (p & {3306, 5432}) and not (p & {135, 139, 445}):
            return "switch"
        return "server"
    if win:
        return "workstation"
    if vendor in NETWORK_VENDORS:
        return "switch"
    return "other"


def role_label(role: str) -> str:
    return ROLES.get(role, role)


# --------------------------------------------------------------------------
# Сканирование
# --------------------------------------------------------------------------


def _port_open(ip: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _ping_host(ip: str, timeout_ms: int = 500):
    ok_, rtt, _out = util.ping(ip, timeout_ms=timeout_ms)
    return ip, ok_, rtt


def _host_name(ip: str, role: str) -> str:
    last = ip.split(".")[-1]
    prefixes = {"router": "gw", "switch": "sw", "server": "srv",
                "printer": "prn", "workstation": "pc", "other": "host"}
    return f"{prefixes.get(role, 'host')}-{last}"


def ping_sweep(cidr: str, timeout_ms: int = 500, workers: int = 64):
    network = ipaddress.ip_network(cidr, strict=False)
    # Проверяем размер до перечисления адресов, чтобы не материализовать /8 и т.п.
    if network.num_addresses > 1026:
        raise ValueError(
            f"Слишком большой диапазон {cidr} ({network.num_addresses} адресов). "
            "Для учебного сканирования используйте подсеть /22 или меньше."
        )
    hosts = [str(h) for h in network.hosts()] or [str(network.network_address)]
    alive = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts)))) as pool:
        for ip, ok_, rtt in pool.map(lambda ip: _ping_host(ip, timeout_ms), hosts):
            if ok_:
                alive.append({"ip": ip, "rtt_ms": rtt})
    return alive


def scan(cidr: str, gateway: str | None = None, community: str | None = None,
         timeout_ms: int = 500, port_timeout: float = 0.35, workers: int = 64) -> dict:
    """Сканирует подсеть и возвращает инвентаризацию устройств."""
    gateway = gateway or util.default_gateway()
    alive = ping_sweep(cidr, timeout_ms, workers)
    alive_ips = [h["ip"] for h in alive]

    # После ping ARP-таблица уже содержит MAC-адреса живых хостов
    arp = util.arp_table()

    with ThreadPoolExecutor(max_workers=96) as pool:
        scans = list(pool.map(
            lambda ip: (ip, [p for p in COMMON_PORTS if _port_open(ip, p, port_timeout)]),
            alive_ips,
        ))
    ports_by_ip = dict(scans)

    # SNMP sysName, если задано community (необязательно, с коротким таймаутом)
    names_by_ip: dict[str, str] = {}
    if community:
        def _sysname(ip):
            try:
                with snmp.SnmpClient(ip, community, timeout=0.6, retries=0) as client:
                    vb = client.get_one(snmp.SYS_OIDS["sysName"])
                    return ip, vb.as_text().strip()
            except Exception:  # noqa: BLE001 - агент может не отвечать
                return ip, ""
        try:
            with ThreadPoolExecutor(max_workers=32) as pool:
                names_by_ip = {ip: name for ip, name in pool.map(_sysname, alive_ips) if name}
        except Exception:  # noqa: BLE001
            names_by_ip = {}

    own_ip = util.local_ip()
    hosts = []
    skipped = []
    for item in sorted(alive, key=lambda h: tuple(int(x) for x in h["ip"].split("."))):
        ip = item["ip"]
        mac = arp.get(ip, "")
        is_gw = bool(gateway and ip == gateway)
        if not mac and not is_gw and ip != own_ip:
            # Пинг ответил, но в ARP для этого IP записи нет: ответ пришёл не из
            # локального сегмента (его перехватил VPN/акселератор/прокси). Такой
            # адрес не считаем реальным устройством, иначе карта обрастает
            # «призраками» с одинаковым набором «открытых» портов.
            skipped.append(ip)
            continue
        vendor = vendor_of(mac)
        ports = ports_by_ip.get(ip, [])
        role = classify(ip, ports, vendor, is_gw)
        name = names_by_ip.get(ip) or ("gateway" if is_gw else _host_name(ip, role))
        hosts.append({
            "ip": ip, "mac": mac, "vendor": vendor, "ports": ports,
            "role": role, "name": name, "rtt_ms": item.get("rtt_ms"),
            "gateway": is_gw,
        })
    return {
        "cidr": cidr,
        "gateway": gateway or "",
        "generated": util.now_iso(),
        "source": "scan",
        "hosts": hosts,
        "skipped": skipped,
    }


def demo_inventory() -> dict:
    """Правдоподобный демонстрационный состав сети (без сканирования)."""
    raw = [
        ("192.168.1.1", "00:0C:42:1A:00:01", "router", "gw-mikrotik", [22, 80, 443], True),
        ("192.168.1.2", "00:15:6D:22:10:02", "switch", "sw-office-24", [22, 80], False),
        ("192.168.1.3", "F0:9F:C2:33:10:03", "switch", "ap-wifi-2", [22, 80, 443], False),
        ("192.168.1.10", "00:50:56:AA:01:0A", "server", "srv-1c", [22, 80, 443, 3389], False),
        ("192.168.1.11", "00:50:56:AA:01:0B", "server", "srv-file", [22, 139, 445], False),
        ("192.168.1.20", "00:1B:11:44:20:14", "printer", "prn-buh-1", [80, 631, 9100], False),
        ("192.168.1.31", "00:1B:21:55:00:1F", "workstation", "pc-buh-01", [135, 139, 445, 3389], False),
        ("192.168.1.32", "3C:97:0E:55:00:20", "workstation", "pc-buh-02", [135, 139, 445], False),
        ("192.168.1.33", "D8:BB:2C:55:00:21", "workstation", "pc-otdel-01", [135, 139, 445, 3389], False),
        ("192.168.1.34", "B8:27:EB:55:00:22", "workstation", "pc-otdel-02", [22, 135, 139, 445], False),
        ("192.168.1.41", "64:09:80:66:00:29", "other", "tv-panel", [80, 443, 8080], False),
    ]
    hosts = []
    for ip, mac, role, name, ports, is_gw in raw:
        hosts.append({
            "ip": ip, "mac": mac, "vendor": vendor_of(mac) or "—", "ports": ports,
            "role": role, "name": name, "rtt_ms": None, "gateway": is_gw,
        })
    return {
        "cidr": "192.168.1.0/24",
        "gateway": "192.168.1.1",
        "generated": util.now_iso(),
        "source": "demo",
        "hosts": hosts,
    }


# --------------------------------------------------------------------------
# SVG-карта
# --------------------------------------------------------------------------


def _ip_key(ip: str):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999,)


def _svg_node(x: float, y: float, host: dict, width: float = 150, height: float = 62) -> str:
    role = host.get("role", "other")
    stroke, fill, mark = ROLE_STYLE.get(role, ROLE_STYLE["other"])
    name = report.esc(util.truncate(host.get("name") or host["ip"], 18))
    ip = report.esc(host["ip"])
    tip_lines = [
        str(host.get("name") or ""),
        f'{host["ip"]}  {host.get("mac") or "MAC неизвестен"}',
        host.get("vendor") or "",
        "порты: " + (", ".join(str(p) for p in host.get("ports", [])) or "нет открытых"),
    ]
    tip = report.esc("\n".join(x for x in tip_lines if x))
    return (
        f'<g><title>{tip}</title>'
        f'<rect x="{x - width / 2:.1f}" y="{y - height / 2:.1f}" width="{width}" height="{height}" '
        f'rx="12" fill="{fill}" stroke="{stroke}" stroke-width="1.8"/>'
        f'<rect x="{x - width / 2:.1f}" y="{y - height / 2:.1f}" width="6" height="{height}" '
        f'rx="3" fill="{stroke}"/>'
        f'<text x="{x:.1f}" y="{y - 6:.1f}" text-anchor="middle" font-size="12.5" '
        f'font-weight="600" fill="#172033">{name}</text>'
        f'<text x="{x:.1f}" y="{y + 13:.1f}" text-anchor="middle" font-size="11" '
        f'font-family="Consolas, monospace" fill="#46536b">{ip}</text>'
        f'<circle cx="{x + width / 2 - 13:.1f}" cy="{y - height / 2 + 13:.1f}" r="9" fill="{stroke}"/>'
        f'<text x="{x + width / 2 - 13:.1f}" y="{y - height / 2 + 16.5:.1f}" text-anchor="middle" '
        f'font-size="8" font-weight="700" fill="#fff">{mark}</text>'
        "</g>"
    )


def build_svg(inv: dict) -> str:
    hosts = list(inv.get("hosts", []))
    gateway = inv.get("gateway") or ""
    gw = next((h for h in hosts if h["ip"] == gateway), None)
    if gw is None:
        gw = {"ip": gateway or "—", "mac": "", "vendor": "", "ports": [],
              "role": "router", "name": "gateway", "gateway": True}
    others = [h for h in hosts if h is not gw]
    order_index = {r: i for i, r in enumerate(ROLE_ORDER)}
    others.sort(key=lambda h: (order_index.get(h.get("role"), 9), _ip_key(h["ip"])))

    cols = min(6, max(1, len(others))) if others else 1
    hgap, row_h = 176, 98
    width = max(960, cols * hgap + 90)
    gw_x, inet_y, gw_y = width / 2, 42, 146
    first_row_y = 350
    rows = math.ceil(len(others) / cols) if others else 0
    height = first_row_y + max(rows - 1, 0) * row_h + 60

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {height:.0f}" '
        'width="100%" role="img" aria-label="Карта сети" '
        'font-family="Segoe UI, Arial, sans-serif">',
        f'<rect width="{width:.0f}" height="{height:.0f}" fill="#ffffff"/>',
    ]

    # Верхний узел «Интернет» и шлюз
    internet = {"ip": inv.get("cidr", "сеть"), "role": "other", "name": "Интернет / провайдер",
                "mac": "", "vendor": "", "ports": []}
    gw_draw = dict(gw)
    gw_draw.setdefault("role", "router")
    if not gw_draw.get("name"):
        gw_draw["name"] = "gateway"

    def bezier(x1, y1, x2, y2):
        mid = (y1 + y2) / 2
        return (f'<path d="M {x1:.1f} {y1:.1f} C {x1:.1f} {mid:.1f}, {x2:.1f} {mid:.1f}, '
                f'{x2:.1f} {y2:.1f}" fill="none" stroke="#9fb3d9" stroke-width="1.7" opacity="0.8"/>')

    parts.append(bezier(gw_x, inet_y + 22, gw_x, gw_y - 31))
    # позиции устройств
    positions = []
    for i, host in enumerate(others):
        row, col = divmod(i, cols)
        in_row = min(cols, len(others) - row * cols)
        row_width = in_row * hgap
        x = gw_x - row_width / 2 + hgap / 2 + col * hgap
        y = first_row_y + row * row_h
        positions.append((x, y, host))

    # линии от шлюза
    for x, y, _host in positions:
        parts.append(bezier(gw_x, gw_y + 31, x, y - 31))

    parts.append(_svg_node(gw_x, inet_y, internet, width=176, height=44))
    parts.append(_svg_node(gw_x, gw_y, gw_draw))
    for x, y, host in positions:
        parts.append(_svg_node(x, y, host, width=160, height=62))

    # легенда ролей внутри карты не нужна (она в HTML), но подпись источника полезна
    parts.append(
        f'<text x="16" y="{height - 14:.0f}" font-size="11" fill="#6b7688">'
        f'Источник: {"демонстрационные данные" if inv.get("source") == "demo" else "сканирование сети"}'
        f' · {report.esc(inv.get("generated", ""))}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def build_mermaid(inv: dict) -> str:
    lines = ["graph TD", '  INET["Интернет / провайдер"]']
    gateway = inv.get("gateway") or ""
    hosts = inv.get("hosts", [])
    gw = next((h for h in hosts if h["ip"] == gateway), None)
    gw_id = "GW"
    gw_label = f'{gw["name"]} · {gateway}' if gw else f"Шлюз · {gateway or '?'}"
    lines.append(f'  INET --> {gw_id}["{gw_label}"]')
    for i, host in enumerate(hosts, 1):
        if host is gw:
            continue
        label = f'{host.get("name", "host")} · {host["ip"]}'
        lines.append(f'  GW --> H{i}["{label}"]')
    return "\n".join(lines) + "\n"


def render_html(inv: dict) -> str:
    hosts = inv.get("hosts", [])
    counts = {}
    for h in hosts:
        counts[h.get("role", "other")] = counts.get(h.get("role", "other"), 0) + 1

    legend = '<div class="legend">' + "".join(
        f'<span><i style="background:{ROLE_STYLE[r][0]}"></i>{report.esc(ROLES[r])}'
        f' <b>{counts.get(r, 0)}</b></span>'
        for r in ["router", "switch", "server", "printer", "workstation", "other"]
    ) + "</div>"

    cards = report.cards([
        ("Подсеть", report.esc(inv.get("cidr", "—")), "обследованный диапазон"),
        ("Шлюз", report.esc(inv.get("gateway") or "не определён"), "маршрутизатор по умолчанию"),
        ("Устройств обнаружено", str(len(hosts)), "активные хосты"),
        ("Серверы", str(counts.get("server", 0)), "файловые, БД, веб"),
        ("Рабочие станции", str(counts.get("workstation", 0)), "АРМ пользователей"),
        ("Сетевое оборудование", str(counts.get("router", 0) + counts.get("switch", 0)),
         "маршрутизаторы, коммутаторы, ТД"),
    ])

    rows = []
    for h in sorted(hosts, key=lambda x: _ip_key(x["ip"])):
        role = h.get("role", "other")
        stroke, fill, _ = ROLE_STYLE.get(role, ROLE_STYLE["other"])
        ports = ", ".join(str(p) for p in h.get("ports", [])) or "—"
        rtt = f'{h["rtt_ms"]:.1f} мс' if h.get("rtt_ms") is not None else "—"
        rows.append([
            f"<b>{report.esc(h.get('name', ''))}</b>",
            f'<span class="mono">{report.esc(h["ip"])}</span>',
            f'<span class="mono">{report.esc(h.get("mac") or "—")}</span>',
            report.esc(h.get("vendor") or "—"),
            f'<span class="badge" style="background:{fill};color:{stroke}">{report.esc(role_label(role))}</span>',
            f'<span class="mono">{report.esc(ports)}</span>',
            rtt,
        ])
    table = report.table(
        ["Имя", "IP-адрес", "MAC", "Производитель (OUI)", "Роль", "Открытые TCP-порты", "RTT"],
        rows, num_cols=(6,),
    )

    svg = build_svg(inv)
    body = "\n".join([
        cards,
        "<section><h2>Карта сети</h2>",
        f'<div class="panel" style="padding:10px">{svg}</div>',
        legend,
        "</section>",
        "<section><h2>Инвентаризация устройств</h2>",
        table,
        "</section>",
        "<section><h2>Как строилась карта</h2>",
        report.note(
            "1. Ping-опрос всех адресов подсети (ICMP-эхо) выявляет активные хосты. "
            "2. Из локальной ARP-таблицы берутся MAC-адреса; по первым трём байтам (OUI) "
            "определяется производитель. 3. Сканирование типовых TCP-портов (22, 53, 80, 135, "
            "139, 443, 445, 3389, 5900, 8080, 9100, 631) уточняет назначение устройства. "
            "4. Роль определяется эвристически: шлюз — маршрутизатор; порты печати (9100/631) — "
            "принтер; только 135/139/445/3389 — рабочая станция; веб/SSH и серверные порты — "
            "сервер; сетевое оборудование по OUI — коммутатор/точка доступа. "
            "5. Схема «Интернет → шлюз → устройства» строится в SVG, дополнительно "
            "сохраняются Mermaid-диаграмма и JSON-инвентаризация."
        ),
        "</section>",
    ])
    return report.page(
        "Карта сети",
        body,
        subtitle="Задание 6 · обнаружение устройств, классификация и визуализация топологии",
        meta=f"Сформировано: {util.now_iso()} · подсеть: {inv.get('cidr', '—')} · "
             f"источник: {'демо' if inv.get('source') == 'demo' else 'сканирование'}",
    )


def save_artifacts(inv: dict, out_dir: str) -> dict:
    util.ensure_dir(out_dir)
    paths = {"html": os.path.join(out_dir, "network_map.html")}
    util.write_text(paths["html"], render_html(inv))
    paths["mmd"] = os.path.join(out_dir, "network_map.mmd")
    util.write_text(paths["mmd"], build_mermaid(inv))
    paths["json"] = os.path.join(out_dir, "inventory.json")
    util.write_text(paths["json"], json.dumps(inv, ensure_ascii=False, indent=2))
    paths["svg"] = os.path.join(out_dir, "network_map.svg")
    util.write_text(paths["svg"], '<?xml version="1.0" encoding="UTF-8"?>\n' + build_svg(inv))
    paths["csv"] = os.path.join(out_dir, "inventory.csv")
    with open(paths["csv"], "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, delimiter=";")
        writer.writerow(["Имя", "IP", "MAC", "Производитель", "Роль", "Порты", "RTT мс"])
        for h in inv.get("hosts", []):
            writer.writerow([
                h.get("name", ""), h["ip"], h.get("mac", ""), h.get("vendor", ""),
                role_label(h.get("role", "other")),
                " ".join(str(p) for p in h.get("ports", [])),
                "" if h.get("rtt_ms") is None else f'{h["rtt_ms"]:.1f}',
            ])
    return paths


def print_inventory(inv: dict) -> None:
    rows = []
    for h in sorted(inv.get("hosts", []), key=lambda x: _ip_key(x["ip"])):
        rows.append([
            h.get("name", ""), h["ip"], h.get("mac") or "—",
            role_label(h.get("role", "other")),
            ",".join(str(p) for p in h.get("ports", [])) or "—",
        ])
    print()
    print(util.table(["Имя", "IP", "MAC", "Роль", "Порты"], rows,
                     aligns=["<", "<", "<", "<", "<"], max_width=36))
    print(f"Всего устройств: {len(inv.get('hosts', []))}, шлюз: {inv.get('gateway') or '—'}")
