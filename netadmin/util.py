"""Общие утилиты: запуск команд, сеть, форматирование, таблицы."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime

IS_WINDOWS = os.name == "nt"

# --------------------------------------------------------------------------
# Время
# --------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def now_iso_ms() -> str:
    """Метка времени с миллисекундами — для серий быстрых замеров."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def file_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


# --------------------------------------------------------------------------
# Файлы
# --------------------------------------------------------------------------


def ensure_dir(path: str) -> str:
    if path:
        os.makedirs(path, exist_ok=True)
    return path


def write_text(path: str, text: str) -> str:
    ensure_dir(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8-sig") as f:
        return f.read()


# --------------------------------------------------------------------------
# Запуск внешних команд
# --------------------------------------------------------------------------


def run(cmd, timeout: float = 5.0):
    """Запускает команду, возвращает (код возврата, объединённый вывод).

    Кодировка консоли Windows (cp866) учитывается, ошибки декодирования
    заменяются, чтобы разбор чисел не падал на локализованном выводе.
    """
    encoding = "cp866" if IS_WINDOWS else "utf-8"
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            text=True,
            encoding=encoding,
            errors="replace",
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except (FileNotFoundError, OSError) as exc:
        return 127, str(exc)


# --------------------------------------------------------------------------
# Сеть: локальные параметры
# --------------------------------------------------------------------------


def local_ip() -> str:
    # Сначала берём IP интерфейса с лучшим маршрутом по умолчанию: иначе при
    # включённом VPN/акселераторе (tun-адаптер) можно получить адрес туннеля.
    rc, out = run(["route", "print", "-4"], timeout=10)
    if rc == 0:
        best = _best_default_route(out)
        if best and best[1]:
            return best[1]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        s.close()


def local_hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def _best_default_route(out: str) -> tuple[str, str, int] | None:
    """Возвращает (шлюз, IP интерфейса, метрика) лучшего маршрута 0.0.0.0/0 из `route print -4`.

    Нужно, когда на ПК подняты VPN/туннельные адаптеры (Radmin VPN, INCY, Tailscale
    и т. п.): ipconfig перечисляет их первыми, и первый найденный шлюз может
    оказаться шлюзом VPN, а не реальным шлюзом локальной сети.
    """
    ip_re = r"(?:\d{1,3}\.){3}\d{1,3}"
    best: tuple[str, str, int] | None = None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] != "0.0.0.0" or parts[1] != "0.0.0.0":
            continue
        gw = parts[2]
        if gw == "0.0.0.0" or not re.fullmatch(ip_re, gw):
            continue
        iface = parts[3] if parts[3] != "0.0.0.0" and re.fullmatch(ip_re, parts[3]) else ""
        metric = 10 ** 9
        for token in reversed(parts[3:]):
            if token.isdigit():
                metric = int(token)
                break
        if best is None or metric < best[2]:
            best = (gw, iface, metric)
    return best


def _gateway_from_route_table(out: str) -> str | None:
    """Выбирает IPv4-шлюз по умолчанию с наименьшей метрикой из `route print -4`."""
    best = _best_default_route(out)
    return best[0] if best else None


def default_gateway() -> str | None:
    """Ищет IPv4-шлюз по умолчанию: таблица маршрутизации (мин. метрика), затем ipconfig."""
    rc, out = run(["route", "print", "-4"], timeout=10)
    if rc == 0:
        gw = _gateway_from_route_table(out)
        if gw:
            return gw
    rc, out = run(["ipconfig"], timeout=10)
    if rc == 0:
        for line in out.splitlines():
            low = line.lower()
            if "шлюз" in low or "gateway" in low:
                ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
                for ip in ips:
                    if ip != "0.0.0.0":
                        return ip
    return None


def arp_table() -> dict[str, str]:
    """Возвращает {ip: mac} из локальной ARP-таблицы."""
    result: dict[str, str] = {}
    rc, out = run(["arp", "-a"], timeout=10)
    if rc != 0:
        return result
    for line in out.splitlines():
        # Windows: 192.168.1.1   aa-bb-cc-dd-ee-ff   динамический
        # Linux:   ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        macs = re.findall(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b", line)
        if not ips or not macs:
            continue
        ip, mac = ips[0], macs[0].lower().replace("-", ":")
        if ip.endswith(".255") or ip.startswith("224.") or ip.startswith("239."):
            continue
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        result[ip] = mac
    return result


def mac_from_ip(ip: str) -> str | None:
    return arp_table().get(ip)


def local_mac() -> str:
    import uuid

    n = uuid.getnode()
    return ":".join(f"{(n >> s) & 0xFF:02x}" for s in range(40, -1, -8))


def ip_in_network(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


# --------------------------------------------------------------------------
# ICMP / TCP / HTTP проверки
# --------------------------------------------------------------------------

_RTT_RE = re.compile(
    r"(?:time|время|temps|zeit|tiempo)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс|мсек)",
    re.IGNORECASE,
)


def ping(host: str, timeout_ms: int = 1000):
    """ICMP-эхо. Возвращает (успех, rtt_ms, вывод команды)."""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), host]

    started = time.perf_counter()
    rc, out = run(cmd, timeout=timeout_ms / 1000.0 + 2.0)
    elapsed = (time.perf_counter() - started) * 1000.0
    ok = rc == 0
    rtt = None
    if ok:
        m = _RTT_RE.search(out)
        if m:
            sign, number = m.group(1), float(m.group(2).replace(",", "."))
            rtt = 0.5 if sign == "<" else number
        else:
            rtt = round(elapsed, 2)
    return ok, rtt, out


def tcp_check(host: str, port: int, timeout: float = 1.5):
    """TCP-подключение к порту. Возвращает (успех, rtt_ms, детали)."""
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.perf_counter() - started) * 1000, 2), f"порт {port} открыт"
    except socket.timeout:
        return False, None, f"таймаут {timeout:g} с"
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def http_check(url: str, timeout: float = 3.0):
    """HTTP/HTTPS-запрос. Возвращает (успех, rtt_ms, детали)."""
    import urllib.error
    import urllib.request

    started = time.perf_counter()
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "netadmin/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            return True, elapsed, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        return True, elapsed, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001 - нужен любой сбой сети
        return False, None, f"{type(exc).__name__}: {exc}"


# --------------------------------------------------------------------------
# Форматирование
# --------------------------------------------------------------------------


def human_bytes(value: float | int | None, suffix: str = "Б") -> str:
    if value is None:
        return "—"
    value = float(value)
    for unit in ("", "К", "М", "Г", "Т", "П"):
        if abs(value) < 1024.0 or unit == "П":
            if unit == "":
                return f"{value:.0f} {suffix}"
            return f"{value:.2f} {unit}{suffix}"
        value /= 1024.0
    return f"{value:.2f} П{suffix}"


def human_bps(bps: float | None) -> str:
    """Скорость в десятичных единицах: бит/с, Кбит/с, Мбит/с, Гбит/с."""
    if bps is None:
        return "—"
    value = float(bps)
    for unit in ("бит/с", "Кбит/с", "Мбит/с", "Гбит/с", "Тбит/с"):
        if abs(value) < 1000.0 or unit == "Тбит/с":
            if unit == "бит/с":
                return f"{value:.0f} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1000.0
    return f"{value:.2f} Тбит/с"


def human_duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, sec = divmod(rem, 60)
    if days:
        return f"{days} д {hours} ч {minutes} мин"
    if hours:
        return f"{hours} ч {minutes} мин"
    if minutes:
        return f"{minutes} мин {sec} с"
    return f"{sec} с"


def fmt_uptime_ticks(ticks: int | None) -> str:
    """SNMP TimeTicks — сотые доли секунды."""
    if ticks is None:
        return "—"
    return human_duration(ticks / 100.0)


def fmt_mac(raw) -> str:
    if raw is None:
        return "—"
    if isinstance(raw, (bytes, bytearray)):
        if not raw:
            return "—"
        return ":".join(f"{b:02x}" for b in raw)
    return str(raw)


def truncate(text: str, width: int) -> str:
    text = str(text)
    if len(text) <= width:
        return text
    return text[: max(0, width - 3)] + "..."


def table(headers, rows, aligns=None, max_width: int = 46) -> str:
    """ASCII-таблица для консоли (без экзотических символов)."""
    rows = [[truncate(c, max_width) for c in row] for row in rows]
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
    aligns = aligns or ["<"] * len(headers)
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(cells):
        parts = []
        for i, w in enumerate(widths):
            cell = cells[i] if i < len(cells) else ""
            a = aligns[i] if i < len(aligns) else "<"
            parts.append(f" {cell:{a}{w}} ")
        return "|" + "|".join(parts) + "|"

    out = [sep, line([str(h) for h in headers]), sep]
    out += [line(row) for row in rows]
    out.append(sep)
    return "\n".join(out)


# --------------------------------------------------------------------------
# Цветной вывод (мягкая деградация)
# --------------------------------------------------------------------------

_COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[36m",
    "magenta": "\033[35m",
}

_COLOR_ENABLED = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def color(text: str, name: str) -> str:
    if not _COLOR_ENABLED:
        return text
    return f"{_COLORS.get(name, '')}{text}{_COLORS['reset']}"


def ok(text: str) -> str:
    return color(text, "green")


def warn(text: str) -> str:
    return color(text, "yellow")


def err(text: str) -> str:
    return color(text, "red")


def info(text: str) -> str:
    return color(text, "blue")


def header(text: str) -> str:
    return color(text, "bold")


def progress_line(done: int, total: int, width: int = 30) -> str:
    filled = int(width * done / total) if total else width
    return "[" + "#" * filled + "." * (width - filled) + f"] {done}/{total}"
