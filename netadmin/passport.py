"""Задание 8. Составление паспорта рабочего места.

Паспорт — учётный документ на АРМ: общие сведения, аппаратная
конфигурация, ПО, сетевые параметры, подписи. Большинство полей
собирается автоматически с текущего компьютера, остальные вводятся
в интерактивном режиме или берутся из JSON-профиля.

Формируется HTML, DOCX и JSON.
"""

from __future__ import annotations

import copy
import ctypes
import getpass
import os
import platform
import re
import shutil
import string

from . import docx as docxmod
from . import report, util

FIELDS = [
    ("org", "Организация"),
    ("workplace", "Подразделение / наименование рабочего места"),
    ("inventory_no", "Инвентарный номер АРМ"),
    ("room", "Кабинет (помещение)"),
    ("user", "Пользователь (ФИО)"),
    ("responsible", "Ответственный за эксплуатацию (ФИО, должность)"),
    ("pc_model", "Модель ПК"),
    ("serial", "Серийный номер"),
    ("monitor", "Монитор (модель, серийный номер)"),
    ("peripherals", "Периферия и оборудование (клавиатура, мышь, принтер, ИБП...)"),
    ("date", "Дата составления"),
    ("notes", "Примечания"),
]

MANUAL_FIELDS = {key for key, _ in FIELDS}


def ask(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        answer = input(f"{label}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return answer or default


# --------------------------------------------------------------------------
# Автосбор сведений о машине
# --------------------------------------------------------------------------


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _reg_value(root, path: str, name: str) -> str:
    try:
        import winreg

        with winreg.OpenKey(root, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return str(value).strip()
    except Exception:  # noqa: BLE001 - реестр может быть недоступен/ключ отсутствовать
        return ""


def _cpu_name() -> str:
    if util.IS_WINDOWS:
        import winreg

        name = _reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        if name:
            return re.sub(r"\s+", " ", name)
    return platform.processor() or platform.machine() or "не определено"


def _total_ram_gb() -> float | None:
    if util.IS_WINDOWS:
        try:
            status = _MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return status.ullTotalPhys / 1024 ** 3
        except Exception:  # noqa: BLE001
            pass
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except (AttributeError, ValueError, OSError):
        return None


def _disks() -> list[dict]:
    roots: list[str] = []
    if util.IS_WINDOWS:
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            for i, letter in enumerate(string.ascii_uppercase):
                if not mask & (1 << i):
                    continue
                root = f"{letter}:\\"
                try:
                    if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                        roots.append(root)
                except Exception:  # noqa: BLE001
                    continue
        except Exception:  # noqa: BLE001
            roots = ["C:\\"]
    else:
        roots = ["/"]
    disks = []
    for root in roots:
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        disks.append({
            "root": root,
            "total_gb": usage.total / 1024 ** 3,
            "free_gb": usage.free / 1024 ** 3,
        })
    return disks


def _installed_software(limit: int = 40) -> tuple[list[str], int]:
    if not util.IS_WINDOWS:
        return [], 0
    try:
        import winreg
    except ImportError:
        return [], 0
    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    found: set[str] = set()
    for hive, path in paths:
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with root:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, sub) as key:
                        name = str(winreg.QueryValueEx(key, "DisplayName")[0]).strip()
                        try:
                            version = str(winreg.QueryValueEx(key, "DisplayVersion")[0]).strip()
                        except OSError:
                            version = ""
                        if name:
                            found.add(f"{name} {version}".strip())
                except OSError:
                    continue
    ordered = sorted(found, key=str.lower)
    return ordered[:limit], len(ordered)


def _ipconfig_details() -> dict:
    details = {"mask": "", "dns": "", "suffix": ""}
    rc, out = util.run(["ipconfig"], timeout=10)
    if rc != 0:
        return details
    for line in out.splitlines():
        low = line.lower()
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        if ips and ("маска" in low or "subnet mask" in low) and not details["mask"]:
            candidates = [ip for ip in ips if ip != "255.255.255.255" and not ip.startswith("0.")]
            if candidates:
                details["mask"] = candidates[0]
        if ips and "dns" in low and ("сервер" in low or "server" in low) and not details["dns"]:
            details["dns"] = ", ".join(ips[:2])
        if ("суффикс" in low or "suffix" in low) and not details["suffix"]:
            match = re.search(r":\s*([A-Za-z0-9.\-]+)\s*$", line)
            if match:
                details["suffix"] = match.group(1)
    return details


def _pc_model_and_serial() -> tuple[str, str]:
    if not util.IS_WINDOWS:
        return "", ""
    import winreg

    bios = r"HARDWARE\DESCRIPTION\System\BIOS"
    vendor = _reg_value(winreg.HKEY_LOCAL_MACHINE, bios, "SystemManufacturer")
    model = _reg_value(winreg.HKEY_LOCAL_MACHINE, bios, "SystemProductName")
    pc_model = " ".join(x for x in (vendor, model) if x)
    serial = ""
    # Быстрая попытка через WMI (если wmic отсутствует — не критично)
    rc, out = util.run(["wmic", "bios", "get", "serialnumber"], timeout=3)
    if rc == 0:
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if len(lines) >= 2 and lines[1].lower() != "serialnumber":
            serial = lines[1]
    return pc_model, serial


def auto_collect() -> dict:
    details = _ipconfig_details()
    software, software_total = _installed_software()
    pc_model, serial = _pc_model_and_serial()
    disks = _disks()
    ram = _total_ram_gb()
    return {
        # общие сведения — заполняются вручную
        "org": "",
        "workplace": "",
        "inventory_no": "",
        "room": "",
        "user": getpass.getuser(),
        "responsible": "",
        "monitor": "",
        "peripherals": "",
        "notes": "",
        "date": util.today(),
        # аппаратное обеспечение
        "pc_model": pc_model,
        "serial": serial,
        "cpu": _cpu_name(),
        "cores": os.cpu_count() or 0,
        "ram_gb": ram,
        "disks": disks,
        # ПО
        "os_name": f"{platform.system()} {platform.release()}",
        "os": platform.platform(),
        "os_arch": platform.machine(),
        "hostname": util.local_hostname(),
        "domain": os.environ.get("USERDOMAIN") or details["suffix"] or "",
        "user_account": getpass.getuser(),
        "software": software,
        "software_total": software_total,
        # сеть
        "ip": util.local_ip(),
        "mask": details["mask"],
        "gateway": util.default_gateway() or "",
        "dns": details["dns"],
        "mac": util.local_mac(),
    }


def interactive_collect(base: dict | None = None) -> dict:
    data = copy.deepcopy(base) if base else auto_collect()
    print(util.header("Заполнение паспорта рабочего места (Enter — оставить значение по умолчанию)"))
    for key, label in FIELDS:
        data[key] = ask(label, str(data.get(key, "") or ""))
    return data


def merge_profile(base: dict, profile: dict) -> dict:
    """Накладывает ручные поля из сохранённого профиля на свежие автосведения."""
    data = copy.deepcopy(base)
    for key in MANUAL_FIELDS:
        value = profile.get(key)
        if value not in (None, ""):
            data[key] = value
    return data


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------


def _ml(value) -> str:
    return report.esc(value).replace("\n", "<br>")


def _fmt_ram(value) -> str:
    return "—" if value is None else f"{value:.1f} ГБ"


def _short_cpu(cpu: str) -> str:
    cpu = re.sub(r"\(R\)|\(TM\)|CPU|Processor", "", cpu, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", cpu).strip() or "—"


def render_html(data: dict) -> str:
    disks = data.get("disks") or []
    disk_rows = [
        [report.esc(d["root"]), f'{d["total_gb"]:.1f} ГБ',
         f'{d["free_gb"]:.1f} ГБ',
         f'{(1 - d["free_gb"] / d["total_gb"]) * 100:.1f} %' if d["total_gb"] else "—"]
        for d in disks
    ]
    software = data.get("software") or []
    software_total = data.get("software_total") or len(software)
    sw_rows = [[str(i), report.esc(name)] for i, name in enumerate(software, 1)]
    sw_note = ""
    if software_total > len(software):
        sw_note = f'<div class="muted" style="margin-top:8px">Показаны первые {len(software)} из {software_total} установленных программ.</div>'

    body = "\n".join([
        report.cards([
            ("Модель ПК", report.esc(data.get("pc_model") or "—"), "по данным BIOS"),
            ("Процессор", report.esc(_short_cpu(str(data.get("cpu") or "—"))), f'{data.get("cores", 0)} логических ядер'),
            ("ОЗУ", _fmt_ram(data.get("ram_gb")), "физическая память"),
            ("ОС", report.esc(data.get("os_name") or "—"), report.esc(data.get("os_arch") or "")),
            ("IP-адрес", report.esc(data.get("ip") or "—"), report.esc(data.get("hostname") or "")),
        ]),
        "<section><h2>1. Общие сведения</h2>",
        report.kv_table([
            ("Организация", _ml(data.get("org") or "—")),
            ("Подразделение / рабочее место", _ml(data.get("workplace") or "—")),
            ("Инвентарный номер АРМ", _ml(data.get("inventory_no") or "—")),
            ("Кабинет (помещение)", _ml(data.get("room") or "—")),
            ("Пользователь", _ml(data.get("user") or "—")),
            ("Ответственный за эксплуатацию", _ml(data.get("responsible") or "—")),
            ("Дата составления", _ml(data.get("date") or "—")),
        ]),
        "</section>",
        "<section><h2>2. Аппаратное обеспечение</h2>",
        report.kv_table([
            ("Модель ПК", _ml(data.get("pc_model") or "—")),
            ("Серийный номер", _ml(data.get("serial") or "—")),
            ("Процессор", _ml(data.get("cpu") or "—")),
            ("Количество логических ядер", _ml(str(data.get("cores") or "—"))),
            ("Оперативная память", _fmt_ram(data.get("ram_gb"))),
            ("Монитор", _ml(data.get("monitor") or "—")),
            ("Периферия и оборудование", _ml(data.get("peripherals") or "—")),
        ]),
        "<h3>Накопители</h3>",
        report.table(["Том", "Объём", "Свободно", "Занято"], disk_rows, num_cols=(1, 2, 3), empty="Накопители не обнаружены"),
        "</section>",
        "<section><h2>3. Программное обеспечение</h2>",
        report.kv_table([
            ("Операционная система", _ml(data.get("os") or "—")),
            ("Разрядность / архитектура", _ml(data.get("os_arch") or "—")),
            ("Установлено программ", _ml(str(software_total))),
        ]),
        "<h3>Перечень установленного ПО</h3>",
        report.table(["№", "Наименование"], sw_rows, empty="Список ПО доступен только в Windows"),
        sw_note,
        "</section>",
        "<section><h2>4. Сетевые параметры</h2>",
        report.kv_table([
            ("Имя компьютера", _ml(data.get("hostname") or "—")),
            ("Домен / рабочая группа", _ml(data.get("domain") or "—")),
            ("Учётная запись", _ml(data.get("user_account") or "—")),
            ("IP-адрес", _ml(data.get("ip") or "—")),
            ("Маска подсети", _ml(data.get("mask") or "—")),
            ("Основной шлюз", _ml(data.get("gateway") or "—")),
            ("DNS-серверы", _ml(data.get("dns") or "—")),
            ("MAC-адрес", f'<span class="mono">{_ml(data.get("mac") or "—")}</span>'),
        ]),
        "</section>",
        "<section><h2>5. Примечания</h2>",
        f'<div class="panel">{_ml(data.get("notes") or "—")}</div>',
        "</section>",
        "<section><h2>6. Подписи</h2>",
        report.table(
            ["Роль", "ФИО", "Подпись", "Дата"],
            [
                ["Составил (ответственный за эксплуатацию)",
                 report.esc(data.get("responsible") or data.get("user") or ""), "", report.esc(data.get("date") or "")],
                ["Принял (пользователь)", report.esc(data.get("user") or ""), "", report.esc(data.get("date") or "")],
            ],
        ),
        "</section>",
    ])
    return report.page(
        "ПАСПОРТ РАБОЧЕГО МЕСТА",
        body,
        subtitle=f'{data.get("org") or "Организация"} · {data.get("workplace") or "АРМ"} · инв. № {data.get("inventory_no") or "—"}',
        meta=f"Сформировано: {util.now_iso()} · учётный документ АРМ",
    )


# --------------------------------------------------------------------------
# DOCX
# --------------------------------------------------------------------------


def render_docx(data: dict, path: str) -> str:
    b = docxmod.DocxBuilder(title="Паспорт рабочего места", author=data.get("responsible") or "netadmin")
    b.heading("ПАСПОРТ РАБОЧЕГО МЕСТА", 1)
    b.paragraph(
        f'{data.get("org") or "Организация"} · {data.get("workplace") or "АРМ"} · '
        f'инв. № {data.get("inventory_no") or "—"}',
        italic=True, size=22, align="center",
    )

    b.heading("1. Общие сведения", 2)
    b.table(["Показатель", "Значение"], [
        ["Организация", data.get("org") or "—"],
        ["Подразделение / рабочее место", data.get("workplace") or "—"],
        ["Инвентарный номер АРМ", data.get("inventory_no") or "—"],
        ["Кабинет (помещение)", data.get("room") or "—"],
        ["Пользователь", data.get("user") or "—"],
        ["Ответственный за эксплуатацию", data.get("responsible") or "—"],
        ["Дата составления", data.get("date") or "—"],
    ], widths=[2200, 2800])

    b.heading("2. Аппаратное обеспечение", 2)
    b.table(["Показатель", "Значение"], [
        ["Модель ПК", data.get("pc_model") or "—"],
        ["Серийный номер", data.get("serial") or "—"],
        ["Процессор", data.get("cpu") or "—"],
        ["Количество логических ядер", str(data.get("cores") or "—")],
        ["Оперативная память", _fmt_ram(data.get("ram_gb"))],
        ["Монитор", data.get("monitor") or "—"],
        ["Периферия и оборудование", data.get("peripherals") or "—"],
    ], widths=[2200, 2800])
    disks = data.get("disks") or []
    if disks:
        b.paragraph("Накопители:", bold=True, size=22)
        b.table(["Том", "Объём", "Свободно", "Занято"], [
            [d["root"], f'{d["total_gb"]:.1f} ГБ', f'{d["free_gb"]:.1f} ГБ',
             f'{(1 - d["free_gb"] / d["total_gb"]) * 100:.1f} %' if d["total_gb"] else "—"]
            for d in disks
        ])

    b.heading("3. Программное обеспечение", 2)
    b.table(["Показатель", "Значение"], [
        ["Операционная система", data.get("os") or "—"],
        ["Разрядность / архитектура", data.get("os_arch") or "—"],
        ["Установлено программ", str(data.get("software_total") or len(data.get("software") or []))],
    ], widths=[2200, 2800])
    software = data.get("software") or []
    if software:
        b.paragraph("Перечень установленного ПО:", bold=True, size=22)
        b.table(["№", "Наименование"], [[str(i), name] for i, name in enumerate(software, 1)],
                widths=[700, 4300])
        if (data.get("software_total") or 0) > len(software):
            b.paragraph(
                f"Показаны первые {len(software)} из {data.get('software_total')} установленных программ.",
                italic=True, size=20,
            )

    b.heading("4. Сетевые параметры", 2)
    b.table(["Показатель", "Значение"], [
        ["Имя компьютера", data.get("hostname") or "—"],
        ["Домен / рабочая группа", data.get("domain") or "—"],
        ["Учётная запись", data.get("user_account") or "—"],
        ["IP-адрес", data.get("ip") or "—"],
        ["Маска подсети", data.get("mask") or "—"],
        ["Основной шлюз", data.get("gateway") or "—"],
        ["DNS-серверы", data.get("dns") or "—"],
        ["MAC-адрес", data.get("mac") or "—"],
    ], widths=[2200, 2800])

    b.heading("5. Примечания", 2)
    b.paragraph(data.get("notes") or "—")

    b.heading("6. Подписи", 2)
    b.table(["Роль", "ФИО", "Подпись", "Дата"], [
        ["Составил (ответственный за эксплуатацию)",
         data.get("responsible") or data.get("user") or "", "", data.get("date") or ""],
        ["Принял (пользователь)", data.get("user") or "", "", data.get("date") or ""],
    ], widths=[2300, 1400, 700, 600])
    return b.save(path)


def save_artifacts(data: dict, out_dir: str) -> dict:
    import json

    util.ensure_dir(out_dir)
    paths = {}
    paths["html"] = os.path.join(out_dir, "workplace_passport.html")
    util.write_text(paths["html"], render_html(data))
    paths["docx"] = os.path.join(out_dir, "workplace_passport.docx")
    render_docx(data, paths["docx"])
    paths["json"] = os.path.join(out_dir, "workplace_passport.json")
    util.write_text(paths["json"], json.dumps(data, ensure_ascii=False, indent=2))
    return paths


def print_passport(data: dict) -> None:
    print()
    print(util.header("ПАСПОРТ РАБОЧЕГО МЕСТА"))
    for key, label in FIELDS:
        print(f"  {label}: {data.get(key) or '—'}")
    print(f"  Процессор: {data.get('cpu') or '—'}")
    print(f"  Ядер: {data.get('cores') or '—'} · ОЗУ: {_fmt_ram(data.get('ram_gb'))}")
    print(f"  ОС: {data.get('os') or '—'}")
    print(f"  Сеть: IP {data.get('ip') or '—'}, маска {data.get('mask') or '—'}, "
          f"шлюз {data.get('gateway') or '—'}, MAC {data.get('mac') or '—'}")
    print(f"  Установлено программ: {data.get('software_total') or len(data.get('software') or [])}")
