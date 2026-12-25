"""Интерфейс командной строки и интерактивное меню netadmin."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading
import time

from . import cable, db as dbmod, monitor, netmap, passport, report, snmp, traffic, util

TASKS = {
    "4": "Мониторинг локальной сети (работоспособность хостов)",
    "5": "Определение метрик с помощью SNMP",
    "6": "Составление карты сети",
    "7": "Учёт трафика сети",
    "8": "Составление паспорта рабочего места",
    "9": "Составление кабельного журнала",
}


# --------------------------------------------------------------------------
# Парсер аргументов
# --------------------------------------------------------------------------


def _add_global_opts(parser: argparse.ArgumentParser, suppress: bool) -> None:
    if suppress:
        parser.add_argument("--out", default=argparse.SUPPRESS,
                            help="каталог для отчётов (по умолчанию out)")
        parser.add_argument("--db", default=argparse.SUPPRESS,
                            help="файл базы SQLite (по умолчанию data/netadmin.db)")
        parser.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS,
                            help="отключить цветной вывод")
    else:
        parser.add_argument("--out", default="out",
                            help="каталог для отчётов (по умолчанию out)")
        parser.add_argument("--db", default=dbmod.DEFAULT_DB,
                            help="файл базы SQLite (по умолчанию data/netadmin.db)")
        parser.add_argument("--no-color", action="store_true",
                            help="отключить цветной вывод")


def _cable_field_args(p: argparse.ArgumentParser, required: bool) -> None:
    p.add_argument("--code", required=required, metavar="КОД", help="уникальный код кабеля, например C-001")
    p.add_argument("--from-node", dest="from_node", required=required, metavar="УЗЕЛ", help="узел А (откуда)")
    p.add_argument("--from-port", dest="from_port", required=required, metavar="ПОРТ", help="порт на узле А")
    p.add_argument("--to-node", dest="to_node", required=required, metavar="УЗЕЛ", help="узел Б (куда)")
    p.add_argument("--to-port", dest="to_port", required=required, metavar="ПОРТ", help="порт на узле Б")
    p.add_argument("--type", dest="cable_type", required=required, metavar="ТИП",
                   help="тип кабеля: " + ", ".join(cable.CABLE_TYPES))
    p.add_argument("--length", dest="length_m", required=required, metavar="М", help="длина, метры")
    p.add_argument("--color", help="цвет кабеля")
    p.add_argument("--laid-on", dest="laid_on", metavar="ГГГГ-ММ-ДД", help="дата прокладки")
    p.add_argument("--status", help="статус: " + ", ".join(cable.STATUSES))
    p.add_argument("--tested-on", dest="tested_on", metavar="ГГГГ-ММ-ДД", help="дата проверки")
    p.add_argument("--notes", help="примечание")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    _add_global_opts(common, suppress=True)

    parser = argparse.ArgumentParser(
        prog="netadmin",
        description="Netadmin — программа для практических заданий 4–9 по сетям и СКС.\n"
                    "Без сторонних библиотек: Python 3.10+.",
        epilog="Примеры:\n"
               "  python netadmin.py demo\n"
               "  python netadmin.py monitor -f examples/hosts.txt --attempts 3\n"
               "  python netadmin.py snmp 192.168.1.1 --community public\n"
               "  python netadmin.py snmp --simulate\n"
               "  python netadmin.py map --cidr 192.168.1.0/24\n"
               "  python netadmin.py traffic 192.168.1.1 --interval 2 --count 5\n"
               "  python netadmin.py passport --interactive\n"
               "  python netadmin.py cable add --code C-021 --from-node SW-01 --from-port Gi0/16 "
               "--to-node АРМ-10 --to-port eth0 --type \"U/UTP cat5e\" --length 15 --status проложен\n"
               "  python netadmin.py cable export --format all\n"
               "  python netadmin.py menu\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_global_opts(parser, suppress=False)
    sub = parser.add_subparsers(dest="command", metavar="КОМАНДА")

    # --- 4. monitor ---------------------------------------------------------
    p = sub.add_parser("monitor", parents=[common],
                       help="задание 4: мониторинг хостов (ICMP/TCP/HTTP)",
                       description="Проверяет доступность хостов и считает доступность, потери, RTT, джиттер.")
    p.add_argument("-f", "--file", metavar="ФАЙЛ", help="файл со списком целей")
    p.add_argument("--host", action="append", metavar="ЦЕЛЬ",
                   help="цель строкой: «имя, адрес[, tcp|http[, порт]]»; можно повторять")
    p.add_argument("--attempts", type=int, default=3, metavar="N", help="число попыток (по умолчанию 3)")
    p.add_argument("--interval", type=float, default=1.0, metavar="С", help="интервал между попытками, с")
    p.add_argument("--workers", type=int, default=16, metavar="N", help="число потоков")
    p.add_argument("--watch", action="store_true", help="непрерывный мониторинг (Ctrl+C — остановить)")
    p.add_argument("--no-db", action="store_true", help="не писать историю в SQLite")

    # --- 5. snmp ------------------------------------------------------------
    p = sub.add_parser("snmp", parents=[common],
                       help="задание 5: метрики устройства по SNMP v2c",
                       description="Снимает системные метрики (SNMPv2-MIB) и таблицу интерфейсов (IF-MIB).")
    p.add_argument("host", nargs="?", metavar="ХОСТ",
                   help="адрес SNMP-агента (не нужен с флагом --simulate)")
    p.add_argument("--community", default="public", help="community-строка (по умолчанию public)")
    p.add_argument("--port", type=int, default=161, help="UDP-порт агента (по умолчанию 161)")
    p.add_argument("--timeout", type=float, default=1.5, metavar="С", help="таймаут запроса, с")
    p.add_argument("--walk", metavar="OID", help="дополнительно выполнить обход поддерева OID")
    p.add_argument("--simulate", action="store_true",
                   help="использовать встроенный имитатор SNMP-агента (демо без оборудования)")

    # --- 6. map -------------------------------------------------------------
    p = sub.add_parser("map", parents=[common],
                       help="задание 6: карта сети (обнаружение и визуализация)",
                       description="Ping-опрос подсети, ARP, сканирование портов, классификация устройств и SVG-карта.")
    p.add_argument("--cidr", metavar="СЕТЬ", help="диапазон, например 192.168.1.0/24 (по умолчанию — /24 локальной сети)")
    p.add_argument("--gateway", metavar="IP", help="IP шлюза (по умолчанию определяется автоматически)")
    p.add_argument("--community", metavar="СТРОКА", help="community для чтения sysName по SNMP (необязательно)")
    p.add_argument("--timeout-ms", type=int, default=500, metavar="МС", help="таймаут ping, мс")
    p.add_argument("--port-timeout", type=float, default=0.35, metavar="С", help="таймаут проверки TCP-порта, с")
    p.add_argument("--workers", type=int, default=64, metavar="N", help="число потоков ping")
    p.add_argument("--demo", action="store_true", help="демонстрационный набор устройств без сканирования")

    # --- 7. traffic ---------------------------------------------------------
    p = sub.add_parser("traffic", parents=[common],
                       help="задание 7: учёт трафика (SNMP-счётчики интерфейсов)",
                       description="Снимает счётчики октетов несколько раз и считает скорость и загрузку.")
    p.add_argument("host", nargs="?", metavar="ХОСТ", help="адрес SNMP-агента (не нужен с --simulate/--local)")
    p.add_argument("--community", default="public", help="community-строка (по умолчанию public)")
    p.add_argument("--port", type=int, default=161, help="UDP-порт агента")
    p.add_argument("--interval", type=float, default=2.0, metavar="С", help="интервал между замерами, с")
    p.add_argument("--count", type=int, default=5, metavar="N", help="число замеров (минимум 2)")
    p.add_argument("--local", action="store_true", help="считать трафик локальной машины (psutil или netstat -e)")
    p.add_argument("--simulate", action="store_true", help="использовать встроенный имитатор SNMP-агента")
    p.add_argument("--no-db", action="store_true", help="не писать историю в SQLite")

    # --- 8. passport --------------------------------------------------------
    p = sub.add_parser("passport", parents=[common],
                       help="задание 8: паспорт рабочего места (HTML + DOCX)",
                       description="Собирает сведения об АРМ автоматически и формирует паспорт рабочего места.")
    p.add_argument("--auto", action="store_true", help="без вопросов: только автосбор и переданные параметры")
    p.add_argument("--interactive", action="store_true", help="задать поля в диалоге (даже если stdin не терминал)")
    p.add_argument("--json", dest="profile", metavar="ФАЙЛ", help="взять ручные поля из сохранённого JSON-профиля")
    p.add_argument("--save-profile", metavar="ФАЙЛ", help="сохранить итоговый профиль в JSON")
    for opt, dest, metavar in [
        ("--org", "org", "НАЗВАНИЕ"), ("--workplace", "workplace", "НАЗВАНИЕ"),
        ("--inventory-no", "inventory_no", "НОМЕР"), ("--room", "room", "КАБИНЕТ"),
        ("--user", "user", "ФИО"), ("--responsible", "responsible", "ФИО, ДОЛЖНОСТЬ"),
        ("--pc-model", "pc_model", "МОДЕЛЬ"), ("--serial", "serial", "НОМЕР"),
        ("--monitor", "monitor", "МОДЕЛЬ"), ("--peripherals", "peripherals", "ТЕКСТ"),
        ("--date", "date", "ГГГГ-ММ-ДД"), ("--notes", "notes", "ТЕКСТ"),
    ]:
        p.add_argument(opt, dest=dest, metavar=metavar)
    p.set_defaults(passport_fields=[d for _, d, _ in [
        ("--org", "org", ""), ("--workplace", "workplace", ""),
        ("--inventory-no", "inventory_no", ""), ("--room", "room", ""),
        ("--user", "user", ""), ("--responsible", "responsible", ""),
        ("--pc-model", "pc_model", ""), ("--serial", "serial", ""),
        ("--monitor", "monitor", ""), ("--peripherals", "peripherals", ""),
        ("--date", "date", ""), ("--notes", "notes", ""),
    ]])

    # --- 9. cable -----------------------------------------------------------
    p = sub.add_parser("cable", parents=[common],
                       help="задание 9: кабельный журнал (SQLite, экспорт HTML/DOCX/CSV)",
                       description="Ведение кабельного журнала: добавление, изменение, удаление, фильтры, экспорт.")
    csub = p.add_subparsers(dest="cable_command", metavar="ДЕЙСТВИЕ")

    cp = csub.add_parser("list", parents=[common], help="показать записи журнала")
    cp.add_argument("--status", metavar="СТАТУС")
    cp.add_argument("--type", dest="cable_type", metavar="ТИП")
    cp.add_argument("--node", metavar="УЗЕЛ")
    cp.add_argument("--search", metavar="ТЕКСТ")

    cp = csub.add_parser("add", parents=[common], help="добавить кабель")
    _cable_field_args(cp, required=True)

    cp = csub.add_parser("edit", parents=[common], help="изменить кабель по id")
    cp.add_argument("id", type=int, metavar="ID")
    _cable_field_args(cp, required=False)

    cp = csub.add_parser("del", parents=[common], help="удалить кабель по id")
    cp.add_argument("id", type=int, metavar="ID")

    cp = csub.add_parser("stats", parents=[common], help="статистика журнала")

    cp = csub.add_parser("demo", parents=[common], help="заполнить журнал демонстрационными данными")

    cp = csub.add_parser("export", parents=[common], help="экспорт журнала")
    cp.add_argument("--format", choices=["html", "docx", "csv", "all"], default="html", help="формат (по умолчанию html)")
    cp.add_argument("-o", "--output", metavar="ФАЙЛ", help="файл результата (для одного формата)")
    cp.add_argument("--status", metavar="СТАТУС")
    cp.add_argument("--type", dest="cable_type", metavar="ТИП")
    cp.add_argument("--node", metavar="УЗЕЛ")
    cp.add_argument("--search", metavar="ТЕКСТ")

    # --- demo & menu --------------------------------------------------------
    p = sub.add_parser("demo", parents=[common],
                       help="выполнить все задания 4–9 на демо-данных и собрать отчёты")
    p.add_argument("--attempts", type=int, default=2, metavar="N", help="попыток мониторинга в демо (по умолчанию 2)")
    p.add_argument("--traffic-interval", type=float, default=1.0, metavar="С", help="интервал замеров трафика в демо")

    sub.add_parser("menu", parents=[common], help="интерактивное меню")
    return parser


# --------------------------------------------------------------------------
# Задание 4
# --------------------------------------------------------------------------


def _collect_targets(args) -> list[monitor.Target]:
    targets: list[monitor.Target] = []
    if getattr(args, "file", None):
        targets.extend(monitor.load_targets(args.file))
    for line in getattr(args, "host", None) or []:
        target = monitor.parse_target_line(line)
        if target:
            targets.append(target)
    if not targets:
        targets = monitor.default_targets()
    return targets


def cmd_monitor(args) -> int:
    targets = _collect_targets(args)
    if not targets:
        print(util.err("Не задано ни одной цели."))
        return 2
    if args.attempts < 1:
        print(util.err("Число попыток должно быть >= 1."))
        return 2
    conn = None if args.no_db else dbmod.connect(args.db)
    util.ensure_dir(args.out)
    summary, results = [], []
    interrupted = False
    try:
        if args.watch:
            try:
                while True:
                    print(f"\n{util.header('Раунд мониторинга')} {util.now_iso()}")
                    summary, results = monitor.run_monitor(
                        targets, attempts=args.attempts, interval=args.interval,
                        workers=args.workers, conn=conn, quiet=True)
                    monitor.print_summary(summary)
                    time.sleep(max(0.2, args.interval))
            except KeyboardInterrupt:
                interrupted = True
                print("\nМониторинг остановлен пользователем (Ctrl+C).")
        else:
            summary, results = monitor.run_monitor(
                targets, attempts=args.attempts, interval=args.interval,
                workers=args.workers, conn=conn)
    finally:
        if conn is not None:
            conn.close()

    if summary:
        monitor.print_summary(summary)
    html_path = os.path.join(args.out, "monitor_report.html")
    util.write_text(html_path, monitor.render_html(summary, results, args.attempts))
    csv_path = monitor.export_csv(summary, os.path.join(args.out, "monitor_summary.csv"))
    print()
    if interrupted:
        print(util.warn("Отчёт построен по последнему завершённому раунду."))
    print(util.ok(f"HTML-отчёт: {html_path}"))
    print(util.ok(f"CSV-сводка: {csv_path}"))
    if not args.no_db:
        print(util.ok(f"История записана в БД: {args.db}"))
    down = sum(1 for s in summary if s["status"] == "down")
    return 0 if down == 0 else 1


# --------------------------------------------------------------------------
# Задание 5
# --------------------------------------------------------------------------


def cmd_snmp(args) -> int:
    if not args.host and not args.simulate:
        print(util.err("Укажите адрес SNMP-агента (ХОСТ) или флаг --simulate."))
        return 2
    host = args.host or "127.0.0.1"
    port = args.port
    agent = None
    if args.simulate:
        agent = snmp.MockAgent()
        agent.start()
        host, port = "127.0.0.1", agent.port
        print(util.info(f"Запущен встроенный имитатор SNMP-агента: {host}:{port}, community '{args.community}'"))
    try:
        if args.walk:
            with snmp.SnmpClient(host, args.community, port, args.timeout) as client:
                varbinds = client.walk(args.walk)
            print(util.header(f"SNMP WALK {args.walk}: получено {len(varbinds)} значений"))
            rows = [[vb.oid, hex(vb.tag), vb.as_text()] for vb in varbinds]
            print(util.table(["OID", "Тип", "Значение"], rows,
                             aligns=["<", "<", "<"], max_width=56) if rows else "  Поддерево пусто.")
        data = snmp.gather(host, args.community, port, args.timeout)
    except snmp.SnmpError as exc:
        print(util.err(f"Ошибка SNMP: {exc}"))
        print("Проверьте: доступность хоста, UDP/161 (брандмауэр), включён ли SNMP-агент "
              "и правильность community. Для демонстрации: netadmin snmp --simulate")
        return 2
    finally:
        if agent is not None:
            agent.stop()

    snmp.print_metrics(data)
    util.ensure_dir(args.out)
    html_path = os.path.join(args.out, "snmp_report.html")
    util.write_text(html_path, snmp.render_html(data))
    json_path = os.path.join(args.out, "snmp_metrics.json")
    util.write_text(json_path, json.dumps(snmp.to_json(data), ensure_ascii=False, indent=2))
    print()
    print(util.ok(f"HTML-отчёт: {html_path}"))
    print(util.ok(f"JSON-метрики: {json_path}"))
    return 0


# --------------------------------------------------------------------------
# Задание 6
# --------------------------------------------------------------------------


def cmd_map(args) -> int:
    if args.demo:
        inv = netmap.demo_inventory()
        print(util.info("Используется демонстрационный набор устройств (--demo)."))
    else:
        cidr = args.cidr
        if not cidr:
            ip = util.local_ip()
            if ip.startswith("127."):
                print(util.err("Не удалось определить адрес локальной сети. Укажите --cidr или --demo."))
                return 2
            cidr = ".".join(ip.split(".")[:3]) + ".0/24"
        print(util.info(f"Сканирование {cidr}: ping-опрос, ARP, TCP-порты..."))
        try:
            inv = netmap.scan(cidr, gateway=args.gateway, community=args.community,
                              timeout_ms=args.timeout_ms, port_timeout=args.port_timeout,
                              workers=args.workers)
        except ValueError as exc:
            print(util.err(str(exc)))
            return 2
        if not inv["hosts"]:
            print(util.warn("Активных хостов не найдено. Проверьте диапазон, права и брандмауэр; "
                            "для демонстрации используйте --demo."))
        skipped = inv.get("skipped") or []
        if skipped:
            sample = ", ".join(skipped[:8]) + (" …" if len(skipped) > 8 else "")
            print(util.warn(
                f"Пропущено адресов: {len(skipped)} — пинг отвечает, но в ARP нет MAC, "
                f"значит ответ перехвачен VPN/акселератором или прокси ({sample}). "
                "Для точной карты отключите VPN/акселератор и повторите сканирование."
            ))
    netmap.print_inventory(inv)
    paths = netmap.save_artifacts(inv, args.out)
    print()
    print(util.ok(f"HTML-карта: {paths['html']}"))
    print(util.ok(f"SVG-схема: {paths['svg']}"))
    print(util.ok(f"Mermaid: {paths['mmd']}"))
    print(util.ok(f"Инвентаризация: {paths['json']}, {paths['csv']}"))
    return 0 if inv["hosts"] else 1


# --------------------------------------------------------------------------
# Задание 7
# --------------------------------------------------------------------------


def cmd_traffic(args) -> int:
    if args.interval < 0.5:
        print(util.err("Интервал должен быть не меньше 0.5 с."))
        return 2
    if not args.simulate and not args.local and not args.host:
        print(util.err("Укажите адрес SNMP-агента (ХОСТ) либо флаг --simulate или --local."))
        return 2
    conn = None if args.no_db else dbmod.connect(args.db)
    try:
        samples, meta = traffic.run_traffic(
            args.host, args.community, args.port, args.interval, args.count,
            conn=conn, simulate=args.simulate, local=args.local,
        )
    except (ValueError, RuntimeError) as exc:
        print(util.err(str(exc)))
        return 2
    except snmp.SnmpError as exc:
        print(util.err(f"Ошибка SNMP: {exc}"))
        print("Проверьте доступность агента и community. Для демонстрации: netadmin traffic --simulate")
        return 2
    finally:
        if conn is not None:
            conn.close()

    if not samples:
        print(util.err("Не удалось вычислить скорость: нет пригодных пар замеров."))
        return 2

    traffic.print_table(samples)
    util.ensure_dir(args.out)
    html_path = os.path.join(args.out, "traffic_report.html")
    util.write_text(html_path, traffic.render_html(samples, meta))
    csv_path = traffic.export_csv(samples, os.path.join(args.out, "traffic_samples.csv"))
    print()
    print(util.ok(f"HTML-отчёт: {html_path}"))
    print(util.ok(f"CSV-выборка: {csv_path}"))
    if not args.no_db:
        print(util.ok(f"История записана в БД: {args.db}"))
    return 0


# --------------------------------------------------------------------------
# Задание 8
# --------------------------------------------------------------------------


def cmd_passport(args) -> int:
    data = passport.auto_collect()
    if args.profile:
        try:
            profile = json.loads(util.read_text(args.profile))
        except (OSError, ValueError) as exc:
            print(util.err(f"Не удалось прочитать профиль {args.profile}: {exc}"))
            return 2
        if not isinstance(profile, dict):
            print(util.err("JSON-профиль должен быть объектом."))
            return 2
        data = passport.merge_profile(data, profile)
    for key in args.passport_fields:
        value = getattr(args, key, None)
        if value:
            data[key] = value

    interactive = args.interactive or (
        not args.auto and not args.profile and sys.stdin is not None and sys.stdin.isatty()
    )
    if interactive:
        data = passport.interactive_collect(data)

    if args.save_profile:
        util.write_text(args.save_profile, json.dumps(data, ensure_ascii=False, indent=2))
        print(util.ok(f"Профиль сохранён: {args.save_profile}"))

    passport.print_passport(data)
    paths = passport.save_artifacts(data, args.out)
    print()
    print(util.ok(f"HTML-паспорт: {paths['html']}"))
    print(util.ok(f"DOCX-паспорт: {paths['docx']}"))
    print(util.ok(f"JSON-профиль: {paths['json']}"))
    return 0


# --------------------------------------------------------------------------
# Задание 9
# --------------------------------------------------------------------------


CABLE_ARG_KEYS = ["code", "from_node", "from_port", "to_node", "to_port", "cable_type",
                  "length_m", "color", "laid_on", "status", "tested_on", "notes"]


def _cable_args_data(args, for_add: bool) -> dict:
    data = {}
    for key in CABLE_ARG_KEYS:
        value = getattr(args, key, None)
        if value is not None:
            data[key] = value
    if for_add:
        data.setdefault("status", "проложен")
        data.setdefault("laid_on", util.today())
        data.setdefault("color", "")
    return data


def cmd_cable(args) -> int:
    action = args.cable_command
    if not action:
        print("Укажите действие: list, add, edit, del, stats, demo, export. "
              "Подробнее: netadmin cable --help")
        return 2
    conn = dbmod.connect(args.db)
    try:
        if action == "list":
            cables = cable.list_cables(conn, status=args.status, cable_type=args.cable_type,
                                       node=args.node, search=args.search)
            cable.print_list(cables)
            total = sum(float(c["length_m"]) for c in cables)
            print(f"Записей: {len(cables)}, суммарная длина: {total:.1f} м")
            return 0
        if action == "add":
            data = _cable_args_data(args, for_add=True)
            try:
                new_id = cable.add_cable(conn, data)
            except ValueError as exc:
                print(util.err("Запись не добавлена:"))
                for line in str(exc).splitlines():
                    print("  - " + line)
                return 2
            print(util.ok(f"Кабель добавлен: id={new_id}, код {data.get('code')}"))
            cable.print_list([cable.get_cable(conn, new_id)])
            return 0
        if action == "edit":
            changes = _cable_args_data(args, for_add=False)
            if not changes:
                print(util.err("Не указано ни одного изменяемого поля."))
                return 2
            try:
                updated = cable.update_cable(conn, args.id, changes)
            except ValueError as exc:
                print(util.err("Изменения не сохранены:"))
                for line in str(exc).splitlines():
                    print("  - " + line)
                return 2
            print(util.ok(f"Кабель id={args.id} обновлён:"))
            cable.print_list([updated])
            return 0
        if action == "del":
            if cable.delete_cable(conn, args.id):
                print(util.ok(f"Кабель id={args.id} удалён."))
                return 0
            print(util.err(f"Кабель id={args.id} не найден."))
            return 2
        if action == "stats":
            cable.print_stats(cable.stats(cable.list_cables(conn)))
            return 0
        if action == "demo":
            added = cable.seed_demo(conn)
            print(util.ok(f"Добавлено демонстрационных записей: {added} "
                          f"(всего в журнале: {len(cable.list_cables(conn))})."))
            cable.print_stats(cable.stats(cable.list_cables(conn)))
            return 0
        if action == "export":
            cables = cable.list_cables(conn, status=args.status, cable_type=args.cable_type,
                                       node=args.node, search=args.search)
            if not cables:
                print(util.err("Журнал пуст (или фильтр ничего не выбрал) — экспортировать нечего."))
                return 2
            fmt = args.format
            if fmt == "all":
                paths = cable.save_artifacts(cables, args.out)
                for key, path in paths.items():
                    print(util.ok(f"{key.upper()}: {path}"))
            elif fmt == "html":
                path = args.output or os.path.join(args.out, "cable_journal.html")
                print(util.ok(f"HTML: {cable.export_html(cables, path)}"))
            elif fmt == "csv":
                path = args.output or os.path.join(args.out, "cable_journal.csv")
                print(util.ok(f"CSV: {cable.export_csv(cables, path)}"))
            elif fmt == "docx":
                path = args.output or os.path.join(args.out, "cable_journal.docx")
                util.ensure_dir(os.path.dirname(os.path.abspath(path)))
                print(util.ok(f"DOCX: {cable.render_docx(cables, path)}"))
            return 0
        print(util.err(f"Неизвестное действие: {action}"))
        return 2
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Демонстрация (все задания)
# --------------------------------------------------------------------------


def _write_dashboard(out_dir: str, items: list[dict]) -> str:
    cards = []
    rows = []
    for item in items:
        links = " · ".join(
            f'<a href="{report.esc(os.path.basename(p))}">{report.esc(os.path.basename(p))}</a>'
            for p in item["files"] if os.path.exists(p)
        )
        cards.append((item["title"], links, item["desc"]))
        rows.append([report.esc(item["title"]), report.esc(item["desc"]), links])
    body = "\n".join([
        report.cards(cards),
        "<section><h2>Все материалы</h2>",
        report.table(["Задание", "Что сформировано", "Файлы (открываются в браузере / Word)"], rows),
        "</section>",
        "<section><h2>Как повторить</h2>",
        report.note(
            "Полная демонстрация: <span class='mono'>python netadmin.py demo</span>. "
            "На реальных данных: <span class='mono'>monitor -f examples/hosts.txt</span>, "
            "<span class='mono'>snmp 192.168.1.1</span>, "
            "<span class='mono'>map --cidr 192.168.1.0/24</span>, "
            "<span class='mono'>traffic 192.168.1.1</span>, "
            "<span class='mono'>passport --interactive</span>, "
            "<span class='mono'>cable list</span>. "
            "Интерактивное меню: <span class='mono'>python netadmin.py menu</span>."
        ),
        "</section>",
    ])
    path = os.path.join(out_dir, "index.html")
    util.write_text(path, report.page(
        "Netadmin — практические задания 4–9",
        body,
        subtitle="Мониторинг хостов · SNMP-метрики · карта сети · учёт трафика · паспорт АРМ · кабельный журнал",
        meta=f"Сформировано: {util.now_iso()} · демонстрационный прогон",
    ))
    return path


def cmd_demo(args) -> int:
    out = args.out
    util.ensure_dir(out)
    conn = dbmod.connect(args.db)
    items: list[dict] = []
    print(util.header("=== ДЕМОНСТРАЦИЯ ЗАДАНИЙ 4–9 (netadmin demo) ==="))

    # 4. Мониторинг -----------------------------------------------------------
    print("\n" + util.header("--- Задание 4. Мониторинг хостов ---"))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    open_port = srv.getsockname()[1]
    stop = threading.Event()

    def _accept_loop():
        srv.settimeout(0.3)
        while not stop.is_set():
            try:
                client, _ = srv.accept()
                client.close()
            except socket.timeout:
                continue
            except OSError:
                break

    acceptor = threading.Thread(target=_accept_loop, daemon=True)
    acceptor.start()
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock.bind(("127.0.0.1", 0))
    closed_port = probe_sock.getsockname()[1]
    probe_sock.close()
    try:
        targets = [
            monitor.Target("localhost", "127.0.0.1", "icmp"),
            monitor.Target("local-tcp", "127.0.0.1", "tcp", port=open_port),
            monitor.Target("closed-port", "127.0.0.1", "tcp", port=closed_port),
        ]
        gw = util.default_gateway()
        if gw:
            targets.append(monitor.Target("gateway", gw, "icmp"))
        summary, results = monitor.run_monitor(
            targets, attempts=max(1, args.attempts), interval=0.3, conn=conn, quiet=True,
        )
    finally:
        stop.set()
        srv.close()
        acceptor.join(timeout=1.0)
        probe_sock.close()
    monitor.print_summary(summary)
    m_html = os.path.join(out, "monitor_report.html")
    util.write_text(m_html, monitor.render_html(summary, results, max(1, args.attempts)))
    m_csv = monitor.export_csv(summary, os.path.join(out, "monitor_summary.csv"))
    print(util.ok(f"HTML-отчёт: {m_html}"))
    items.append({
        "title": "4. Мониторинг локальной сети",
        "desc": "Доступность хостов (ICMP/TCP), потери, RTT, джиттер; история в SQLite.",
        "files": [m_html, m_csv],
    })

    # 5. SNMP -----------------------------------------------------------------
    print("\n" + util.header("--- Задание 5. Метрики SNMP ---"))
    agent = snmp.MockAgent()
    agent.start()
    try:
        data = snmp.gather("127.0.0.1", "public", agent.port)
    finally:
        agent.stop()
    snmp.print_metrics(data)
    s_html = os.path.join(out, "snmp_report.html")
    util.write_text(s_html, snmp.render_html(data))
    s_json = os.path.join(out, "snmp_metrics.json")
    util.write_text(s_json, json.dumps(snmp.to_json(data), ensure_ascii=False, indent=2))
    print(util.ok(f"HTML-отчёт: {s_html}"))
    items.append({
        "title": "5. Определение метрик с помощью SNMP",
        "desc": "SNMPv2-MIB (sysDescr, sysName, sysUpTime...) и IF-MIB (интерфейсы, счётчики, ошибки).",
        "files": [s_html, s_json],
    })

    # 6. Карта сети -----------------------------------------------------------
    print("\n" + util.header("--- Задание 6. Карта сети ---"))
    inv = netmap.demo_inventory()
    netmap.print_inventory(inv)
    mpaths = netmap.save_artifacts(inv, out)
    print(util.ok(f"HTML-карта: {mpaths['html']}"))
    items.append({
        "title": "6. Составление карты сети",
        "desc": "Инвентаризация устройств (IP, MAC, OUI, порты, роли) и SVG-схема сети.",
        "files": [mpaths["html"], mpaths["svg"], mpaths["mmd"], mpaths["json"], mpaths["csv"]],
    })

    # 7. Трафик ---------------------------------------------------------------
    print("\n" + util.header("--- Задание 7. Учёт трафика ---"))
    interval = max(0.5, args.traffic_interval)
    samples, meta = traffic.run_traffic(
        None, "public", 161, interval=interval, count=4, conn=conn, simulate=True,
    )
    traffic.print_table(samples)
    t_html = os.path.join(out, "traffic_report.html")
    util.write_text(t_html, traffic.render_html(samples, meta))
    t_csv = traffic.export_csv(samples, os.path.join(out, "traffic_samples.csv"))
    print(util.ok(f"HTML-отчёт: {t_html}"))
    items.append({
        "title": "7. Учёт трафика сети",
        "desc": "Счётчики ifHCInOctets/ifHCOutOctets, скорость (бит/с), загрузка интерфейсов, графики.",
        "files": [t_html, t_csv],
    })

    # 8. Паспорт --------------------------------------------------------------
    print("\n" + util.header("--- Задание 8. Паспорт рабочего места ---"))
    pdata = passport.auto_collect()
    demo_manual = {
        "org": "ООО «Учебный центр»",
        "workplace": "АРМ-01, бухгалтерия",
        "inventory_no": "INV-2026-014",
        "room": "каб. 101",
        "user": "Иванов И. И.",
        "responsible": "Петров П. П., инженер по КС",
        "monitor": "Dell P2422H, S/N CN0DEMO123",
        "peripherals": "Клавиатура Logitech K120, мышь Logitech M90, МФУ HP LaserJet M428fdn, ИБП Ippon 650",
        "notes": "Паспорт составлен в демонстрационном режиме; аппаратные данные сняты с текущего компьютера.",
    }
    pdata.update(demo_manual)
    passport.print_passport(pdata)
    ppaths = passport.save_artifacts(pdata, out)
    for key in ("html", "docx"):
        print(util.ok(f"{key.upper()}: {ppaths[key]}"))
    items.append({
        "title": "8. Паспорт рабочего места",
        "desc": "Общие сведения, аппаратная конфигурация, ПО, сетевые параметры, подписи (HTML + DOCX).",
        "files": [ppaths["html"], ppaths["docx"], ppaths["json"]],
    })

    # 9. Кабельный журнал -----------------------------------------------------
    print("\n" + util.header("--- Задание 9. Кабельный журнал ---"))
    added = cable.seed_demo(conn)
    cables = cable.list_cables(conn)
    print(util.info(f"Добавлено демонстрационных записей: {added} (всего: {len(cables)})."))
    cable.print_list(cables[:8])
    print("  ... полный список — в отчёте.")
    cpaths = cable.save_artifacts(cables, out)
    for key, path in cpaths.items():
        print(util.ok(f"{key.upper()}: {path}"))
    items.append({
        "title": "9. Кабельный журнал",
        "desc": "Узел/порт с двух сторон, тип, длина, цвет, статусы; экспорт HTML, DOCX, CSV.",
        "files": [cpaths["html"], cpaths["docx"], cpaths["csv"]],
    })

    conn.close()
    dash = _write_dashboard(out, items)
    print("\n" + util.header("=== ГОТОВО ==="))
    print(util.ok(f"Сводная страница: {dash}"))
    print("Откройте её в браузере — оттуда доступны все отчёты.")
    return 0


# --------------------------------------------------------------------------
# Интерактивное меню
# --------------------------------------------------------------------------


def _menu_ask(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        value = input(f"{label}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return value or default


def _global_prefix(args) -> list[str]:
    prefix = ["--out", args.out, "--db", args.db]
    if getattr(args, "no_color", False):
        prefix.append("--no-color")
    return prefix


def _menu_monitor(args) -> None:
    file_ = _menu_ask("Файл хостов (Enter — встроенный набор)")
    attempts = _menu_ask("Попыток проверки", "3")
    interval = _menu_ask("Интервал между попытками, с", "1")
    argv = _global_prefix(args) + ["monitor", "--attempts", attempts, "--interval", interval]
    if file_:
        argv += ["--file", file_]
    run(argv)


def _menu_snmp(args) -> None:
    host = _menu_ask("Адрес SNMP-агента (Enter — встроенный имитатор)")
    argv = _global_prefix(args) + ["snmp"]
    if host:
        community = _menu_ask("Community", "public")
        argv += [host, "--community", community]
    else:
        argv += ["--simulate"]
    run(argv)


def _menu_map(args) -> None:
    cidr = _menu_ask("Подсеть CIDR (Enter — демонстрационный набор)")
    argv = _global_prefix(args) + ["map"]
    argv += ["--cidr", cidr] if cidr else ["--demo"]
    run(argv)


def _menu_traffic(args) -> None:
    host = _menu_ask("Адрес SNMP-агента (Enter — встроенный имитатор)")
    interval = _menu_ask("Интервал, с", "1")
    count = _menu_ask("Число замеров", "4")
    argv = _global_prefix(args) + ["traffic", "--interval", interval, "--count", count]
    argv += ["--simulate"] if not host else ["--community", "public", host]
    run(argv)


def _menu_cable(args) -> None:
    print("  1) список   2) добавить   3) удалить   4) статистика   "
          "5) демо-данные   6) экспорт (HTML/DOCX/CSV)   7) смена статуса")
    choice = _menu_ask("Действие", "1")
    prefix = _global_prefix(args) + ["cable"]
    if choice == "1":
        run(prefix + ["list"])
    elif choice == "2":
        argv = prefix + ["add"]
        for flag, label in [
            ("--code", "Код кабеля"), ("--from-node", "Откуда (узел)"), ("--from-port", "Порт А"),
            ("--to-node", "Куда (узел)"), ("--to-port", "Порт Б"),
        ]:
            argv += [flag, _menu_ask(label)]
        print("  Типы: " + ", ".join(cable.CABLE_TYPES))
        argv += ["--type", _menu_ask("Тип кабеля", "U/UTP cat5e")]
        argv += ["--length", _menu_ask("Длина, м", "10")]
        color = _menu_ask("Цвет", "серый")
        argv += ["--color", color]
        notes = _menu_ask("Примечание")
        if notes:
            argv += ["--notes", notes]
        run(argv)
    elif choice == "3":
        run(prefix + ["del", _menu_ask("ID записи для удаления")])
    elif choice == "4":
        run(prefix + ["stats"])
    elif choice == "5":
        run(prefix + ["demo"])
    elif choice == "6":
        fmt = _menu_ask("Формат: html / docx / csv / all", "all")
        run(prefix + ["export", "--format", fmt])
    elif choice == "7":
        cable_id = _menu_ask("ID записи")
        print("  Статусы: " + ", ".join(cable.STATUSES))
        status = _menu_ask("Новый статус", "проложен")
        run(prefix + ["edit", cable_id, "--status", status])
    else:
        print("Неизвестный пункт.")


def cmd_menu(args) -> int:
    while True:
        print()
        print(util.header("=" * 64))
        print(util.header("  NETADMIN — практические задания 4–9"))
        print(util.header("=" * 64))
        print(f"  {util.info('4')}  Мониторинг локальной сети (доступность хостов)")
        print(f"  {util.info('5')}  Определение метрик с помощью SNMP")
        print(f"  {util.info('6')}  Составление карты сети")
        print(f"  {util.info('7')}  Учёт трафика сети")
        print(f"  {util.info('8')}  Составление паспорта рабочего места")
        print(f"  {util.info('9')}  Составление кабельного журнала")
        print(f"  {util.info('D')}  Демонстрация всех заданий (демо-данные)")
        print(f"  {util.info('0')}  Выход")
        print(f"  Отчёты: {args.out} · БД: {args.db}")
        try:
            choice = input("\nВыбор: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in ("0", "q", "exit", "выход", "в"):
            return 0
        try:
            if choice in ("4",):
                _menu_monitor(args)
            elif choice in ("5",):
                _menu_snmp(args)
            elif choice in ("6",):
                _menu_map(args)
            elif choice in ("7",):
                _menu_traffic(args)
            elif choice in ("8",):
                run(_global_prefix(args) + ["passport", "--interactive"])
            elif choice in ("9",):
                _menu_cable(args)
            elif choice in ("d", "д", "demo"):
                run(_global_prefix(args) + ["demo"])
            else:
                print("Неизвестный пункт меню.")
        except KeyboardInterrupt:
            print("\nОперация прервана.")
        except Exception as exc:  # noqa: BLE001 - меню не должно падать
            print(util.err(f"Ошибка: {exc}"))


# --------------------------------------------------------------------------
# Точка входа
# --------------------------------------------------------------------------

_HANDLERS = {
    "monitor": cmd_monitor,
    "snmp": cmd_snmp,
    "map": cmd_map,
    "traffic": cmd_traffic,
    "passport": cmd_passport,
    "cable": cmd_cable,
    "demo": cmd_demo,
    "menu": cmd_menu,
}


def run(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "no_color", False):
        util._COLOR_ENABLED = False
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    handler = _HANDLERS.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    return handler(args)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            if sys.stdout is not None and not stream.isatty():
                # При перенаправлении вывода используем UTF-8 (как и в консоли),
                # иначе Windows подставит кодовую страницу cp1251/cp866.
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    return run(argv)
