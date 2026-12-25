"""Автотесты netadmin (только стандартная библиотека: unittest).

Запуск:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netadmin import (  # noqa: E402
    cable, db as dbmod, docx as docxmod, monitor, netmap, passport,
    report, snmp, traffic, util,
)

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class TcpListener:
    """Локальный TCP-сервер: принимает и сразу закрывает соединения."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=1.0)

    def close(self):
        self.__exit__()


def closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_cli(*args, cwd=None, timeout=60):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    return subprocess.run(
        [sys.executable, str(ROOT / "netadmin.py"), "--no-color", *args],
        cwd=str(cwd or ROOT), env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
    )


class TestUtil(unittest.TestCase):
    def test_human_formats(self):
        self.assertEqual(util.human_bytes(512), "512 Б")
        self.assertIn("КБ", util.human_bytes(2048))
        self.assertEqual(util.human_bps(46_000_000), "46.00 Мбит/с")
        self.assertEqual(util.human_bps(1500), "1.50 Кбит/с")
        self.assertEqual(util.fmt_uptime_ticks(123456), "20 мин 34 с")
        self.assertEqual(util.human_duration(90061), "1 д 1 ч 1 мин")

    def test_table_rendering(self):
        text = util.table(["A", "B"], [["x", "1"], ["длинное", "22"]], aligns=["<", ">"])
        lines = text.splitlines()
        self.assertEqual(len(lines), 6)
        self.assertTrue(all(len(line) == len(lines[0]) for line in lines))

    def test_parse_target_lines(self):
        t = monitor.parse_target_line("router, 192.168.1.1")
        self.assertEqual((t.name, t.address, t.kind), ("router", "192.168.1.1", "icmp"))
        t = monitor.parse_target_line("web, 192.168.1.20, tcp, 443")
        self.assertEqual((t.name, t.kind, t.port), ("web", "tcp", 443))
        t = monitor.parse_target_line("site, https://example.com")
        self.assertEqual((t.kind, t.url), ("http", "https://example.com"))
        t = monitor.parse_target_line("api, 10.0.0.5:8080")
        self.assertEqual((t.kind, t.port, t.address), ("tcp", 8080, "10.0.0.5"))
        t = monitor.parse_target_line("192.168.1.50 # комментарий")
        self.assertEqual((t.name, t.kind), ("192.168.1.50", "icmp"))
        self.assertIsNone(monitor.parse_target_line("# только комментарий"))
        self.assertIsNone(monitor.parse_target_line("   "))

    def test_default_gateway_shape(self):
        gw = util.default_gateway()
        self.assertTrue(gw is None or util.re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", gw))

    def test_gateway_from_route_table_prefers_lowest_metric(self):
        table = (
            "===========================================================================\n"
            "IPv4 Route Table\n"
            "===========================================================================\n"
            "Active Routes:\n"
            "Network Destination        Netmask          Gateway       Interface  Metric\n"
            "          0.0.0.0          0.0.0.0         26.0.0.1   26.159.169.100   9257\n"
            "          0.0.0.0          0.0.0.0      192.168.1.1      192.168.1.6     35\n"
            "          0.0.0.0          0.0.0.0         26.0.0.1                       9256\n"
            "        192.168.1.0    255.255.255.0         On-link       192.168.1.6    291\n"
        )
        self.assertEqual(util._gateway_from_route_table(table), "192.168.1.1")
        self.assertEqual(util._best_default_route(table), ("192.168.1.1", "192.168.1.6", 35))
        self.assertIsNone(util._gateway_from_route_table(""))
        self.assertIsNone(util._best_default_route("  0.0.0.0  0.0.0.0  0.0.0.0  10.0.0.2  1\n"))


class TestReport(unittest.TestCase):
    def test_page_and_cards(self):
        html = report.page("T", report.cards([("a", "1", "h")]) + report.table(["x"], [[report.esc("<b>")]]))
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("&lt;b&gt;", html)
        self.assertIn('class="cards"', html)

    def test_sparkline(self):
        svg = report.sparkline([1, 5, 3, 8])
        self.assertIn("<svg", svg)
        self.assertIn("<polyline", svg)
        self.assertIn("Недостаточно", report.sparkline([1]))


class TestSnmpCodec(unittest.TestCase):
    def test_oid_roundtrip(self):
        for oid in ("1.3.6.1.2.1.1.5.0", "1.3.6.1.4.1.2021.10.1.3.1", "1.3.6.1.2.1.31.1.1.1.6.12",
                    "2.999.1234567.0"):
            data = snmp._enc_oid(oid)
            tag, value, end = snmp._dec_tlv(data, 0)
            self.assertEqual(tag, snmp.T_OID)
            self.assertEqual(end, len(data))
            self.assertEqual(snmp._dec_oid(value), oid)

    def test_integer_encoding_positive_high_bit(self):
        for value in (0, 1, 127, 128, 255, 65535, 2 ** 31 - 1, 2 ** 32 - 1):
            data = snmp._enc_int(value)
            tag, raw, _ = snmp._dec_tlv(data, 0)
            self.assertEqual(tag, snmp.T_INTEGER)
            self.assertEqual(snmp._dec_int(raw), value)

    def test_request_roundtrip(self):
        payload = snmp.build_request("public", ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0"], 4242)
        msg = snmp.parse_message(payload)
        self.assertEqual(msg["community"], "public")
        self.assertEqual(msg["pdu"], snmp.GET_REQUEST)
        self.assertEqual(msg["request_id"], 4242)
        self.assertEqual([vb.oid for vb in msg["varbinds"]],
                         ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0"])

    def test_error_status_codes_decoded(self):
        raw = snmp.build_response("public", 7, [
            ("1.3.6.1.2.1.1.1.0", snmp.T_OCTET, "test"),
            ("1.3.6.1.2.1.1.9.0", snmp.T_NOSUCHOBJECT, None),
            ("1.3.6.1.2.1.1.3.0", snmp.T_TIMETICKS, 12345),
            ("1.3.6.1.2.1.1.4.0", snmp.T_IPADDRESS, "10.0.0.1"),
            ("1.3.6.1.2.1.31.1.1.1.6.1", snmp.T_COUNTER64, 2 ** 40),
        ])
        msg = snmp.parse_message(raw)
        self.assertEqual(msg["pdu"], snmp.GET_RESPONSE)
        self.assertEqual(msg["varbinds"][0].as_text(), "test")
        self.assertTrue(msg["varbinds"][1].is_exception)
        self.assertEqual(msg["varbinds"][2].value, 12345)
        self.assertEqual(msg["varbinds"][3].as_text(), "10.0.0.1")
        self.assertEqual(msg["varbinds"][4].value, 2 ** 40)


class TestSnmpAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agent = snmp.MockAgent()
        cls.agent.start()

    @classmethod
    def tearDownClass(cls):
        cls.agent.stop()

    def client(self, **kw):
        return snmp.SnmpClient("127.0.0.1", "public", self.agent.port, timeout=2.0, **kw)

    def test_get_scalars(self):
        with self.client() as c:
            vbs = c.get(snmp.SYS_OIDS["sysDescr"], snmp.SYS_OIDS["sysName"], snmp.SYS_OIDS["sysUpTime"])
        self.assertEqual(vbs[0].tag, snmp.T_OCTET)
        self.assertIn("NetAdmin Demo Switch", vbs[0].as_text())
        self.assertEqual(vbs[1].as_text(), "sw-demo-01")
        self.assertEqual(vbs[2].tag, snmp.T_TIMETICKS)

    def test_missing_oid_returns_exception(self):
        with self.client() as c:
            vb = c.get_one("1.3.6.1.2.1.999.1.0")
        self.assertTrue(vb.is_exception)
        self.assertEqual(vb.as_text(), "noSuchObject")

    def test_walk_interfaces(self):
        with self.client() as c:
            descr = c.walk(snmp.IF_COLUMNS["descr"])
        self.assertEqual(len(descr), 4)
        self.assertEqual(descr[0].as_text(), "GigabitEthernet0/1")
        self.assertEqual(descr[2].as_text(), "FastEthernet0/3")

    def test_collect_system_and_interfaces(self):
        system = snmp.collect_system("127.0.0.1", "public", self.agent.port, 2.0)
        self.assertEqual(system["sysName"].as_text(), "sw-demo-01")
        self.assertEqual(system["ifNumber"].value, 4)
        interfaces = snmp.collect_interfaces("127.0.0.1", "public", self.agent.port, 2.0)
        self.assertEqual(len(interfaces), 4)
        self.assertEqual([i["ifindex"] for i in interfaces], [1, 2, 3, 4])
        self.assertEqual(interfaces[0]["name"], "GigabitEthernet0/1")
        self.assertEqual(interfaces[0]["speed_mbps"], 1000)
        self.assertEqual(interfaces[2]["speed_mbps"], 100)
        self.assertEqual(interfaces[0]["mac"], "00:1a:2b:00:00:01")
        self.assertEqual(interfaces[0]["oper"], "up")
        self.assertEqual(interfaces[1]["in_errors"], 2)
        self.assertEqual(interfaces[0]["alias"], "Uplink to ISP")

    def test_wrong_community_times_out(self):
        c = snmp.SnmpClient("127.0.0.1", "private", self.agent.port, timeout=0.3, retries=0)
        try:
            with self.assertRaises(snmp.SnmpError):
                c.get_one(snmp.SYS_OIDS["sysName"])
        finally:
            c.close()

    def test_render_html(self):
        data = snmp.gather("127.0.0.1", "public", self.agent.port, 2.0)
        html = snmp.render_html(data)
        for needle in ("SNMP-метрики устройства", "sw-demo-01", "GigabitEthernet0/1",
                       "1.3.6.1.2.1.1.5.0", "IF-MIB"):
            self.assertIn(needle, html)
        payload = snmp.to_json(data)
        json.dumps(payload, ensure_ascii=False)
        self.assertEqual(payload["system"]["sysName"]["value"], "sw-demo-01")


class TestMonitor(unittest.TestCase):
    def test_tcp_and_http_probe(self):
        with TcpListener() as srv:
            target = monitor.Target("local-tcp", "127.0.0.1", "tcp", port=srv.port)
            result = monitor.probe(target)
            self.assertTrue(result["ok"])
            self.assertIsNotNone(result["rtt_ms"])
            self.assertEqual(result["kind"], "TCP/%d" % srv.port)
        closed = closed_port()
        result = monitor.probe(monitor.Target("closed", "127.0.0.1", "tcp", port=closed))
        self.assertFalse(result["ok"])
        self.assertIsNone(result["rtt_ms"])

    def test_run_monitor_summary(self):
        closed = closed_port()
        with TcpListener() as srv:
            targets = [
                monitor.Target("up", "127.0.0.1", "tcp", port=srv.port),
                monitor.Target("down", "127.0.0.1", "tcp", port=closed),
            ]
            with tempfile.TemporaryDirectory() as tmp:
                conn = dbmod.connect(os.path.join(tmp, "t.db"))
                summary, results = monitor.run_monitor(
                    targets, attempts=3, interval=0.05, conn=conn, quiet=True)
                history = dbmod.monitor_history(conn)
                conn.close()
        self.assertEqual(len(results), 6)
        self.assertEqual(len(history), 6)
        up, down = summary
        self.assertEqual((up["status"], up["availability"], up["ok"]), ("up", 100.0, 3))
        self.assertEqual((down["status"], down["availability"], down["loss"]), ("down", 0.0, 100.0))
        self.assertIsNotNone(up["rtt_avg"])
        html = monitor.render_html(summary, results, 3)
        self.assertIn("Мониторинг хостов локальной сети", html)
        self.assertIn("Матрица проверок", html)
        self.assertIn("Попытка 3", html)
        with tempfile.TemporaryDirectory() as tmp:
            path = monitor.export_csv(summary, os.path.join(tmp, "m.csv"))
            text = Path(path).read_text(encoding="utf-8-sig")
        self.assertIn("up", text)
        self.assertIn("Доступность", text)

    def test_partial_loss_status(self):
        targets = [monitor.Target("flap", "10.0.0.1", "tcp", port=80)]
        results = [
            {"target": "flap", "ok": True, "rtt_ms": 10.0, "detail": "ok"},
            {"target": "flap", "ok": False, "rtt_ms": None, "detail": "fail"},
            {"target": "flap", "ok": True, "rtt_ms": 14.0, "detail": "ok"},
        ]
        summary = monitor.summarize(targets, results, 3)
        s = summary[0]
        self.assertEqual(s["status"], "degraded")
        self.assertAlmostEqual(s["availability"], 66.6667, places=2)
        self.assertAlmostEqual(s["rtt_avg"], 12.0)
        self.assertAlmostEqual(s["jitter"], 4.0)
        self.assertAlmostEqual(s["loss"], 33.3333, places=2)

    def test_load_targets_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("# comment\nrouter, 192.168.1.1\nweb, http://example.com, http\n")
            name = f.name
        try:
            targets = monitor.load_targets(name)
        finally:
            os.unlink(name)
        self.assertEqual([t.name for t in targets], ["router", "web"])
        self.assertEqual(targets[1].kind, "http")


class TestNetMap(unittest.TestCase):
    def test_vendor_and_classify(self):
        self.assertEqual(netmap.vendor_of("00:0C:42:AA:BB:CC"), "MikroTik")
        self.assertEqual(netmap.vendor_of("00:0c:42:aa:bb:cc"), "MikroTik")
        self.assertEqual(netmap.vendor_of(""), "")
        self.assertEqual(netmap.vendor_of("AA:BB:CC:DD:EE:FF"), "")
        self.assertEqual(netmap.classify("192.168.1.1", [80], "MikroTik", True), "router")
        self.assertEqual(netmap.classify("192.168.1.20", [9100, 80], "HP", False), "printer")
        self.assertEqual(netmap.classify("192.168.1.30", [135, 139, 445, 3389], "Intel", False), "workstation")
        self.assertEqual(netmap.classify("192.168.1.10", [22, 80, 443, 3306], "VMware", False), "server")
        self.assertEqual(netmap.classify("192.168.1.2", [22, 80], "TP-Link", False), "switch")
        self.assertEqual(netmap.classify("192.168.1.40", [], "", False), "other")

    def test_demo_artifacts(self):
        inv = netmap.demo_inventory()
        self.assertEqual(len(inv["hosts"]), 11)
        self.assertEqual(inv["gateway"], "192.168.1.1")
        svg = netmap.build_svg(inv)
        self.assertIn("<svg", svg)
        self.assertIn("gw-mikrotik", svg)
        self.assertIn("pc-buh-01", svg)
        self.assertIn("Маршрутизатор", netmap.render_html(inv))
        mmd = netmap.build_mermaid(inv)
        self.assertTrue(mmd.startswith("graph TD"))
        self.assertIn("INET --> GW", mmd)
        with tempfile.TemporaryDirectory() as tmp:
            paths = netmap.save_artifacts(inv, tmp)
            for key, path in paths.items():
                self.assertTrue(os.path.exists(path), key)
            data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(len(data["hosts"]), 11)
            ET.fromstring(Path(paths["svg"]).read_text(encoding="utf-8"))

    def test_scan_small_loopback_subnet(self):
        # 127.0.0.1 должен ответить на ping; диагностируем мягко (в некоторых средах ICMP закрыт)
        inv = netmap.scan("127.0.0.1/32", gateway="127.0.0.1", timeout_ms=800,
                          port_timeout=0.1)
        self.assertEqual(inv["source"], "scan")
        self.assertIsInstance(inv["hosts"], list)
        if inv["hosts"]:
            self.assertEqual(inv["hosts"][0]["role"], "router")

    def test_scan_rejects_huge_network(self):
        with self.assertRaises(ValueError):
            netmap.scan("10.0.0.0/8")


class TestTraffic(unittest.TestCase):
    def test_rates_and_aggregate(self):
        prev = [{"ifindex": 1, "name": "Gi0/1", "speed_mbps": 100, "in_octets": 1000,
                 "out_octets": 2000, "oper": "up"}]
        cur = [{"ifindex": 1, "name": "Gi0/1", "alias": "uplink", "speed_mbps": 100,
                "in_octets": 1000 + 12_500_000, "out_octets": 2000 + 2_500_000, "oper": "up",
                "in_errors": 0, "out_errors": 0}]
        rows = traffic._rates(prev, cur, dt=1.0, host="sw")
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertAlmostEqual(r["in_bps"], 100_000_000)   # 12.5 МБ/с = 100 Мбит/с
        self.assertAlmostEqual(r["out_bps"], 20_000_000)
        self.assertAlmostEqual(r["util_pct"], 100.0)
        agg = traffic.aggregate(rows)
        self.assertEqual(agg[0]["name"], "Gi0/1")
        self.assertAlmostEqual(agg[0]["avg_in"], 100_000_000)
        self.assertAlmostEqual(agg[0]["max_util"], 100.0)

    def test_counter_wrap_is_skipped(self):
        prev = [{"ifindex": 1, "name": "Gi0/1", "speed_mbps": 100, "in_octets": 4000000000,
                 "out_octets": 100}]
        cur = [{"ifindex": 1, "name": "Gi0/1", "speed_mbps": 100, "in_octets": 1000,
                "out_octets": 200}]
        self.assertEqual(traffic._rates(prev, cur, 1.0, "sw"), [])

    def test_simulation_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = dbmod.connect(os.path.join(tmp, "t.db"))
            samples, meta = traffic.run_traffic(
                None, interval=0.6, count=3, conn=conn, simulate=True, quiet=True)
            history = dbmod.traffic_history(conn)
            conn.close()
        self.assertEqual(meta["mode"], "simulate")
        self.assertGreaterEqual(len(samples), 8)  # 4 интерфейса × 2 интервала
        self.assertEqual(len(history), len(samples))
        last_ts = samples[-1]["ts"]
        last = [s for s in samples if s["ts"] == last_ts]
        total_in = sum(s["in_bps"] for s in last)
        # имитатор: 46 + 8.4 + 1.8 + 27.5 = 83.7 Мбит/с (допуск на джиттер и округление)
        self.assertGreater(total_in, 70_000_000)
        self.assertLess(total_in, 95_000_000)
        self.assertTrue(all(s["in_bps"] > 0 for s in samples))
        html = traffic.render_html(samples, meta)
        self.assertIn("Учёт трафика сети", html)
        self.assertIn("GigabitEthernet0/1", html)
        self.assertIn("Динамика суммарного трафика", html)
        with tempfile.TemporaryDirectory() as tmp:
            path = traffic.export_csv(samples, os.path.join(tmp, "t.csv"))
            self.assertTrue(Path(path).exists())
            self.assertIn("Интерфейс", Path(path).read_text(encoding="utf-8-sig"))


class TestPassport(unittest.TestCase):
    def test_auto_collect_fields(self):
        data = passport.auto_collect()
        for key in ("hostname", "ip", "mac", "os", "os_name", "cpu", "cores", "date", "software"):
            self.assertIn(key, data)
        self.assertTrue(data["ip"])
        self.assertTrue(data["os_name"])
        self.assertGreaterEqual(data["cores"], 1)
        self.assertIsInstance(data["disks"], list)
        self.assertIsInstance(data["software"], list)

    def test_render_and_docx(self):
        data = passport.auto_collect()
        data.update({
            "org": "ООО Тест", "workplace": "АРМ-7", "inventory_no": "INV-7", "room": "каб. 7",
            "user": "Иванов И.И.", "responsible": "Петров П.П.", "monitor": "Dell",
            "peripherals": "клавиатура, мышь", "notes": "строка 1\nстрока 2 <script>alert(1)</script>",
        })
        html = passport.render_html(data)
        for needle in ("ПАСПОРТ РАБОЧЕГО МЕСТА", "ООО Тест", "Иванов И.И.",
                       "Программное обеспечение", "Сетевые параметры", "Подписи"):
            self.assertIn(needle, html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        with tempfile.TemporaryDirectory() as tmp:
            paths = passport.save_artifacts(data, tmp)
            for key in ("html", "docx", "json"):
                self.assertTrue(os.path.exists(paths[key]), key)
            with zipfile.ZipFile(paths["docx"]) as z:
                names = set(z.namelist())
                self.assertIn("word/document.xml", names)
                self.assertIn("[Content_Types].xml", names)
                for name in names:
                    if name.endswith(".xml") or name.endswith(".rels"):
                        ET.fromstring(z.read(name))
                document = z.read("word/document.xml").decode("utf-8")
            self.assertIn("ПАСПОРТ РАБОЧЕГО МЕСТА", document)
            self.assertIn("Иванов И.И.", document)
            self.assertIn("строка 1", document)
            self.assertIn("w:br", document)

    def test_merge_profile(self):
        base = passport.auto_collect()
        merged = passport.merge_profile(base, {"org": "Профиль", "ip": "1.2.3.4", "room": "каб. 5"})
        self.assertEqual(merged["org"], "Профиль")
        self.assertEqual(merged["room"], "каб. 5")
        self.assertEqual(merged["ip"], base["ip"])  # сетевые поля всегда свежие
        self.assertEqual(passport._fmt_ram(None), "—")
        self.assertEqual(passport._fmt_ram(15.953), "16.0 ГБ")

    def test_docx_builder_landscape(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.docx")
            b = docxmod.DocxBuilder("Заголовок", landscape=True)
            b.heading("H1").paragraph("Текст").table(["A", "B"], [["1", "2"]]).page_break()
            b.save(path)
            with zipfile.ZipFile(path) as z:
                xml = z.read("word/document.xml").decode("utf-8")
                self.assertIn('w:orient="landscape"', xml)
                self.assertIn('w:type="page"', xml)
                for name in z.namelist():
                    ET.fromstring(z.read(name))


class TestCable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = dbmod.connect(os.path.join(self.tmp.name, "c.db"))
        self.valid = {
            "code": "T-001", "from_node": "SW-01", "from_port": "Gi0/1",
            "to_node": "PC-01", "to_port": "eth0", "cable_type": "U/UTP cat5e",
            "length_m": 12.5, "color": "синий", "laid_on": "2026-12-01",
            "status": "проложен", "tested_on": "2026-12-02", "notes": "тест",
        }

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_add_get_update_delete(self):
        new_id = cable.add_cable(self.conn, self.valid)
        self.assertIsInstance(new_id, int)
        row = cable.get_cable(self.conn, new_id)
        self.assertEqual(row["code"], "T-001")
        self.assertAlmostEqual(row["length_m"], 12.5)
        with self.assertRaises(ValueError):
            cable.add_cable(self.conn, dict(self.valid))  # дубль кода
        updated = cable.update_cable(self.conn, new_id, {"status": "неисправен", "notes": "обрыв"})
        self.assertEqual(updated["status"], "неисправен")
        self.assertEqual(updated["notes"], "обрыв")
        self.assertEqual(updated["code"], "T-001")
        self.assertTrue(cable.delete_cable(self.conn, new_id))
        self.assertFalse(cable.delete_cable(self.conn, new_id))
        self.assertIsNone(cable.get_cable(self.conn, new_id))

    def test_validation_errors(self):
        cases = [
            ({"code": ""}, "код"),
            ({"from_node": ""}, "узел А"),
            ({"to_port": ""}, "порт Б"),
            ({"length_m": 0}, "больше нуля"),
            ({"length_m": -5}, "больше нуля"),
            ({"length_m": "abc"}, "числом"),
            ({"length_m": 99999}, "5000"),
            ({"cable_type": "витая пара"}, "Тип кабеля"),
            ({"status": "потерян"}, "Статус"),
            ({"laid_on": "01.12.2026"}, "ГГГГ-ММ-ДД"),
            ({"tested_on": "2026/12/02"}, "ГГГГ-ММ-ДД"),
            ({"to_node": "SW-01", "to_port": "Gi0/1"}, "совпадают"),
        ]
        for change, needle in cases:
            data = dict(self.valid, **change)
            errors = cable.validate(data)
            self.assertTrue(any(needle in e for e in errors), f"{change}: {errors}")

    def test_seed_stats_filters_export(self):
        added = cable.seed_demo(self.conn)
        self.assertEqual(added, 20)
        self.assertEqual(cable.seed_demo(self.conn), 0)
        cables = cable.list_cables(self.conn)
        self.assertEqual(len(cables), 20)
        st = cable.stats(cables)
        self.assertEqual(st["total"], 20)
        self.assertEqual(st["by_status"]["проложен"] + st["by_status"]["резерв"]
                         + st["by_status"]["неисправен"] + st["by_status"]["демонтирован"], 20)
        self.assertEqual(st["by_status"]["неисправен"], 1)
        self.assertGreater(st["total_length"], 200)
        self.assertEqual(len(cable.list_cables(self.conn, status="неисправен")), 1)
        self.assertEqual(len(cable.list_cables(self.conn, cable_type="оптика OM3")), 1)
        self.assertGreaterEqual(len(cable.list_cables(self.conn, node="SW-01")), 5)
        self.assertGreaterEqual(len(cable.list_cables(self.conn, search="сервер")), 3)

        with tempfile.TemporaryDirectory() as tmp:
            paths = cable.save_artifacts(cables, tmp)
            html = Path(paths["html"]).read_text(encoding="utf-8")
            self.assertIn("Кабельный журнал", html)
            self.assertIn("C-017", html)
            self.assertIn("неисправен", html)
            csv_text = Path(paths["csv"]).read_text(encoding="utf-8-sig")
            self.assertIn("Код;Узел А", csv_text)
            self.assertEqual(len(csv_text.strip().splitlines()), 21)
            with zipfile.ZipFile(paths["docx"]) as z:
                document = z.read("word/document.xml").decode("utf-8")
                self.assertIn("КАБЕЛЬНЫЙ ЖУРНАЛ", document)
                self.assertIn("C-017", document)
                self.assertIn('w:orient="landscape"', document)
                for name in z.namelist():
                    ET.fromstring(z.read(name))


class TestCli(unittest.TestCase):
    def test_help(self):
        res = run_cli("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        for word in ("monitor", "snmp", "map", "traffic", "passport", "cable", "demo", "menu"):
            self.assertIn(word, res.stdout)

    def test_no_command_prints_help(self):
        res = run_cli()
        self.assertEqual(res.returncode, 0)
        self.assertIn("usage:", res.stdout)

    def test_cable_cli_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "c.db")
            out = os.path.join(tmp, "out")
            res = run_cli("--db", db_path, "--out", out, "cable", "demo")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("Добавлено демонстрационных записей: 20", res.stdout)

            res = run_cli("--db", db_path, "--out", out, "cable", "list", "--status", "неисправен")
            self.assertEqual(res.returncode, 0)
            self.assertIn("C-017", res.stdout)

            res = run_cli("--db", db_path, "--out", out, "cable", "add",
                          "--code", "C-100", "--from-node", "SW-01", "--from-port", "Gi0/20",
                          "--to-node", "PC-20", "--to-port", "eth0", "--type", "U/UTP cat5e",
                          "--length", "15", "--status", "проложен")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("C-100", res.stdout)

            res = run_cli("--db", db_path, "--out", out, "cable", "add",
                          "--code", "C-101", "--from-node", "SW-01", "--from-port", "Gi0/21",
                          "--to-node", "PC-21", "--to-port", "eth0", "--type", "неверный",
                          "--length", "15")
            self.assertEqual(res.returncode, 2)
            self.assertIn("Тип кабеля", res.stdout)

            res = run_cli("--db", db_path, "--out", out, "cable", "stats")
            self.assertEqual(res.returncode, 0)
            self.assertIn("Всего кабелей: 21", res.stdout)

            res = run_cli("--db", db_path, "--out", out, "cable", "export", "--format", "all")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            for name in ("cable_journal.html", "cable_journal.docx", "cable_journal.csv"):
                self.assertTrue(os.path.exists(os.path.join(out, name)), name)

            # id новой записи — 21 (после 20 демо-записей)
            res = run_cli("--db", db_path, "--out", out, "cable", "edit", "21", "--status", "неисправен")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("неисправен", res.stdout)
            res = run_cli("--db", db_path, "--out", out, "cable", "del", "21")
            self.assertEqual(res.returncode, 0)
            res = run_cli("--db", db_path, "--out", out, "cable", "del", "999")
            self.assertEqual(res.returncode, 2)

    def test_snmp_simulate_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli("--out", tmp, "snmp", "--simulate")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("sw-demo-01", res.stdout)
            self.assertTrue(os.path.exists(os.path.join(tmp, "snmp_report.html")))
            metrics = json.loads(Path(tmp, "snmp_metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["system"]["sysName"]["value"], "sw-demo-01")
            self.assertEqual(len(metrics["interfaces"]), 4)

    def test_snmp_walk_simulate_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli("--out", tmp, "snmp", "--simulate", "--walk", "1.3.6.1.2.1.2.2.1.2")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("GigabitEthernet0/1", res.stdout)

    def test_snmp_unreachable_returns_2(self):
        res = run_cli("--out", tempfile.gettempdir(), "snmp", "127.0.0.1", "--port", "9",
                      "--timeout", "0.2")
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("Ошибка SNMP", res.stdout)

    def test_traffic_simulate_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli("--out", tmp, "--db", os.path.join(tmp, "t.db"),
                          "traffic", "--simulate", "--interval", "0.6", "--count", "2")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertTrue(os.path.exists(os.path.join(tmp, "traffic_report.html")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "traffic_samples.csv")))
            self.assertIn("GigabitEthernet0/1", res.stdout)

    def test_traffic_requires_host_or_mode(self):
        res = run_cli("traffic")
        self.assertEqual(res.returncode, 2)
        self.assertIn("--simulate", res.stdout)

    def test_traffic_count_validation(self):
        res = run_cli("traffic", "--simulate", "--count", "1")
        self.assertEqual(res.returncode, 2)
        self.assertIn("минимум 2", res.stdout)

    def test_map_demo_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli("--out", tmp, "map", "--demo")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            for name in ("network_map.html", "network_map.svg", "network_map.mmd",
                         "inventory.json", "inventory.csv"):
                self.assertTrue(os.path.exists(os.path.join(tmp, name)), name)
            self.assertIn("11", res.stdout)

    def test_passport_auto_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_cli("--out", tmp, "passport", "--auto", "--org", "ООО Автотест",
                          "--workplace", "АРМ-Т", "--inventory-no", "T-1",
                          "--save-profile", os.path.join(tmp, "profile.json"))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            for name in ("workplace_passport.html", "workplace_passport.docx",
                         "workplace_passport.json"):
                self.assertTrue(os.path.exists(os.path.join(tmp, name)), name)
            html = Path(tmp, "workplace_passport.html").read_text(encoding="utf-8")
            self.assertIn("ООО Автотест", html)
            self.assertIn("АРМ-Т", html)
            profile = json.loads(Path(tmp, "profile.json").read_text(encoding="utf-8"))
            self.assertEqual(profile["org"], "ООО Автотест")

            # повторный запуск с профилем из examples/
            res = run_cli("--out", tmp, "passport", "--json", "examples/workplaces.json", "--auto")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            html = Path(tmp, "workplace_passport.html").read_text(encoding="utf-8")
            self.assertIn("ООО «Учебный центр»", html)
            self.assertIn("Иванов И. И.", html)

    def test_passport_bad_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.json")
            Path(bad).write_text("{not json", encoding="utf-8")
            res = run_cli("--out", tmp, "passport", "--json", bad, "--auto")
            self.assertEqual(res.returncode, 2)
            self.assertIn("Не удалось прочитать профиль", res.stdout)

    def test_monitor_cli_with_local_tcp(self):
        with tempfile.TemporaryDirectory() as tmp, TcpListener() as srv:
            res = run_cli("--out", tmp, "--db", os.path.join(tmp, "m.db"), "monitor",
                          "--host", f"up, 127.0.0.1, tcp, {srv.port}",
                          "--host", f"down, 127.0.0.1, tcp, {closed_port()}",
                          "--attempts", "2", "--interval", "0.05")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)  # есть недоступный хост
            self.assertIn("доступен", res.stdout)
            self.assertIn("недоступен", res.stdout)
            self.assertTrue(os.path.exists(os.path.join(tmp, "monitor_report.html")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "monitor_summary.csv")))

    def test_monitor_cli_all_up_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp, TcpListener() as srv:
            res = run_cli("--out", tmp, "--db", os.path.join(tmp, "m.db"), "monitor",
                          "--host", f"up, 127.0.0.1, tcp, {srv.port}",
                          "--attempts", "2", "--interval", "0.05")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
