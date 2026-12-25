#!/usr/bin/env python3
"""Графический интерфейс NetAdmin на стандартном tkinter."""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
DB = ROOT / "data" / "netadmin.db"


class NetAdminGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("NetAdmin — управление сетью")
        self.geometry("1100x720")
        self.minsize(900, 600)
        self.configure(bg="#eef3f8")
        self.events: queue.Queue[str] = queue.Queue()
        self.running = False
        self._setup_style()
        self._build()
        self.after(100, self._drain_events)

    def _setup_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 21, "bold"), foreground="#153b65")
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10), foreground="#526579")
        style.configure("Card.TLabelframe", background="#ffffff", padding=12)
        style.configure("Card.TLabelframe.Label", font=("Segoe UI", 11, "bold"), foreground="#153b65")
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), foreground="#ffffff", background="#2367d1", padding=(13, 8))
        style.map("Accent.TButton", background=[("active", "#174d9d"), ("disabled", "#9aaabd")])
        style.configure("TButton", padding=(10, 6))
        style.configure("TNotebook", background="#eef3f8", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(15, 8), font=("Segoe UI", 10))
        style.configure("TFrame", background="#eef3f8")
        style.configure("TLabel", background="#eef3f8", font=("Segoe UI", 10))
        style.configure("TCheckbutton", background="#ffffff", font=("Segoe UI", 10))
        style.configure("TEntry", padding=5)

    def _build(self) -> None:
        header = ttk.Frame(self, padding=(22, 18, 22, 10))
        header.pack(fill="x")
        ttk.Label(header, text="NetAdmin", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Практические задания 4–9: мониторинг, SNMP, карта сети, трафик, паспорт и кабельный журнал", style="Subtitle.TLabel").pack(anchor="w", pady=(3, 0))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        self._monitor_tab()
        self._snmp_tab()
        self._map_tab()
        self._traffic_tab()
        self._passport_tab()
        self._cable_tab()

        bottom = ttk.Frame(self, padding=(18, 0, 18, 15))
        bottom.pack(fill="x")
        ttk.Button(bottom, text="Открыть папку отчетов", command=self.open_out).pack(side="left")
        ttk.Button(bottom, text="Демонстрация всех заданий", style="Accent.TButton", command=self.demo).pack(side="left", padx=8)
        ttk.Button(bottom, text="Очистить журнал", command=self.clear_log).pack(side="right")

        log_frame = ttk.LabelFrame(self, text="Журнал выполнения", style="Card.TLabelframe", padding=8)
        log_frame.pack(fill="both", expand=False, padx=18, pady=(0, 18))
        self.log = tk.Text(log_frame, height=8, wrap="word", bg="#101923", fg="#d9e7f5", insertbackground="white", relief="flat", font=("Consolas", 9))
        self.log.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(log_frame, command=self.log.yview)
        scroll.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=scroll.set)
        self.write_log("Готово. Выберите задание или запустите демонстрацию.")

    def _tab(self, title: str) -> ttk.Frame:
        frame = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(frame, text=title)
        return frame

    def _field(self, parent, label: str, variable: tk.StringVar, row: int, width: int = 34, default: str = "") -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=6)
        entry = ttk.Entry(parent, textvariable=variable, width=width)
        entry.grid(row=row, column=1, sticky="w", pady=6)
        if default and not variable.get():
            variable.set(default)

    def _monitor_tab(self) -> None:
        tab = self._tab("4. Мониторинг")
        card = ttk.LabelFrame(tab, text="Проверка доступности хостов", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        self.monitor_hosts = tk.StringVar(value="router, 192.168.1.1")
        self.monitor_attempts = tk.StringVar(value="3")
        self.monitor_interval = tk.StringVar(value="1")
        self._field(card, "Хосты (по одному через ;)", self.monitor_hosts, 0, 54)
        self._field(card, "Количество попыток", self.monitor_attempts, 1, 12)
        self._field(card, "Интервал, секунд", self.monitor_interval, 2, 12)
        ttk.Label(card, text="Примеры: 192.168.1.1; router, 192.168.1.1; site, https://example.com", foreground="#526579").grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 10))
        ttk.Button(card, text="Проверить хосты", style="Accent.TButton", command=self.run_monitor).grid(row=4, column=0, sticky="w")
        ttk.Button(card, text="Открыть отчет мониторинга", command=lambda: self.open_report("monitor_report.html")).grid(row=4, column=1, sticky="w", padx=10)

    def _snmp_tab(self) -> None:
        tab = self._tab("5. SNMP")
        card = ttk.LabelFrame(tab, text="Метрики SNMP v2c", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        self.snmp_host = tk.StringVar(value="192.168.1.1")
        self.snmp_community = tk.StringVar(value="public")
        self.snmp_port = tk.StringVar(value="161")
        self.snmp_sim = tk.BooleanVar(value=False)
        self._field(card, "Адрес устройства", self.snmp_host, 0)
        self._field(card, "Community", self.snmp_community, 1)
        self._field(card, "UDP-порт", self.snmp_port, 2)
        ttk.Checkbutton(card, text="Использовать встроенный имитатор (для демонстрации)", variable=self.snmp_sim).grid(row=3, column=0, columnspan=2, sticky="w", pady=8)
        ttk.Button(card, text="Получить метрики", style="Accent.TButton", command=self.run_snmp).grid(row=4, column=0, sticky="w")
        ttk.Button(card, text="Открыть отчет SNMP", command=lambda: self.open_report("snmp_report.html")).grid(row=4, column=1, sticky="w", padx=10)

    def _map_tab(self) -> None:
        tab = self._tab("6. Карта сети")
        card = ttk.LabelFrame(tab, text="Обнаружение устройств", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        self.map_cidr = tk.StringVar(value="192.168.1.0/24")
        self.map_sim = tk.BooleanVar(value=False)
        self._field(card, "Диапазон сети (CIDR)", self.map_cidr, 0)
        ttk.Checkbutton(card, text="Демонстрационные устройства (без сканирования)", variable=self.map_sim).grid(row=1, column=0, columnspan=2, sticky="w", pady=8)
        ttk.Button(card, text="Построить карту", style="Accent.TButton", command=self.run_map).grid(row=2, column=0, sticky="w")
        ttk.Button(card, text="Открыть карту сети", command=lambda: self.open_report("network_map.html")).grid(row=2, column=1, sticky="w", padx=10)

    def _traffic_tab(self) -> None:
        tab = self._tab("7. Трафик")
        card = ttk.LabelFrame(tab, text="Скорость и загрузка интерфейсов", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        self.traffic_host = tk.StringVar(value="192.168.1.1")
        self.traffic_interval = tk.StringVar(value="2")
        self.traffic_count = tk.StringVar(value="5")
        self.traffic_mode = tk.StringVar(value="local")
        self._field(card, "SNMP-устройство", self.traffic_host, 0)
        self._field(card, "Интервал, секунд", self.traffic_interval, 1, 12)
        self._field(card, "Количество замеров", self.traffic_count, 2, 12)
        modes = ttk.Frame(card)
        modes.grid(row=3, column=0, columnspan=2, sticky="w", pady=7)
        ttk.Radiobutton(modes, text="Локальный компьютер", variable=self.traffic_mode, value="local").pack(side="left", padx=(0, 14))
        ttk.Radiobutton(modes, text="SNMP-устройство", variable=self.traffic_mode, value="snmp").pack(side="left", padx=(0, 14))
        ttk.Radiobutton(modes, text="Демонстрация", variable=self.traffic_mode, value="simulate").pack(side="left")
        ttk.Button(card, text="Снять трафик", style="Accent.TButton", command=self.run_traffic).grid(row=4, column=0, sticky="w")
        ttk.Button(card, text="Открыть отчет трафика", command=lambda: self.open_report("traffic_report.html")).grid(row=4, column=1, sticky="w", padx=10)

    def _passport_tab(self) -> None:
        tab = self._tab("8. Паспорт АРМ")
        card = ttk.LabelFrame(tab, text="Паспорт рабочего места", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        self.pass_org = tk.StringVar(value="")
        self.pass_workplace = tk.StringVar(value="АРМ-01")
        self.pass_inventory = tk.StringVar(value="")
        self.pass_room = tk.StringVar(value="")
        self._field(card, "Организация", self.pass_org, 0)
        self._field(card, "Рабочее место", self.pass_workplace, 1)
        self._field(card, "Инвентарный номер", self.pass_inventory, 2)
        self._field(card, "Кабинет", self.pass_room, 3)
        ttk.Label(card, text="Остальные характеристики компьютера собираются автоматически.", foreground="#526579").grid(row=4, column=0, columnspan=2, sticky="w", pady=(4, 10))
        ttk.Button(card, text="Сформировать паспорт", style="Accent.TButton", command=self.run_passport).grid(row=5, column=0, sticky="w")
        ttk.Button(card, text="Открыть паспорт", command=lambda: self.open_report("workplace_passport.html")).grid(row=5, column=1, sticky="w", padx=10)

    def _cable_tab(self) -> None:
        tab = self._tab("9. Кабельный журнал")
        card = ttk.LabelFrame(tab, text="Журнал кабелей", style="Card.TLabelframe")
        card.pack(fill="x", anchor="n")
        ttk.Label(card, text="Быстрые действия для журнала SQLite", foreground="#526579").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        ttk.Button(card, text="Открыть журнал", style="Accent.TButton", command=lambda: self.run_cmd(["cable", "export", "--format", "html"])).grid(row=1, column=0, sticky="w")
        ttk.Button(card, text="Заполнить демо-записями", command=lambda: self.run_cmd(["cable", "demo"])).grid(row=1, column=1, sticky="w", padx=10)
        ttk.Button(card, text="Открыть HTML-журнал", command=lambda: self.open_report("cable_journal.html")).grid(row=2, column=0, sticky="w", pady=10)
        ttk.Button(card, text="Открыть папку отчетов", command=self.open_out).grid(row=2, column=1, sticky="w", padx=10)
        ttk.Label(card, text="Для полного добавления и редактирования доступны команды в README и меню консоли.", foreground="#526579").grid(row=3, column=0, columnspan=2, sticky="w")

    def command_base(self) -> list[str]:
        return [sys.executable, str(ROOT / "netadmin.py"), "--out", str(OUT), "--db", str(DB)]

    def run_cmd(self, args: list[str]) -> None:
        if self.running:
            messagebox.showinfo("Операция выполняется", "Дождитесь завершения текущей операции.")
            return
        self.running = True
        self.write_log("Запуск: " + " ".join(args))
        threading.Thread(target=self._worker, args=(self.command_base() + args,), daemon=True).start()

    def _worker(self, cmd: list[str]) -> None:
        try:
            proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
            output, _ = proc.communicate()
            self.events.put(output or "Операция завершена без вывода.")
            self.events.put(f"\nКод завершения: {proc.returncode}")
        except Exception as exc:
            self.events.put(f"Ошибка запуска: {exc}")
        finally:
            self.events.put("__DONE__")

    def _drain_events(self) -> None:
        try:
            while True:
                item = self.events.get_nowait()
                if item == "__DONE__":
                    self.running = False
                else:
                    self.write_log(item)
        except queue.Empty:
            pass
        self.after(100, self._drain_events)

    def write_log(self, text: str) -> None:
        self.log.insert("end", text.rstrip() + "\n")
        self.log.see("end")

    def clear_log(self) -> None:
        self.log.delete("1.0", "end")

    def run_monitor(self) -> None:
        args = ["monitor", "--attempts", self.monitor_attempts.get(), "--interval", self.monitor_interval.get()]
        for host in self.monitor_hosts.get().split(";"):
            if host.strip():
                args += ["--host", host.strip()]
        self.run_cmd(args)

    def run_snmp(self) -> None:
        args = ["snmp", "--community", self.snmp_community.get(), "--port", self.snmp_port.get()]
        if self.snmp_sim.get():
            args.append("--simulate")
        else:
            args.insert(1, self.snmp_host.get())
        self.run_cmd(args)

    def run_map(self) -> None:
        self.run_cmd(["map", "--demo"] if self.map_sim.get() else ["map", "--cidr", self.map_cidr.get()])

    def run_traffic(self) -> None:
        mode = self.traffic_mode.get()
        args = ["traffic", "--interval", self.traffic_interval.get(), "--count", self.traffic_count.get()]
        if mode == "local":
            args.append("--local")
        elif mode == "simulate":
            args.append("--simulate")
        else:
            args.insert(1, self.traffic_host.get())
        self.run_cmd(args)

    def run_passport(self) -> None:
        args = ["passport", "--auto"]
        values = [("--org", self.pass_org), ("--workplace", self.pass_workplace), ("--inventory-no", self.pass_inventory), ("--room", self.pass_room)]
        for option, variable in values:
            if variable.get().strip():
                args += [option, variable.get().strip()]
        self.run_cmd(args)

    def demo(self) -> None:
        self.run_cmd(["demo"])

    def open_out(self) -> None:
        OUT.mkdir(exist_ok=True)
        if hasattr(os, "startfile"):
            os.startfile(str(OUT))
        else:
            subprocess.Popen(["xdg-open", str(OUT)])

    def open_report(self, name: str) -> None:
        path = OUT / name
        if not path.exists():
            messagebox.showinfo("Отчет пока не создан", "Сначала запустите соответствующее задание или демонстрацию.")
            return
        if hasattr(os, "startfile"):
            os.startfile(str(path))
        else:
            subprocess.Popen(["xdg-open", str(path)])


def main() -> None:
    app = NetAdminGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
