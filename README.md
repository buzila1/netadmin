# Netadmin — программа для практических заданий 4–9

Консольная программа на **чистом Python** (стандартная библиотека, без `pip install`)
для практических работ по сетям и СКС:

| № | Задание | Команда | Что делает |
|---|---------|---------|------------|
| 4 | Мониторинг локальной сети (работоспособность хостов) | `monitor` | ICMP/TCP/HTTP-проверки, доступность %, потери, RTT, джиттер, история в SQLite, HTML+CSV |
| 5 | Определение метрик с помощью SNMP | `snmp` | SNMP v2c GET/GETNEXT/GETBULK: системные метрики и таблица интерфейсов, HTML+JSON |
| 6 | Составление карты сети | `map` | ping-опрос подсети, ARP, OUI, порты, классификация устройств, SVG-карта, HTML/Mermaid/JSON/CSV |
| 7 | Учёт трафика сети | `traffic` | счётчики ifHCInOctets/ifHCOutOctets, скорость и загрузка интерфейсов, графики, HTML+CSV |
| 8 | Составление паспорта рабочего места | `passport` | автосбор сведений об АРМ + диалог/JSON-профиль, паспорт HTML + DOCX + JSON |
| 9 | Составление кабельного журнала | `cable` | учёт кабелей в SQLite (CRUD, фильтры, проверки), экспорт HTML/DOCX/CSV, статистика |

Дополнительно:

* `demo` — выполняет **все задания 4–9** на демонстрационных данных и собирает отчёты в `out/`;
* `menu` — интерактивное меню для запуска заданий «в одно касание»;
* встроенный **имитатор SNMP-агента** (`--simulate`) — позволяет показать задания 5 и 7 без реального оборудования;
* генератор **DOCX** собственной реализацией (OOXML) — Word/«Просмотр» не требуют библиотек.

---

## Требования и запуск

* Python **3.10+** (проверено на 3.12), Windows или Linux.
* Сторонние пакеты **не нужны**.
* Для реального сканирования нужны разрешённые ICMP (ping) и доступ к UDP/161 (SNMP). Права администратора обычно не требуются.

```bat
cd netadmin
python netadmin.py demo        :: все задания на демо-данных -> out\index.html
python netadmin.py menu        :: интерактивное меню
python netadmin.py --help      :: справка
```

В Windows можно запускать через `run.bat` (если `python` есть в `PATH`):

```bat
run.bat demo
run.bat menu
```

Глобальные параметры (можно указывать до или после команды):

| Параметр | По умолчанию | Назначение |
|----------|--------------|------------|
| `--out DIR` | `out` | каталог для HTML/DOCX/CSV/JSON-отчётов |
| `--db FILE` | `data/netadmin.db` | файл базы SQLite (история мониторинга, трафик, кабельный журнал) |
| `--no-color` | — | отключить цветной вывод |

После `demo` откройте `out/index.html` — это сводная страница со ссылками на все отчёты.

---

## Перенос на другой компьютер

**Скачать онлайн:** https://buzila1.github.io/netadmin/ (страница со ссылками на все сборки).

Готовые сборки лежат в `dist/` (пересобрать: `python tools\build_dist.py`):

| Файл | Размер | Кому подходит | Как запускать |
|------|--------|---------------|---------------|
| [`dist\netadmin-portable.zip`](https://buzila1.github.io/netadmin/dist/netadmin-portable.zip) | ~13 МБ | **Windows без Python** — внутри уже Python 3.12 | распаковать в любую папку; двойной клик по `netadmin.cmd` (меню) или `netadmin.cmd gui` (оконный интерфейс) |
| [`dist\netadmin.pyz`](https://buzila1.github.io/netadmin/dist/netadmin.pyz) | ~76 КБ | Windows/Linux, где есть Python 3.10+ | `python netadmin.pyz demo` (один файл, ничего не нужно распаковывать) |
| [`dist\netadmin-source.zip`](https://buzila1.github.io/netadmin/dist/netadmin-source.zip) | ~90 КБ | исходники, тесты, примеры | распаковать, `python netadmin.py demo`, `python -m unittest discover -s tests -v` |

Портативная сборка:

* не требует установки Python и `pip` — переносится на флешке или одним архивом;
* `netadmin.cmd` сам переходит в свою папку, поэтому отчёты пишутся в `out\` рядом с программой,
  а база — в `data\netadmin.db` рядом с программой (текущий каталог значения не имеет);
* из командной строки: `netadmin.cmd map --demo`, `netadmin.cmd --help`, `netadmin.cmd menu`;
* без аргументов открывается интерактивное меню; после выхода окно ждёт нажатия клавиши;
* Python 3.12 включён по PSF License (`runtime\LICENSE.txt`), сторонние пакеты (включая `psutil`) не включены;
* внутри архива есть краткая инструкция `README-PORTABLE.txt` и полный `app\README.md`.

`netadmin.pyz` — это единый файл-архив (zipapp) с пакетом программы; запускается системным Python:
`python netadmin.pyz --help`, `python netadmin.pyz --out out_other demo`.

---

## Задание 4. Мониторинг локальной сети

Проверка работоспособности хостов и расчёт метрик доступности.

```bat
python netadmin.py monitor -f examples\hosts.txt --attempts 3 --interval 1
python netadmin.py monitor --host "router, 192.168.1.1" --host "web, https://example.com, http"
python netadmin.py monitor -f examples\hosts.txt --watch
```

Форматы целей (в файле или в `--host`, повторяемый параметр):

```
host.example.ru                 # ICMP, имя = адрес
router, 192.168.1.1             # имя, адрес -> ICMP
web, 192.168.1.20, tcp, 443     # имя, адрес, вид проверки, порт
api, 10.0.0.5:8080              # адрес:порт -> TCP 8080
site, https://example.com       # HTTP-проверка
```

Виды проверок: **icmp** (системный `ping`), **tcp** (установление TCP-соединения), **http** (HTTP/HTTPS-запрос).
Если цели не заданы, берётся встроенный набор: `127.0.0.1`, шлюз по умолчанию, `8.8.8.8`, `http://example.com`.

Как считается:

* доступность = успешные попытки / все попытки × 100 %;
* потери = 100 % − доступность;
* RTT — время отклика: для ICMP — из вывода `ping`, для TCP — время установления соединения, для HTTP — время получения ответа;
* джиттер — среднее абсолютное отклонение между соседними измерениями RTT;
* статус: `up` — все попытки успешны, `degraded` — часть неудачна, `down` — ни одной успешной.

Результат: таблица в консоли, `out/monitor_report.html` (карточки, сводка, матрица попыток),
`out/monitor_summary.csv`, записи в таблице `monitor_history`.

* `--attempts N` — число попыток (по умолчанию 3), `--interval С` — пауза между ними, `--workers N` — потоки.
* `--watch` — непрерывный мониторинг (остановка `Ctrl+C`), отчёт строится по последнему раунду.
* `--no-db` — не писать историю в SQLite.
* Код возврата: `0` — все хосты доступны, `1` — есть недоступные/нестабильные, `2` — ошибка параметров.

---

## Задание 5. Определение метрик с помощью SNMP

```bat
python netadmin.py snmp 192.168.1.1 --community public
python netadmin.py snmp 192.168.1.1 --walk 1.3.6.1.2.1.2.2.1.2
python netadmin.py snmp --simulate            :: встроенный имитатор коммутатора
```

Реализован SNMP **v2c** поверх UDP/161: кодирование BER/ASN.1, запросы GET, GETNEXT, GETBULK, обход поддерева (walk).
Опрашиваются:

* **SNMPv2-MIB**: `sysDescr` 1.3.6.1.2.1.1.1.0, `sysObjectID`, `sysUpTime` (TimeTicks, сотые доли секунды),
  `sysContact`, `sysName`, `sysLocation`, `ifNumber`;
* **IF-MIB**: `ifDescr`, `ifType`, `ifSpeed`, `ifPhysAddress`, `ifAdminStatus`, `ifOperStatus`,
  `ifInOctets`, `ifOutOctets`, `ifInErrors`, `ifOutErrors`, `ifHighSpeed`, `ifAlias`,
  `ifHCInOctets`, `ifHCOutOctets`.

Для каждого интерфейса в отчёт попадают имя, описание, тип, MAC, состояние (`up/down/...`), скорость,
входящие/исходящие октеты (64-битные счётчики приоритетнее 32-битных), ошибки. В JSON сохраняются значения и OID.

Результат: `out/snmp_report.html`, `out/snmp_metrics.json`.

* `--port 161`, `--timeout 1.5`, `--community public`.
* `--walk OID` — дополнительно вывести поддерево (GETBULK).
* `--simulate` — запускает локальный имитатор агента (4 интерфейса, растущие счётчики) — удобно для демонстрации.

Если агент не отвечает, выводится подсказка (доступность, firewall UDP/161, community, включён ли SNMP).
Ограничения: только SNMP v2c (без SNMPv3/USM), только чтение.

---

## Задание 6. Составление карты сети

```bat
python netadmin.py map --cidr 192.168.1.0/24
python netadmin.py map --cidr 192.168.1.0/24 --community public
python netadmin.py map --demo                 :: демонстрационный набор устройств
```

Этапы:

1. **Ping-опрос** всех адресов подсети (если `--cidr` не указан — берётся /24 локальной сети;
   диапазоны больше /22 отклоняются, чтобы не сканировать «пол-интернета»).
2. **ARP-таблица** (`arp -a`): MAC-адреса активных хостов.
3. **OUI**: производитель по первым трём байтам MAC (Cisco, D-Link, TP-Link, MikroTik, Ubiquiti, Huawei,
   Keenetic, Intel, Apple, Samsung, VMware, VirtualBox, Raspberry Pi и др. — встроенная таблица).
4. **TCP-порты**: 22, 53, 80, 135, 139, 443, 445, 3389, 5900, 8080, 9100, 631.
5. **Классификация (эвристика)**:
   * шлюз по умолчанию → маршрутизатор;
   * порты печати 9100/515/631 → принтер/МФУ;
   * только 135/139/445/3389/5900 → рабочая станция;
   * веб/SSH/серверные порты → сервер;
   * сетевое оборудование по OUI (и без «серверных» признаков) → коммутатор/точка доступа;
   * остальное → прочее.
6. `--community` (необязательно) — дополнительно читает `sysName` по SNMP для имени устройства.

Результаты: `out/network_map.html` (интерактивная SVG-карта «Интернет → шлюз → устройства»,
легенда ролей, таблица инвентаризации), `out/network_map.svg`, `out/network_map.mmd` (Mermaid),
`out/inventory.json`, `out/inventory.csv`.

Важно: карта строится **по IP-адресам** (звезда от шлюза); реальные связи коммутатор–устройство
без опроса Bridge-MIB/LLDP не определяются. Это учебная логическая карта, а не точная L2-топология.

Если на ПК включён **VPN/игровой акселератор** (Radmin VPN, INCY, Tailscale, WARP и т. п.):

* шлюз и адрес локального интерфейса выбираются по маршруту по умолчанию с наименьшей метрикой
  (`route print -4`), поэтому VPN-адаптер их не подменяет;
* адреса, на которые «отвечает» туннель (пинг проходит, а MAC в ARP нет), в карту не попадают:
  программа пишет, сколько таких адресов пропущено, и просит отключить VPN для точной карты;
* `--gateway 192.168.1.1` можно указать вручную, если автоматика всё же ошиблась.

---

## Задание 7. Учёт трафика сети

```bat
python netadmin.py traffic 192.168.1.1 --interval 2 --count 5
python netadmin.py traffic --simulate --interval 1 --count 4   :: имитатор
python netadmin.py traffic --local --interval 1 --count 4      :: трафик этой машины
```

Два режима:

* **SNMP** — снимаются счётчики октетов интерфейсов (`ifHCInOctets`/`ifHCOutOctets`, при отсутствии —
  `ifInOctets`/`ifOutOctets`) и скорость интерфейса (`ifHighSpeed`/`ifSpeed`);
* **локальный** (`--local`) — счётчики сетевых интерфейсов машины: `psutil`, если установлен, иначе `netstat -e`.

Методика:

* скорость на интерфейсе: **V = Δоктетов × 8 / Δt** (бит/с), где Δt — фактический интервал между замерами (монотонные часы);
* загрузка: **U = max(Vвх, Vвых) / скорость_интерфейса × 100 %**;
* если счётчик уменьшился (сброс/переполнение) — интервал пропускается;
* нужно минимум 2 замера, интервал ≥ 0.5 с.

Результат: сводная таблица по интерфейсам (средние/максимальные скорости, загрузка, ошибки),
`out/traffic_report.html` (карточки, графики суммарного входа/выхода, мини-графики по интерфейсам),
`out/traffic_samples.csv`, история в таблице `traffic_samples`.

* `--simulate` — имитатор SNMP-агента с 4 интерфейсами (100 и 1000 Мбит/с, разные профили нагрузки);
* `--no-db` — не писать историю.

---

## Задание 8. Составление паспорта рабочего места

```bat
python netadmin.py passport --interactive
python netadmin.py passport --auto --org "ООО Учебный центр" --workplace "АРМ-01" --inventory-no INV-1
python netadmin.py passport --json examples\workplaces.json --auto
python netadmin.py passport --save-profile my_workplace.json --interactive
```

Автоматически с текущего компьютера собираются:

* модель ПК и серийный номер (BIOS, при возможности `wmic`);
* процессор (имя из реестра), число логических ядер, объём ОЗУ;
* накопители: том, объём, свободно, занято %;
* ОС, версия/сборка, архитектура;
* установленное ПО (раздел «Удаление программ» реестра Windows, до 40 позиций + общее количество);
* имя компьютера, домен/рабочая группа, учётная запись, IP, маска, шлюз, DNS, MAC.

Вручную (в диалоге, через ключи или JSON-профиль): организация, подразделение/рабочее место,
инвентарный номер, кабинет, пользователь, ответственный за эксплуатацию, модель ПК, серийный номер,
монитор, периферия, дата, примечания.

Режимы:

* без флагов в терминале — интерактивный опрос (Enter оставляет значение по умолчанию);
* `--auto` — без вопросов (удобно для скриптов);
* `--interactive` — принудительный диалог;
* `--json FILE` — взять ручные поля из сохранённого профиля (свежие аппаратные/сетевые данные
  всё равно снимаются с текущей машины);
* `--save-profile FILE` — сохранить итоговый профиль.

Результат: `out/workplace_passport.html`, `out/workplace_passport.docx` (Word, таблицы, подписи),
`out/workplace_passport.json`.

---

## Задание 9. Составление кабельного журнала

```bat
python netadmin.py cable list
python netadmin.py cable demo
python netadmin.py cable add --code C-021 --from-node SW-01 --from-port Gi0/16 --to-node "АРМ-10" --to-port eth0 --type "U/UTP cat5e" --length 15 --status проложен --color синий --notes "каб. 104"
python netadmin.py cable list --status неисправен
python netadmin.py cable list --node SW-01 --search каб.
python netadmin.py cable edit 21 --status резерв
python netadmin.py cable del 21
python netadmin.py cable stats
python netadmin.py cable export --format all
python netadmin.py cable export --format csv -o out\cables.csv --type "оптика OM3"
```

Поля записи: `code` (уникальный код), `from_node`, `from_port`, `to_node`, `to_port`, `cable_type`,
`length_m`, `color`, `laid_on`, `status`, `tested_on`, `notes`.

Проверки при добавлении/изменении:

* код обязателен и уникален (без учёта регистра);
* заполнены узел и порт с обеих сторон; нельзя соединить кабель сам с собой (тот же узел и порт);
* длина — число больше 0 и не больше 5000 м;
* тип кабеля из списка: `U/UTP cat5e`, `F/UTP cat6`, `U/FTP cat6a`, `оптика OM3`, `оптика OM4`,
  `оптика OS2`, `коаксиал`, `телефонный`;
* статус из списка: `проложен`, `резерв`, `неисправен`, `демонтирован`;
* даты — в формате `ГГГГ-ММ-ДД` (или пустые).

Команды: `list` (фильтры `--status`, `--type`, `--node`, `--search`), `add`, `edit ID`, `del ID`,
`stats`, `demo` (20 демонстрационных записей, повторный запуск дубли не создаёт),
`export --format html|docx|csv|all [-o FILE]` (фильтры те же).

Результат экспорта: `out/cable_journal.html`, `out/cable_journal.docx` (альбомная ориентация),
`out/cable_journal.csv`. Данные хранятся в таблице `cables` базы SQLite.

---

## Интерактивное меню

```bat
python netadmin.py menu
```

Пункты `4`–`9` запускают соответствующие задания с запросом минимальных параметров, `D` — полная демонстрация,
`0` — выход. Результаты складываются в тот же каталог `out` и базу `data/netadmin.db`.

---

## Структура проекта

```
netadmin/
├── netadmin.py              # точка входа (python netadmin.py ...)
├── run.bat                  # запуск в Windows
├── README.md
├── examples/
│   ├── hosts.txt            # пример списка хостов для задания 4
│   └── workplaces.json      # пример JSON-профиля для задания 8
├── netadmin/
│   ├── __init__.py
│   ├── cli.py               # argparse, команды, меню, демо, dashboard
│   ├── util.py              # ping/TCP/HTTP, ARP, шлюз, форматирование, таблицы
│   ├── report.py            # HTML-страницы, CSS, карточки, таблицы, графики SVG
│   ├── docx.py              # минимальный генератор DOCX (OOXML + zip)
│   ├── db.py                # SQLite: схема и запись истории
│   ├── snmp.py              # BER-кодек, SNMP v2c клиент, MockAgent, отчёт по метрикам
│   ├── monitor.py           # задание 4
│   ├── netmap.py            # задание 6
│   ├── traffic.py           # задание 7
│   ├── passport.py          # задание 8
│   └── cable.py             # задание 9
├── tests/
│   └── test_netadmin.py     # 48 автотестов (unittest)
├── tools/
│   └── build_dist.py        # сборка dist/ (portable zip, .pyz, исходники)
├── dist/
│   ├── netadmin-portable.zip  # Windows без Python (внутри runtime Python 3.12)
│   ├── netadmin.pyz           # один файл для Python 3.10+
│   └── netadmin-source.zip    # исходники для переноса/доработки
├── out/                     # отчёты после demo (index.html и др.)
└── data/netadmin.db         # база SQLite после запусков
```

Таблицы SQLite:

* `monitor_history` — все проверки хостов (время, цель, адрес, вид, успех, RTT, детали);
* `traffic_samples` — замеры скорости по интерфейсам (время, узел, интерфейс, октеты, бит/с, загрузка %);
* `cables` — кабельный журнал.

---

## Автотесты

```bat
python -m unittest discover -s tests -v
```

48 тестов проверяют: BER/SNMP-кодек и обмен с имитатором агента (GET/GETNEXT/GETBULK/walk, ошибки,
неверный community), проверки TCP и расчёт доступности/RTT/джиттера, классификацию устройств и генерацию
SVG/Mermaid, расчёт скорости и загрузки, генерацию DOCX (валидный zip и XML), валидацию кабельного журнала,
а также CLI-команды (`snmp --simulate`, `traffic --simulate`, `map --demo`, `passport --auto`, `cable ...`,
`monitor`). Доступ в интернет для тестов не нужен.

---

## Ограничения и замечания

* ICMP-проверки и ping-опрос зависят от политики firewall и прав; TCP/HTTP-проверки от ICMP не зависят.
* На Linux для `ping` без прав может потребоваться `CAP_NET_RAW`/`ping_group_range` (обычно `ping` доступен).
* SNMP-часть реализует только v2c (community), без шифрования и SNMPv3; для учебных задач этого достаточно.
* Карта сети — логическая (по IP/ARP/портам), без LLDP/Bridge-MIB.
* Список установленного ПО и локальные счётчики `netstat -e` доступны только в Windows;
  на Linux паспорт всё равно формируется (ПО будет пустым, для трафика используется `psutil` при наличии).
* В `passport --auto` IP/маска/шлюз определяются по данным системы и `ipconfig` (на Linux маска/DNS могут остаться пустыми — заполните вручную или через профиль).
* Для больших подсетей (> /22) сканирование `map` намеренно заблокировано.
