#!/usr/bin/env python3
"""Сборка переносимых сборок netadmin в каталог dist/.

Создаёт:
  dist/netadmin-portable.zip  — для Windows без установленного Python:
                                внутри Python 3.12 runtime + программа + netadmin.cmd;
  dist/netadmin.pyz           — один файл для любой ОС с Python 3.10+:
                                python netadmin.pyz demo;
  dist/netadmin-source.zip    — исходники проекта (для Python-машин и доработки).

Запуск:  python tools/build_dist.py
Только стандартная библиотека.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import zipfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"

# Каталоги стандартной библиотеки, не нужные во встроенном runtime.
STDLIB_EXCLUDE = {
    "site-packages", "test", "tests", "idlelib", "turtledemo",
    "ensurepip", "venv", "lib2to3", "pydoc_data", "__pycache__",
}

# DLL/pyd, не нужные программе (тесты, каталог).
DLL_EXCLUDE_PREFIX = ("_test",)
DLL_EXCLUDE = {"python_lib.cat"}

LAUNCHER = """@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" goto menu
if /i "%~1"=="gui" goto gui
"%~dp0runtime\\python.exe" -I -X utf8 "%~dp0app\\netadmin.py" %*
exit /b %ERRORLEVEL%

:gui
"%~dp0runtime\\python.exe" -I -X utf8 "%~dp0app\\gui.py"
if errorlevel 1 pause
exit /b %ERRORLEVEL%

:menu
"%~dp0runtime\\python.exe" -I -X utf8 "%~dp0app\\netadmin.py" menu
echo.
pause
exit /b 0
"""

PORTABLE_README = """netadmin — портативная версия для Windows
==========================================

Внутри уже есть Python 3.12: устанавливать Python и что-либо ещё не нужно.

Запуск
------
1. Распакуйте архив в любую папку (например, D:\\netadmin).
2. Двойной клик по netadmin.cmd — откроется интерактивное меню.
   Для оконного интерфейса запустите netadmin.cmd gui.
   Пункт D — демонстрация всех заданий 4–9, 0 — выход.
3. Из командной строки (cmd/PowerShell), находясь в папке программы:
      netadmin.cmd demo
      netadmin.cmd map --demo
      netadmin.cmd monitor -f examples\\hosts.txt
      netadmin.cmd snmp --simulate
      netadmin.cmd traffic --simulate
      netadmin.cmd passport --auto
      netadmin.cmd cable list
   Справка по всем командам:
      netadmin.cmd --help
      netadmin.cmd map --help

Результаты
----------
Отчёты (HTML/DOCX/CSV/JSON/SVG) складываются в папку out рядом с netadmin.cmd.
После команды demo откройте out\\index.html — оттуда доступны все отчёты.
История мониторинга, трафика и кабельный журнал хранятся в data\\netadmin.db.

Полезно знать
-------------
* Программа не требует прав администратора; для ICMP(ping)/SNMP(UDP 161) и
  обзора сети нужна доступная сеть и разрешение брандмауэра.
* SNMP поддерживается v2c (community, по умолчанию public).
* Для проверки заданий 4–9 без реального оборудования используйте demo
  или ключи --demo / --simulate / --local.
* Входит Python 3.12 (PSF License, см. runtime\\LICENSE.txt).
* Подробное описание — в app\\README.md.

Проверка
--------
    netadmin.cmd demo
    start out\\index.html
"""


def _write_crlf(path: Path, text: str) -> None:
    path.write_bytes(text.replace("\n", "\r\n").encode("ascii"))


def _copy_app(dest: Path) -> None:
    """Копирует программу, примеры и README (без тестов, отчётов и БД)."""
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "netadmin.py", dest / "netadmin.py")
    pkg_src = ROOT / "netadmin"
    pkg_dst = dest / "netadmin"
    pkg_dst.mkdir()
    for src in sorted(pkg_src.glob("*.py")):
        shutil.copy2(src, pkg_dst / src.name)
    shutil.copy2(ROOT / "gui.py", dest / "gui.py")
    if (ROOT / "README.md").exists():
        shutil.copy2(ROOT / "README.md", dest / "README.md")
    if (ROOT / "examples").is_dir():
        shutil.copytree(ROOT / "examples", dest / "examples",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def _runtime_zip(lib_dir: Path, target: Path) -> None:
    """Упаковывает чистый Python stdlib в python312.zip (zipimport)."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(lib_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(lib_dir)
            if rel.suffix == ".pyc" or any(part in STDLIB_EXCLUDE for part in rel.parts):
                continue
            zf.write(path, rel.as_posix())


def _prepare_runtime(runtime_dir: Path) -> None:
    runtime_dir.mkdir(parents=True)
    base = Path(sys.base_prefix)
    for name in ("python.exe", "python312.dll", "python3.dll",
                 "vcruntime140.dll", "vcruntime140_1.dll", "LICENSE.txt"):
        src = base / name
        if src.exists():
            shutil.copy2(src, runtime_dir / name)
    dll_src = base / "DLLs"
    dll_dst = runtime_dir / "DLLs"
    dll_dst.mkdir()
    for src in sorted(dll_src.iterdir()):
        if not src.is_file() or src.name in DLL_EXCLUDE or src.name.startswith(DLL_EXCLUDE_PREFIX):
            continue
        if src.suffix.lower() not in (".pyd", ".dll"):
            continue
        shutil.copy2(src, dll_dst / src.name)
    tag = f"{sys.version_info.major}{sys.version_info.minor}"
    stdlib_zip = runtime_dir / f"python{tag}.zip"
    _runtime_zip(base / "Lib", stdlib_zip)
    shutil.copytree(base / "tcl", runtime_dir / "tcl", ignore=shutil.ignore_patterns("*.lib", "*.a"))
    # Изолированный режим запуска: пути берутся только из ._pth рядом с python.exe
    (runtime_dir / f"python{tag}._pth").write_text(
        f"python{tag}.zip\nDLLs\n", encoding="ascii")


def _zip_tree(folder: Path, archive: Path, top_name: str) -> None:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                arcname = (Path(top_name) / path.relative_to(folder)).as_posix()
                zf.write(path, arcname)


def build_portable() -> Path:
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="netadmin_portable_") as tmp:
        stage = Path(tmp) / "netadmin-portable"
        stage.mkdir()
        _copy_app(stage / "app")
        _prepare_runtime(stage / "runtime")
        _write_crlf(stage / "netadmin.cmd", LAUNCHER)
        (stage / "README-PORTABLE.txt").write_text(PORTABLE_README, encoding="utf-8-sig")
        archive = DIST / "netadmin-portable.zip"
        _zip_tree(stage, archive, "netadmin-portable")
    return archive


def build_pyz() -> Path:
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="netadmin_pyz_") as tmp:
        stage = Path(tmp)
        _copy_app(stage)
        (stage / "__main__.py").write_text(
            "import sys\nfrom netadmin.cli import main\n\n"
            "if __name__ == \"__main__\":\n    sys.exit(main())\n",
            encoding="utf-8")
        target = DIST / "netadmin.pyz"
        zipapp.create_archive(stage, target, interpreter="/usr/bin/env python3",
                              compressed=True)
    return target


def build_source_zip() -> Path:
    DIST.mkdir(exist_ok=True)
    archive = DIST / "netadmin-source.zip"
    exclude_dirs = {"dist", "out", "out_check", "out_scan", "data", "__pycache__",
                    ".git", ".idea", ".vscode"}
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT)
            if any(part in exclude_dirs or part.startswith("out_") for part in rel.parts):
                continue
            if rel.suffix == ".pyc" or path.name.endswith(".tmp"):
                continue
            zf.write(path, (Path("netadmin") / rel).as_posix())
    return archive


def main() -> int:
    if os.name != "nt":
        print("Внимание: portable-сборка рассчитана на Windows; создаю только .pyz и исходники.")
        outputs = [build_pyz(), build_source_zip()]
    else:
        outputs = [build_portable(), build_pyz(), build_source_zip()]
    print("Готово:")
    for path in outputs:
        print(f"  {path.relative_to(ROOT)}  —  {path.stat().st_size / 1024:.0f} КБ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
