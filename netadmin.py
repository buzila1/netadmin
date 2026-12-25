#!/usr/bin/env python3
"""Точка входа: python netadmin.py <команда> [параметры].

Команды: monitor, snmp, map, traffic, passport, cable, demo, menu.
Без аргументов выводится справка.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from netadmin.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
