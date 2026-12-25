"""Единая база данных SQLite: история мониторинга, трафик, кабельный журнал."""

from __future__ import annotations

import os
import sqlite3

DEFAULT_DB = os.path.join("data", "netadmin.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS monitor_history (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    target    TEXT NOT NULL,
    address   TEXT NOT NULL,
    kind      TEXT NOT NULL,
    ok        INTEGER NOT NULL,
    rtt_ms    REAL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS idx_monitor_ts ON monitor_history(ts);

CREATE TABLE IF NOT EXISTS traffic_samples (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    host       TEXT NOT NULL,
    ifindex    INTEGER NOT NULL,
    ifname     TEXT,
    speed_mbps REAL,
    in_octets  INTEGER,
    out_octets INTEGER,
    in_bps     REAL,
    out_bps    REAL,
    util_pct   REAL
);
CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic_samples(ts);

CREATE TABLE IF NOT EXISTS cables (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    code       TEXT NOT NULL UNIQUE,
    from_node  TEXT NOT NULL,
    from_port  TEXT NOT NULL,
    to_node    TEXT NOT NULL,
    to_port    TEXT NOT NULL,
    cable_type TEXT NOT NULL,
    length_m   REAL NOT NULL,
    color      TEXT,
    laid_on    TEXT,
    status     TEXT NOT NULL DEFAULT 'проложен',
    tested_on  TEXT,
    notes      TEXT
);
"""


def connect(path: str = DEFAULT_DB) -> sqlite3.Connection:
    folder = os.path.dirname(os.path.abspath(path))
    if folder:
        os.makedirs(folder, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def log_monitor(conn: sqlite3.Connection, results) -> None:
    conn.executemany(
        "INSERT INTO monitor_history(ts, target, address, kind, ok, rtt_ms, detail) "
        "VALUES (?,?,?,?,?,?,?)",
        [
            (r["ts"], r["target"], r["address"], r["kind"], 1 if r["ok"] else 0,
             r.get("rtt_ms"), r.get("detail", ""))
            for r in results
        ],
    )
    conn.commit()


def log_traffic(conn: sqlite3.Connection, samples) -> None:
    conn.executemany(
        "INSERT INTO traffic_samples(ts, host, ifindex, ifname, speed_mbps, "
        "in_octets, out_octets, in_bps, out_bps, util_pct) VALUES (?,?,?,?,?,?,?,?,?,?)",
        [
            (s["ts"], s["host"], s["ifindex"], s.get("ifname"), s.get("speed_mbps"),
             s.get("in_octets"), s.get("out_octets"), s.get("in_bps"), s.get("out_bps"),
             s.get("util_pct"))
            for s in samples
        ],
    )
    conn.commit()


def monitor_history(conn: sqlite3.Connection, limit: int = 500):
    cur = conn.execute(
        "SELECT * FROM monitor_history ORDER BY id DESC LIMIT ?", (limit,)
    )
    return [dict(r) for r in cur.fetchall()]


def traffic_history(conn: sqlite3.Connection, limit: int = 2000):
    cur = conn.execute(
        "SELECT * FROM traffic_samples ORDER BY id DESC LIMIT ?", (limit,)
    )
    return [dict(r) for r in cur.fetchall()]
