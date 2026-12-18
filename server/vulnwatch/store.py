"""SQLite persistence for the tracker state, settings and operation history."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .reconcile import ensure_defaults, initial_state


class Store:
    def __init__(self, path: str, hostname: str = "server"):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, trigger TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '', log TEXT NOT NULL DEFAULT '')"
        )
        self._db.commit()
        with self._lock:
            row = self._db.execute("SELECT json FROM state WHERE id = 1").fetchone()
            if row is None:
                state = ensure_defaults(initial_state(hostname))
                self._db.execute("INSERT INTO state (id, json) VALUES (1, ?)", (json.dumps(state),))
                self._db.commit()

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            row = self._db.execute("SELECT json FROM state WHERE id = 1").fetchone()
            if row is None:
                return ensure_defaults(initial_state("server"))
            return ensure_defaults(json.loads(row[0]))

    def save_state(self, state: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._db.execute("UPDATE state SET json = ? WHERE id = 1", (json.dumps(ensure_defaults(state)),))
            self._db.commit()
            return copy.deepcopy(state)

    def update_state(self, fn: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Dict[str, Any]:
        with self._lock:
            current = self.get_state()
            new_state = fn(copy.deepcopy(current))
            self._db.execute("UPDATE state SET json = ? WHERE id = 1", (json.dumps(ensure_defaults(new_state)),))
            self._db.commit()
            return copy.deepcopy(new_state)

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            if row is None:
                return default
            try:
                return json.loads(row[0])
            except (TypeError, ValueError):
                return row[0]

    def set_setting(self, key: str, value: Any) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )
            self._db.commit()

    def add_run(self, kind: str, trigger: str) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO runs (kind, trigger, started_at, status) VALUES (?, ?, ?, 'running')",
                (kind, trigger, int(time.time() * 1000)),
            )
            self._db.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, status: str, summary: str, log: str = "") -> None:
        with self._lock:
            self._db.execute(
                "UPDATE runs SET finished_at = ?, status = ?, summary = ?, log = ? WHERE id = ?",
                (int(time.time() * 1000), status, summary[:4000], log[-16000:], run_id),
            )
            self._db.commit()

    def list_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._db.execute(
                "SELECT id, kind, trigger, started_at, finished_at, status, summary, log FROM runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "kind": r[1],
                "trigger": r[2],
                "startedAt": r[3],
                "finishedAt": r[4],
                "status": r[5],
                "summary": r[6],
                "log": r[7],
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._db.close()
