"""SQLite persistence layer for test runs and case results."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


class ResultDB:
    """Simple SQLite store for historical TWAMP test runs."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    ip_version TEXT NOT NULL,
                    control_port INTEGER,
                    light_port INTEGER,
                    iface TEXT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    total_cases INTEGER DEFAULT 0,
                    passed_cases INTEGER DEFAULT 0,
                    failed_cases INTEGER DEFAULT 0,
                    error_cases INTEGER DEFAULT 0,
                    pass_rate REAL DEFAULT 0.0,
                    config_json TEXT,
                    summary_json TEXT
                );

                CREATE TABLE IF NOT EXISTS case_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    suite TEXT,
                    level TEXT,
                    protocol TEXT,
                    title TEXT,
                    rfc_ref TEXT,
                    status TEXT NOT NULL,
                    duration_ms REAL,
                    pcap_file TEXT,
                    error TEXT,
                    result_json TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id)
                );
                CREATE INDEX IF NOT EXISTS idx_case_results_run_id ON case_results(run_id);
                """
            )

    def create_run(
        self,
        run_id: str,
        target_ip: str,
        ip_version: str,
        control_port: int,
        light_port: int,
        iface: str,
        started_at: str,
        total_cases: int,
        config: Dict[str, Any],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, status, target_ip, ip_version, control_port, light_port,
                    iface, started_at, total_cases, config_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    "running",
                    target_ip,
                    ip_version,
                    control_port,
                    light_port,
                    iface,
                    started_at,
                    total_cases,
                    json.dumps(config, ensure_ascii=False),
                ),
            )

    def save_case_result(self, run_id: str, result: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO case_results (
                    run_id, case_id, suite, level, protocol, title, rfc_ref,
                    status, duration_ms, pcap_file, error, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    result.get("case_id", ""),
                    result.get("suite", ""),
                    result.get("level", ""),
                    result.get("protocol", ""),
                    result.get("title", ""),
                    result.get("rfc_ref", ""),
                    result.get("status", "error"),
                    result.get("duration_ms", 0.0),
                    result.get("pcap_file"),
                    result.get("error"),
                    json.dumps(result, ensure_ascii=False),
                ),
            )

    def finalize_run(
        self,
        run_id: str,
        status: str,
        finished_at: str,
        total_cases: int,
        passed_cases: int,
        failed_cases: int,
        error_cases: int,
        summary: Dict[str, Any],
    ) -> None:
        pass_rate = round((passed_cases / total_cases * 100.0), 2) if total_cases > 0 else 0.0
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs SET
                    status = ?, finished_at = ?, total_cases = ?,
                    passed_cases = ?, failed_cases = ?, error_cases = ?,
                    pass_rate = ?, summary_json = ?
                WHERE run_id = ?
                """,
                (
                    status,
                    finished_at,
                    total_cases,
                    passed_cases,
                    failed_cases,
                    error_cases,
                    pass_rate,
                    json.dumps(summary, ensure_ascii=False),
                    run_id,
                ),
            )

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, status, target_ip, ip_version, control_port, light_port,
                       iface, started_at, finished_at, total_cases, passed_cases,
                       failed_cases, error_cases, pass_rate, summary_json
                FROM runs
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["summary"] = json.loads(item.pop("summary_json") or "{}")
            out.append(item)
        return out

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            run_row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if not run_row:
                return None
            case_rows = conn.execute(
                "SELECT result_json FROM case_results WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            ).fetchall()

        data = dict(run_row)
        data["config"] = json.loads(data.pop("config_json") or "{}")
        data["summary"] = json.loads(data.pop("summary_json") or "{}")
        data["cases"] = [json.loads(r["result_json"]) for r in case_rows]
        return data
