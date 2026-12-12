from __future__ import annotations

import json
import math
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_doc TEXT NOT NULL DEFAULT '',
    cedar_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'VERIFIED', 'ACTIVE')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    activated_at TEXT
);

CREATE TABLE IF NOT EXISTS policy_tests (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    description TEXT NOT NULL DEFAULT '',
    principal TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    context_json TEXT NOT NULL DEFAULT '{}',
    expected_verdict TEXT NOT NULL CHECK (expected_verdict IN ('ALLOW', 'DENY'))
);

CREATE TABLE IF NOT EXISTS decisions (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    principal TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('ALLOW', 'DENY')),
    matched_policy_ids_json TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    mode TEXT NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce', 'shadow'))
);

CREATE INDEX IF NOT EXISTS idx_policies_status ON policies(status);
CREATE INDEX IF NOT EXISTS idx_decisions_timestamp ON decisions(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_decisions_verdict ON decisions(verdict);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def _sanitize_json(value: Any) -> Any:
    """Ensure arbitrary inputs serialize to strict RFC 8259 JSON (no NaN/Inf)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, dict):
        return {str(k): _sanitize_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_json(v) for v in value]
    return value


class Database:
    """Thread-safe SQLite store for policies, policy tests, and append-only decision logs."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Policies ---

    def create_policy(self, name: str, cedar_text: str, source_doc: str = "") -> dict[str, Any]:
        now = _utc_now()
        policy_id = _new_id("pol")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policies (id, name, source_doc, cedar_text, status, created_at, updated_at, activated_at)
                VALUES (?, ?, ?, ?, 'DRAFT', ?, ?, NULL)
                """,
                (policy_id, name, source_doc, cedar_text, now, now),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        return dict(row)

    def get_policy(self, policy_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        return dict(row) if row else None

    def list_policies(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    "SELECT * FROM policies WHERE status = ? ORDER BY created_at DESC", (status,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM policies ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def get_policies_by_ids(self, policy_ids: list[str]) -> list[dict[str, Any]]:
        if not policy_ids:
            return []
        placeholders = ",".join("?" for _ in policy_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM policies WHERE id IN ({placeholders})", policy_ids
            ).fetchall()
        return [dict(r) for r in rows]

    def update_policy(
        self,
        policy_id: str,
        *,
        name: str | None = None,
        source_doc: str | None = None,
        cedar_text: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
            if row is None:
                return None
            existing = dict(row)

            new_name = name if name is not None else existing["name"]
            new_source_doc = source_doc if source_doc is not None else existing["source_doc"]
            new_cedar_text = cedar_text if cedar_text is not None else existing["cedar_text"]
            new_status = existing["status"]
            new_activated_at = existing["activated_at"]

            # Any change to Cedar text requires re-verification before activation.
            if cedar_text is not None and cedar_text != existing["cedar_text"]:
                new_status = "DRAFT"
                new_activated_at = None

            now = _utc_now()
            self._conn.execute(
                """
                UPDATE policies
                SET name = ?, source_doc = ?, cedar_text = ?, status = ?, updated_at = ?, activated_at = ?
                WHERE id = ?
                """,
                (new_name, new_source_doc, new_cedar_text, new_status, now, new_activated_at, policy_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        return dict(updated)

    def set_policy_status(self, policy_id: str, status: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
            if row is None:
                return None

            now = _utc_now()
            activated_at = now if status == "ACTIVE" else None
            self._conn.execute(
                """
                UPDATE policies
                SET status = ?, updated_at = ?, activated_at = ?
                WHERE id = ?
                """,
                (status, now, activated_at, policy_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        return dict(updated)

    def delete_policy(self, policy_id: str) -> bool:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
            self._conn.commit()
            return cursor.rowcount > 0

    # --- Append-only decisions ---

    def append_decision(
        self,
        *,
        principal: str,
        tool: str,
        arguments: Any,
        verdict: str,
        matched_policy_ids: list[str],
        latency_ms: float,
        mode: str = "enforce",
    ) -> dict[str, Any]:
        decision_id = _new_id("dec")
        timestamp = _utc_now()
        safe_args = _sanitize_json(arguments)
        arguments_json = json.dumps(safe_args, default=str, allow_nan=False)
        matched_json = json.dumps(matched_policy_ids)

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO decisions (
                    id, timestamp, principal, tool, arguments_json, verdict,
                    matched_policy_ids_json, latency_ms, mode
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    timestamp,
                    principal,
                    tool,
                    arguments_json,
                    verdict,
                    matched_json,
                    round(latency_ms, 4),
                    mode,
                ),
            )
            self._conn.commit()
        return {
            "id": decision_id,
            "timestamp": timestamp,
            "principal": principal,
            "tool": tool,
            "arguments": safe_args if isinstance(safe_args, dict) else {"raw": safe_args},
            "verdict": verdict,
            "matched_policy_ids": matched_policy_ids,
            "latency_ms": round(latency_ms, 4),
            "mode": mode,
        }

    def list_decisions(
        self,
        *,
        verdict: str | None = None,
        principal: str | None = None,
        tool: str | None = None,
        mode: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        if principal is not None:
            clauses.append("principal = ?")
            params.append(principal)
        if tool is not None:
            clauses.append("tool = ?")
            params.append(tool)
        if mode is not None:
            clauses.append("mode = ?")
            params.append(mode)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM decisions
                {where_sql}
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            parsed_args = json.loads(row["arguments_json"])
            results.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "principal": row["principal"],
                    "tool": row["tool"],
                    "arguments": parsed_args if isinstance(parsed_args, dict) else {"raw": parsed_args},
                    "verdict": row["verdict"],
                    "matched_policy_ids": json.loads(row["matched_policy_ids_json"]),
                    "latency_ms": row["latency_ms"],
                    "mode": row["mode"],
                }
            )
        return results
