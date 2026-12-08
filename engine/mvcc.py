from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS state_kv (
  entity_key TEXT NOT NULL,
  branch_id  TEXT NOT NULL DEFAULT 'main',
  version    INTEGER NOT NULL,
  value_json TEXT NOT NULL,
  op_id      TEXT NOT NULL,
  PRIMARY KEY (entity_key, branch_id, version)
);
CREATE INDEX IF NOT EXISTS idx_state_kv_lookup
  ON state_kv (entity_key, branch_id, version DESC);

CREATE TABLE IF NOT EXISTS op_log (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  op_id           TEXT UNIQUE NOT NULL,
  ts_ms           INTEGER NOT NULL,
  agent_id        TEXT NOT NULL,
  parent_call_id  TEXT,
  root_task_id    TEXT,
  branch_id       TEXT NOT NULL,
  tool_name       TEXT NOT NULL,
  tool_class      TEXT NOT NULL,
  op_type         TEXT NOT NULL,
  entity_key      TEXT,
  args_json       TEXT NOT NULL,
  old_val_json    TEXT,
  new_val_json    TEXT,
  delta_val_json  TEXT,
  read_deps_json  TEXT NOT NULL,
  provenance      TEXT NOT NULL,
  compensate_json TEXT,
  idempotency_key TEXT NOT NULL,
  status          TEXT NOT NULL,
  monitor_flag    TEXT,
  prev_hash       TEXT NOT NULL,
  entry_hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_op_log_agent ON op_log (agent_id, seq);
CREATE INDEX IF NOT EXISTS idx_op_log_entity ON op_log (entity_key, seq);
CREATE INDEX IF NOT EXISTS idx_op_log_parent ON op_log (parent_call_id);

CREATE TABLE IF NOT EXISTS agent_branches (
  agent_id        TEXT PRIMARY KEY,
  parent_agent    TEXT,
  branch_id       TEXT NOT NULL DEFAULT 'main',
  quarantine_mode TEXT NOT NULL DEFAULT 'none',
  taint_level     TEXT NOT NULL DEFAULT 'CLEAN',
  taint_sources   TEXT NOT NULL DEFAULT '[]',
  read_history    TEXT NOT NULL DEFAULT '[]',
  quarantined_at  INTEGER
);

CREATE TABLE IF NOT EXISTS literal_index (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  literal_norm TEXT NOT NULL,
  ref_handle   TEXT NOT NULL,
  source_op_id TEXT NOT NULL,
  agent_id     TEXT NOT NULL,
  provenance   TEXT NOT NULL,
  ts_ms        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_literal_norm ON literal_index (literal_norm);

CREATE TABLE IF NOT EXISTS escrow_outbox (
  escrow_id   TEXT PRIMARY KEY,
  op_id       TEXT NOT NULL,
  agent_id    TEXT NOT NULL,
  tool_name   TEXT NOT NULL,
  args_json   TEXT NOT NULL,
  reason      TEXT NOT NULL,
  state       TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  resolved_ms INTEGER
);

CREATE TABLE IF NOT EXISTS handle_vault (
  ref_handle   TEXT PRIMARY KEY,
  raw_content  TEXT NOT NULL,
  provenance   TEXT NOT NULL,
  source_op_id TEXT NOT NULL,
  created_ms   INTEGER NOT NULL
);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


def mint_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def compute_entry_hash(
    *,
    op_id: str,
    ts_ms: int,
    agent_id: str,
    branch_id: str,
    tool_name: str,
    entity_key: str | None,
    old_val_json: str | None,
    new_val_json: str | None,
    status: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "op_id": op_id,
            "ts_ms": ts_ms,
            "agent_id": agent_id,
            "branch_id": branch_id,
            "tool_name": tool_name,
            "entity_key": entity_key,
            "old_val": old_val_json,
            "new_val": new_val_json,
            "status": status,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class MVCCStore:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._configure_connection(self.conn)
        with self._lock:
            self.conn.executescript(SCHEMA_SQL)
            self.conn.commit()

    @staticmethod
    def _configure_connection(conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")

    def get_journal_mode(self) -> str:
        with self._lock:
            row = self.conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else "unknown"

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ------------------------------------------------------------------
    # Agent registry
    # ------------------------------------------------------------------
    def ensure_agent(self, agent_id: str, parent_agent: str | None = None) -> dict[str, Any]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM agent_branches WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            if row is None:
                self.conn.execute(
                    """
                    INSERT INTO agent_branches (
                      agent_id, parent_agent, branch_id, quarantine_mode,
                      taint_level, taint_sources, read_history, quarantined_at
                    ) VALUES (?, ?, 'main', 'none', 'CLEAN', '[]', '[]', NULL)
                    """,
                    (agent_id, parent_agent),
                )
                self.conn.commit()
                row = self.conn.execute(
                    "SELECT * FROM agent_branches WHERE agent_id = ?", (agent_id,)
                ).fetchone()
            elif parent_agent and not row["parent_agent"]:
                self.conn.execute(
                    "UPDATE agent_branches SET parent_agent = ? WHERE agent_id = ?",
                    (parent_agent, agent_id),
                )
                self.conn.commit()
                row = self.conn.execute(
                    "SELECT * FROM agent_branches WHERE agent_id = ?", (agent_id,)
                ).fetchone()
            return dict(row)

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM agent_branches WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM agent_branches ORDER BY agent_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def update_agent_taint(
        self, agent_id: str, taint_level: str, source_ref: str | None = None
    ) -> None:
        with self._lock:
            agent = self.ensure_agent(agent_id)
            sources = json.loads(agent["taint_sources"])
            if source_ref and source_ref not in sources:
                sources.append(source_ref)
            self.conn.execute(
                """
                UPDATE agent_branches
                SET taint_level = ?, taint_sources = ?
                WHERE agent_id = ?
                """,
                (taint_level, json.dumps(sources), agent_id),
            )
            self.conn.commit()

    def append_read_history(self, agent_id: str, dep_ref: str, max_items: int = 50) -> None:
        with self._lock:
            agent = self.ensure_agent(agent_id)
            history = json.loads(agent["read_history"])
            if dep_ref not in history:
                history.append(dep_ref)
            if len(history) > max_items:
                history = history[-max_items:]
            self.conn.execute(
                "UPDATE agent_branches SET read_history = ? WHERE agent_id = ?",
                (json.dumps(history), agent_id),
            )
            self.conn.commit()

    def set_agent_quarantine(
        self, agent_id: str, branch_id: str, mode: str, quarantined_at: int
    ) -> None:
        with self._lock:
            self.ensure_agent(agent_id)
            self.conn.execute(
                """
                UPDATE agent_branches
                SET branch_id = ?, quarantine_mode = ?, quarantined_at = ?
                WHERE agent_id = ?
                """,
                (branch_id, mode, quarantined_at, agent_id),
            )
            self.conn.commit()

    # ------------------------------------------------------------------
    # State KV (Copy-on-Write by branch_id)
    # ------------------------------------------------------------------
    def get_current_state(self, entity_key: str, branch_id: str = "main") -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                """
                SELECT entity_key, branch_id, version, value_json, op_id
                FROM state_kv
                WHERE entity_key = ? AND branch_id IN (?, 'main')
                ORDER BY CASE WHEN branch_id = ? THEN 0 ELSE 1 END, version DESC
                LIMIT 1
                """,
                (entity_key, branch_id, branch_id),
            ).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["value"] = json.loads(data["value_json"])
            return data

    def write_state(
        self, entity_key: str, branch_id: str, value: Any, op_id: str
    ) -> dict[str, Any]:
        with self._lock:
            row = self.conn.execute(
                """
                SELECT MAX(version) AS max_v
                FROM state_kv
                WHERE entity_key = ? AND branch_id = ?
                """,
                (entity_key, branch_id),
            ).fetchone()
            next_version = (row["max_v"] or 0) + 1
            if branch_id != "main" and row["max_v"] is None:
                main_row = self.conn.execute(
                    """
                    SELECT MAX(version) AS max_v
                    FROM state_kv
                    WHERE entity_key = ? AND branch_id = 'main'
                    """,
                    (entity_key,),
                ).fetchone()
                next_version = (main_row["max_v"] or 0) + 1
            value_json = json.dumps(value)
            self.conn.execute(
                """
                INSERT INTO state_kv (entity_key, branch_id, version, value_json, op_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (entity_key, branch_id, next_version, value_json, op_id),
            )
            self.conn.commit()
            return {
                "entity_key": entity_key,
                "branch_id": branch_id,
                "version": next_version,
                "value": value,
                "value_json": value_json,
                "op_id": op_id,
            }

    def get_all_main_heads(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT s.entity_key, s.branch_id, s.version, s.value_json, s.op_id
                FROM state_kv s
                INNER JOIN (
                    SELECT entity_key, MAX(version) AS max_v
                    FROM state_kv
                    WHERE branch_id = 'main'
                    GROUP BY entity_key
                ) latest
                ON s.entity_key = latest.entity_key
                AND s.version = latest.max_v
                WHERE s.branch_id = 'main'
                """
            ).fetchall()
            out: dict[str, dict[str, Any]] = {}
            for r in rows:
                d = dict(r)
                d["value"] = json.loads(d["value_json"])
                out[d["entity_key"]] = d
            return out

    # ------------------------------------------------------------------
    # Op Log (SHA-256 hash-chained)
    # ------------------------------------------------------------------
    def _get_head_hash(self) -> str:
        row = self.conn.execute(
            "SELECT entry_hash FROM op_log WHERE status != 'PENDING' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row and row["entry_hash"]:
            return str(row["entry_hash"])
        return "0" * 64

    def create_pending_op(
        self,
        *,
        op_id: str,
        ts_ms: int,
        agent_id: str,
        parent_call_id: str | None,
        root_task_id: str | None,
        branch_id: str,
        tool_name: str,
        tool_class: str,
        op_type: str,
        entity_key: str | None,
        args: dict[str, Any],
        old_val: Any = None,
        read_deps: list[str] | None = None,
        provenance: str = "TRUSTED",
        compensate: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            args_json = json.dumps(args, sort_keys=True)
            old_val_json = json.dumps(old_val) if old_val is not None else None
            read_deps_json = json.dumps(read_deps or [])
            compensate_json = json.dumps(compensate) if compensate is not None else None
            idem = idempotency_key or op_id
            self.conn.execute(
                """
                INSERT INTO op_log (
                  op_id, ts_ms, agent_id, parent_call_id, root_task_id, branch_id,
                  tool_name, tool_class, op_type, entity_key, args_json,
                  old_val_json, new_val_json, delta_val_json, read_deps_json,
                  provenance, compensate_json, idempotency_key, status,
                  monitor_flag, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, 'PENDING', NULL, '', '')
                """,
                (
                    op_id,
                    ts_ms,
                    agent_id,
                    parent_call_id,
                    root_task_id,
                    branch_id,
                    tool_name,
                    tool_class,
                    op_type,
                    entity_key,
                    args_json,
                    old_val_json,
                    read_deps_json,
                    provenance,
                    compensate_json,
                    idem,
                ),
            )
            self.conn.commit()
            return self.get_op(op_id)  # type: ignore[return-value]

    def finalize_op(
        self,
        op_id: str,
        *,
        status: str,
        branch_id: str | None = None,
        new_val: Any = None,
        delta_val: Any = None,
        read_deps: list[str] | None = None,
        provenance: str | None = None,
        compensate: dict[str, Any] | None = None,
        monitor_flag: dict[str, Any] | list[str] | str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM op_log WHERE op_id = ?", (op_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown op_id: {op_id}")
            eff_branch = branch_id if branch_id is not None else row["branch_id"]
            new_val_json = json.dumps(new_val) if new_val is not None else row["new_val_json"]
            delta_val_json = (
                json.dumps(delta_val) if delta_val is not None else row["delta_val_json"]
            )
            read_deps_json = (
                json.dumps(read_deps) if read_deps is not None else row["read_deps_json"]
            )
            eff_prov = provenance if provenance is not None else row["provenance"]
            comp_json = (
                json.dumps(compensate) if compensate is not None else row["compensate_json"]
            )
            if monitor_flag is None:
                flag_str = row["monitor_flag"]
            elif isinstance(monitor_flag, str):
                flag_str = monitor_flag
            else:
                flag_str = json.dumps(monitor_flag)

            prev_hash = self._get_head_hash()
            entry_hash = compute_entry_hash(
                op_id=op_id,
                ts_ms=row["ts_ms"],
                agent_id=row["agent_id"],
                branch_id=eff_branch,
                tool_name=row["tool_name"],
                entity_key=row["entity_key"],
                old_val_json=row["old_val_json"],
                new_val_json=new_val_json,
                status=status,
                prev_hash=prev_hash,
            )
            self.conn.execute(
                """
                UPDATE op_log
                SET branch_id = ?, new_val_json = ?, delta_val_json = ?,
                    read_deps_json = ?, provenance = ?, compensate_json = ?,
                    status = ?, monitor_flag = ?, prev_hash = ?, entry_hash = ?
                WHERE op_id = ?
                """,
                (
                    eff_branch,
                    new_val_json,
                    delta_val_json,
                    read_deps_json,
                    eff_prov,
                    comp_json,
                    status,
                    flag_str,
                    prev_hash,
                    entry_hash,
                    op_id,
                ),
            )
            self.conn.commit()
            return self.get_op(op_id)  # type: ignore[return-value]

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM op_log WHERE op_id = ?", (op_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_ops(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if limit is not None:
                rows = self.conn.execute(
                    "SELECT * FROM op_log ORDER BY seq DESC LIMIT ?", (limit,)
                ).fetchall()
                return [dict(r) for r in reversed(rows)]
            rows = self.conn.execute("SELECT * FROM op_log ORDER BY seq ASC").fetchall()
            return [dict(r) for r in rows]

    def verify_hash_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM op_log WHERE status != 'PENDING' ORDER BY seq ASC"
            ).fetchall()
            has_rewind = any(r["op_type"] == "REWIND" for r in rows)
            prev_hash = "0" * 64
            valid = True
            for r in rows:
                if r["prev_hash"] != prev_hash:
                    valid = False
                    break
                expected = compute_entry_hash(
                    op_id=r["op_id"],
                    ts_ms=r["ts_ms"],
                    agent_id=r["agent_id"],
                    branch_id=r["branch_id"],
                    tool_name=r["tool_name"],
                    entity_key=r["entity_key"],
                    old_val_json=r["old_val_json"],
                    new_val_json=r["new_val_json"],
                    status=r["status"],
                    prev_hash=prev_hash,
                )
                if r["entry_hash"] != expected:
                    # Allow REVERTED ops if accompanied by a REWIND audit entry
                    matched_prior = False
                    if r["status"] == "REVERTED" and has_rewind:
                        for prior_status in ("COMMITTED", "SHADOW", "ESCROWED"):
                            alt = compute_entry_hash(
                                op_id=r["op_id"],
                                ts_ms=r["ts_ms"],
                                agent_id=r["agent_id"],
                                branch_id=r["branch_id"],
                                tool_name=r["tool_name"],
                                entity_key=r["entity_key"],
                                old_val_json=r["old_val_json"],
                                new_val_json=r["new_val_json"],
                                status=prior_status,
                                prev_hash=prev_hash,
                            )
                            if r["entry_hash"] == alt:
                                matched_prior = True
                                break
                    if not matched_prior:
                        valid = False
                        break
                prev_hash = r["entry_hash"]
            return {
                "hash_chain_valid": valid,
                "total_ops_verified": len(rows),
                "head_hash": prev_hash,
            }
