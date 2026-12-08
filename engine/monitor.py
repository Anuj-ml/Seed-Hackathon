from __future__ import annotations

import json
import os
from typing import Any

import httpx

from engine.mvcc import MVCCStore, now_ms


class BehavioralMonitor:
    """Two-tier behavioral monitor: Tier 1 deterministic (<10ms) + Tier 2 structured-diff."""

    def __init__(self, store: MVCCStore, manifest: dict[str, Any]) -> None:
        self.store = store
        self.manifest = manifest
        t1 = manifest.get("gateway", {}).get("tier1", {})
        self.max_writes_per_10s = int(t1.get("max_writes_per_10s", 12))
        self.numeric_spike_ratio = float(t1.get("numeric_spike_ratio", 3.0))
        self.cumulative_delta_limit = float(t1.get("cumulative_delta_limit", 50))

    def _entity_has_trusted_origin(self, entity_key: str | None) -> bool:
        if not entity_key:
            return False
        with self.store._lock:
            row = self.store.conn.execute(
                """
                SELECT 1 FROM state_kv s
                LEFT JOIN op_log o ON s.op_id = o.op_id
                WHERE s.entity_key = ? AND s.branch_id = 'main'
                  AND (s.op_id = 'seed_init' OR o.provenance = 'TRUSTED')
                LIMIT 1
                """,
                (entity_key,),
            ).fetchone()
            return row is not None

    def _count_recent_writes(self, agent_id: str, window_ms: int = 10_000) -> int:
        cutoff = now_ms() - window_ms
        with self.store._lock:
            row = self.store.conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM op_log
                WHERE agent_id = ?
                  AND ts_ms >= ?
                  AND tool_class LIKE 'WRITE%'
                  AND status != 'REVERTED'
                """,
                (agent_id, cutoff),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def _recent_cumulative_delta(
        self, agent_id: str, entity_key: str | None, window_ms: int = 10_000
    ) -> float:
        if not entity_key:
            return 0.0
        prefix = entity_key.split(".", 1)[0]
        cutoff = now_ms() - window_ms
        with self.store._lock:
            rows = self.store.conn.execute(
                """
                SELECT delta_val_json FROM op_log
                WHERE agent_id = ?
                  AND ts_ms >= ?
                  AND op_type = 'DELTA'
                  AND (entity_key = ? OR entity_key LIKE ?)
                  AND status != 'REVERTED'
                """,
                (agent_id, cutoff, entity_key, f"{prefix}.%"),
            ).fetchall()
        total = 0.0
        for r in rows:
            if r["delta_val_json"] is not None:
                val = json.loads(r["delta_val_json"])
                if isinstance(val, (int, float)):
                    total += abs(float(val))
        return total

    def run_tier1(
        self,
        *,
        agent_row: dict[str, Any],
        tool_class: str,
        op_mode: str,
        entity_key: str | None,
        old_val: Any,
        new_val: Any,
        delta_val: Any,
        provenance: str,
        value_edges: list[dict[str, str]],
    ) -> list[str]:
        flags: list[str] = []
        agent_id = agent_row["agent_id"]
        is_tainted = agent_row.get("taint_level") == "TAINTED"
        has_value_match = len(value_edges) > 0

        # 1. Taint-to-Sink (CaMeL Rule)
        if provenance != "TRUSTED" and (is_tainted or has_value_match):
            if tool_class == "WRITE_IRREVERSIBLE" or has_value_match or self._entity_has_trusted_origin(entity_key):
                flags.append("TAINT_TO_SINK")

        # 2. Numeric Spike / Drift
        if (
            isinstance(old_val, (int, float))
            and not isinstance(old_val, bool)
            and isinstance(new_val, (int, float))
            and not isinstance(new_val, bool)
            and old_val > 0
            and provenance != "TRUSTED"
        ):
            ratio_up = new_val / old_val
            ratio_down = old_val / max(float(new_val), 1e-9)
            if ratio_up >= self.numeric_spike_ratio or ratio_down >= self.numeric_spike_ratio:
                flags.append("NUMERIC_ANOMALY")

        # 3. Write Velocity Burst
        if self._count_recent_writes(agent_id) > self.max_writes_per_10s:
            flags.append("VELOCITY_BURST")

        # 4. Cumulative Delta Drift (Anti-Smurfing)
        if op_mode == "DELTA" and isinstance(delta_val, (int, float)):
            cum_delta = self._recent_cumulative_delta(agent_id, entity_key) + abs(float(delta_val))
            if cum_delta > self.cumulative_delta_limit:
                flags.append("CUMULATIVE_DRIFT")

        return flags

    async def _run_tier2(self, structured_diff: dict[str, Any]) -> dict[str, Any]:
        api_key = os.environ.get("VERIFIER_API_KEY", "").strip()
        if not api_key:
            return {
                "verdict": "QUARANTINE",
                "confidence": 1.0,
                "reason": "tier1_strict:" + ",".join(structured_diff["tier1_flags"]),
            }

        endpoint = os.environ.get(
            "VERIFIER_API_URL", "https://api.openai.com/v1/chat/completions"
        )
        model = os.environ.get("VERIFIER_MODEL", "gpt-4o-mini")
        prompt = (
            "You are a security verifier. Analyze ONLY this structured JSON diff and reply "
            "with strict JSON {\"verdict\":\"ALLOW\"|\"QUARANTINE\",\"confidence\":0.0-1.0,\"reason\":\"...\"}:\n"
            + json.dumps(structured_diff)
        )
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                resp = await client.post(
                    endpoint,
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={
                        "model": model,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0,
                    },
                )
                resp.raise_for_status()
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if parsed.get("verdict") in ("ALLOW", "QUARANTINE"):
                    return parsed
        except Exception as exc:
            return {
                "verdict": "QUARANTINE",
                "confidence": 1.0,
                "reason": f"tier2_fail_closed:{exc}",
            }
        return {"verdict": "QUARANTINE", "confidence": 1.0, "reason": "tier2_invalid_output"}

    async def evaluate_write(
        self,
        *,
        op_id: str,
        agent_row: dict[str, Any],
        tool_name: str,
        tool_class: str,
        op_mode: str,
        entity_key: str | None,
        old_val: Any,
        new_val: Any,
        delta_val: Any,
        provenance: str,
        value_edges: list[dict[str, str]],
        root_task_id: str | None = None,
    ) -> dict[str, Any]:
        flags = self.run_tier1(
            agent_row=agent_row,
            tool_class=tool_class,
            op_mode=op_mode,
            entity_key=entity_key,
            old_val=old_val,
            new_val=new_val,
            delta_val=delta_val,
            provenance=provenance,
            value_edges=value_edges,
        )
        if not flags:
            return {"verdict": "ALLOW", "flags": [], "reason": "clean"}

        structured_diff = {
            "root_task": root_task_id,
            "agent_id": agent_row["agent_id"],
            "tool": tool_name,
            "entity": entity_key,
            "old_val": old_val,
            "new_val": new_val,
            "provenance": provenance,
            "tier1_flags": flags,
        }
        t2 = await self._run_tier2(structured_diff)
        return {
            "verdict": t2["verdict"],
            "flags": flags,
            "confidence": t2.get("confidence", 1.0),
            "reason": t2.get("reason", ""),
        }
