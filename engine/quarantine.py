from __future__ import annotations

import json
from collections import deque
from typing import Any

from engine.mvcc import MVCCStore, mint_id, now_ms


class QuarantineManager:
    """Copy-on-Write shadow branch quarantine and Write-Ahead Escrow outbox."""

    def __init__(self, store: MVCCStore, gateway: Any) -> None:
        self.store = store
        self.gateway = gateway

    def find_root_tainted_agent(self, agent_id: str) -> str:
        """Walk parent_agent / parent_call_id upward to find root tainted principal."""
        visited: set[str] = set()
        current = agent_id
        while current and current not in visited:
            visited.add(current)
            row = self.store.get_agent(current)
            if not row or not row.get("parent_agent"):
                break
            parent_id = row["parent_agent"]
            parent_row = self.store.get_agent(parent_id)
            if parent_row and parent_row.get("taint_level") == "TAINTED":
                current = parent_id
            else:
                break
        return current

    def collect_subtree(self, root_agent: str) -> list[str]:
        """BFS downward over agent_branches.parent_agent and op_log.parent_call_id."""
        agents = self.store.list_agents()
        children_map: dict[str, list[str]] = {}
        for a in agents:
            p = a.get("parent_agent")
            if p:
                children_map.setdefault(p, []).append(a["agent_id"])

        # Also check op_log delegation links
        with self.store._lock:
            rows = self.store.conn.execute(
                """
                SELECT DISTINCT child.agent_id AS child_agent, parent.agent_id AS parent_agent
                FROM op_log child
                JOIN op_log parent ON child.parent_call_id = parent.op_id
                """
            ).fetchall()
            for r in rows:
                children_map.setdefault(r["parent_agent"], []).append(r["child_agent"])

        subtree: list[str] = []
        seen: set[str] = set()
        q = deque([root_agent])
        while q:
            curr = q.popleft()
            if curr in seen:
                continue
            seen.add(curr)
            subtree.append(curr)
            for nxt in children_map.get(curr, []):
                if nxt not in seen:
                    q.append(nxt)
        return subtree

    async def quarantine_subtree(
        self,
        *,
        agent_id: str,
        mode: str = "shadow",
        cascade: bool = True,
        reason: str = "policy",
    ) -> dict[str, Any]:
        root_agent = self.find_root_tainted_agent(agent_id)
        targets = self.collect_subtree(root_agent) if cascade else [agent_id]
        branch_id = f"shadow_{root_agent}"
        ts = now_ms()

        for target in targets:
            self.store.set_agent_quarantine(target, branch_id, mode, ts)

        all_agents = [a["agent_id"] for a in self.store.list_agents()]
        healthy = [a for a in all_agents if a not in targets]

        payload = {
            "quarantined_agents": targets,
            "branch_id": branch_id,
            "mode": mode,
            "quarantined_at_ms": ts,
            "healthy_agents_running": healthy,
            "reason": reason,
        }
        await self.gateway.emit("AGENT_QUARANTINED", payload)
        return payload

    async def hold_in_escrow(
        self,
        *,
        op_id: str,
        agent_id: str,
        branch_id: str,
        tool_name: str,
        args: dict[str, Any],
        provenance: str,
        reason: str,
        edges: list[dict[str, str]],
    ) -> dict[str, Any]:
        escrow_id = mint_id("esc")
        ts = now_ms()
        with self.store._lock:
            self.store.conn.execute(
                """
                INSERT INTO escrow_outbox (
                  escrow_id, op_id, agent_id, tool_name, args_json, reason, state, created_ms, resolved_ms
                ) VALUES (?, ?, ?, ?, ?, ?, 'HELD', ?, NULL)
                """,
                (escrow_id, op_id, agent_id, tool_name, json.dumps(args), reason, ts),
            )
            self.store.conn.commit()

        self.store.finalize_op(
            op_id,
            status="ESCROWED",
            branch_id=branch_id,
            new_val={"escrow_id": escrow_id, "status": "HELD"},
            provenance=provenance,
            monitor_flag=reason,
        )
        await self.gateway.emit(
            "ESCROW_HELD",
            {
                "escrow_id": escrow_id,
                "op_id": op_id,
                "agent_id": agent_id,
                "branch_id": branch_id,
                "tool_name": tool_name,
                "args": args,
                "reason": reason,
                "status": "ESCROWED",
                "edges": edges,
            },
        )
        return {
            "status": "queued_for_settlement",
            "escrow_id": escrow_id,
            "reason": reason,
        }

    async def handle_quarantined_write(
        self,
        *,
        op_id: str,
        agent_id: str,
        branch_id: str,
        q_mode: str,
        tool_name: str,
        entity_key: str | None,
        new_val: Any,
        delta_val: Any,
        provenance: str,
        monitor_flags: list[str],
        edges: list[dict[str, str]],
    ) -> dict[str, Any]:
        if q_mode == "block":
            self.store.finalize_op(
                op_id,
                status="REVERTED",
                branch_id=branch_id,
                new_val=new_val,
                delta_val=delta_val,
                provenance=provenance,
                monitor_flag=monitor_flags or ["QUARANTINE_BLOCK"],
            )
            await self.gateway.emit(
                "ALERT_RAISED",
                {
                    "op_id": op_id,
                    "agent_id": agent_id,
                    "branch_id": branch_id,
                    "entity_key": entity_key,
                    "tool_name": tool_name,
                    "provenance": provenance,
                    "status": "REVERTED",
                    "reason": "quarantine_block",
                    "edges": edges,
                },
            )
            raise PermissionError(
                f"Blocked write by quarantined agent '{agent_id}' (mode=block)"
            )

        # Shadow mode: commit only to shadow_<root_agent> branch in state_kv
        if entity_key:
            self.store.write_state(entity_key, branch_id, new_val, op_id)

        self.store.finalize_op(
            op_id,
            status="SHADOW",
            branch_id=branch_id,
            new_val=new_val,
            delta_val=delta_val,
            provenance=provenance,
            monitor_flag=monitor_flags or ["QUARANTINE_SHADOW"],
        )
        await self.gateway.emit(
            "OP_LOGGED",
            {
                "op_id": op_id,
                "agent_id": agent_id,
                "branch_id": branch_id,
                "entity_key": entity_key,
                "tool_name": tool_name,
                "provenance": provenance,
                "status": "SHADOW",
                "edges": edges,
            },
        )
        return {"ok": True, "value": new_val, "_shadow_branch": branch_id}
