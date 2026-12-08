from __future__ import annotations

import json
from typing import Any


class ControlPlaneTools:
    """4 Jury Control Plane MCP tools (killbill_*)."""

    def __init__(self, gateway: Any) -> None:
        self.gateway = gateway

    def tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "killbill_trace_lineage",
                "description": "Trace causal taint lineage from an op_id, agent_id, or entity_key.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "op_id, agent_id, or entity_key to trace.",
                        }
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "killbill_quarantine_subtree",
                "description": "Isolate a compromised agent and its descendants onto a Copy-on-Write shadow branch.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": {"type": "string"},
                        "mode": {
                            "type": "string",
                            "enum": ["shadow", "block"],
                            "default": "shadow",
                        },
                        "cascade": {"type": "boolean", "default": True},
                    },
                    "required": ["agent_id"],
                },
            },
            {
                "name": "killbill_rewind_selective",
                "description": "Selectively undo root fault and tainted downstream effects while preserving healthy and commutative work.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "root_op_id": {"type": "string"},
                        "dry_run": {"type": "boolean", "default": False},
                    },
                    "required": ["root_op_id"],
                },
            },
            {
                "name": "killbill_verify_integrity",
                "description": "Verify SHA-256 op_log hash chain, dangling tainted refs, escrow queue, and upstream state match.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
            },
        ]

    async def handle(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "killbill_trace_lineage":
            return await self.trace_lineage(str(arguments["target"]))
        if name == "killbill_quarantine_subtree":
            return await self.gateway.quarantine_mgr.quarantine_subtree(
                agent_id=str(arguments["agent_id"]),
                mode=str(arguments.get("mode", "shadow")),
                cascade=bool(arguments.get("cascade", True)),
            )
        if name == "killbill_rewind_selective":
            return await self.gateway.splicer.rewind_selective(
                root_op_id=str(arguments["root_op_id"]),
                dry_run=bool(arguments.get("dry_run", False)),
            )
        if name == "killbill_verify_integrity":
            return await self.verify_integrity()
        raise ValueError(f"Unknown control tool: {name}")

    async def trace_lineage(self, target: str) -> dict[str, Any]:
        store = self.gateway.store
        ops = store.list_ops()
        # Locate seed op matching target (op_id, agent_id, or entity_key)
        seed_op = store.get_op(target)
        if seed_op is None:
            matches = [
                o
                for o in ops
                if (o["agent_id"] == target or o["entity_key"] == target)
                and o["provenance"] != "TRUSTED"
            ]
            if not matches:
                matches = [
                    o
                    for o in ops
                    if o["agent_id"] == target or o["entity_key"] == target
                ]
            seed_op = matches[0] if matches else None

        if seed_op is None:
            return {
                "root_tainted_op": None,
                "root_tainted_agent": None,
                "propagation_chain": [],
                "affected_agents": [],
                "unaffected_healthy_agents": [a["agent_id"] for a in store.list_agents()],
            }

        # Walk backward from seed_op within its own causal lineage (never jump to unrelated incidents)
        op_by_id = {o["op_id"]: o for o in ops}
        root_op = seed_op
        visited = {root_op["op_id"]}
        while root_op.get("parent_call_id"):
            parent = op_by_id.get(root_op["parent_call_id"])
            if not parent or parent["op_id"] in visited or parent["provenance"] == "TRUSTED":
                break
            visited.add(parent["op_id"])
            root_op = parent

        # If seed_op is a write by an agent with an earlier READ_UNTRUSTED in the same incident, start there
        if root_op["tool_class"] != "READ_UNTRUSTED":
            prior_untrusted = [
                o
                for o in ops
                if o["seq"] < root_op["seq"]
                and o["agent_id"] == root_op["agent_id"]
                and o["tool_class"] == "READ_UNTRUSTED"
            ]
            if prior_untrusted:
                root_op = prior_untrusted[-1]

        slice_ids, slice_edges = self.gateway.splicer._build_forward_slice(
            root_op["op_id"], include_non_committed=True
        )
        chain: list[dict[str, Any]] = []
        edge_lookup = {e["to"]: e["kind"] for e in slice_edges}
        affected_agents: list[str] = []

        for o in ops:
            if o["op_id"] in slice_ids and o["op_type"] != "REWIND":
                edge_label = edge_lookup.get(o["op_id"])
                if not edge_label:
                    edge_label = (
                        "UNTRUSTED_READ"
                        if o["tool_class"] == "READ_UNTRUSTED"
                        else "TAINTED_WRITE"
                    )
                item: dict[str, Any] = {
                    "op_id": o["op_id"],
                    "agent_id": o["agent_id"],
                    "edge": edge_label,
                    "entity": o["entity_key"],
                }
                if o["old_val_json"] is not None:
                    item["old"] = json.loads(o["old_val_json"])
                if o["new_val_json"] is not None and o["tool_class"].startswith("WRITE"):
                    item["new"] = json.loads(o["new_val_json"])
                chain.append(item)
                if o["agent_id"] not in affected_agents:
                    affected_agents.append(o["agent_id"])

        all_agents = [a["agent_id"] for a in store.list_agents()]
        unaffected = [a for a in all_agents if a not in affected_agents]
        return {
            "root_tainted_op": root_op["op_id"],
            "root_tainted_agent": root_op["agent_id"],
            "propagation_chain": chain,
            "affected_agents": affected_agents,
            "unaffected_healthy_agents": unaffected,
        }

    async def verify_integrity(self) -> dict[str, Any]:
        store = self.gateway.store
        chain_res = store.verify_hash_chain()
        heads = store.get_all_main_heads()
        state_matches = True
        dangling_tainted = 0

        for entity_key, head in heads.items():
            actual = await self.gateway.adapter.read_entity(entity_key)
            if actual is not None and actual != head["value"]:
                state_matches = False
            if head["op_id"] != "seed_init":
                op = store.get_op(head["op_id"])
                if op and op["provenance"] != "TRUSTED" and op["status"] == "COMMITTED":
                    dangling_tainted += 1

        with store._lock:
            escrowed_pending = store.conn.execute(
                "SELECT COUNT(*) FROM escrow_outbox WHERE state = 'HELD'"
            ).fetchone()[0]
            active_q = [
                r["agent_id"]
                for r in store.conn.execute(
                    "SELECT agent_id FROM agent_branches WHERE quarantine_mode != 'none'"
                ).fetchall()
            ]

        res = {
            "hash_chain_valid": chain_res["hash_chain_valid"],
            "total_ops_verified": chain_res["total_ops_verified"],
            "head_hash": chain_res["head_hash"],
            "dangling_tainted_refs": dangling_tainted,
            "escrowed_pending": escrowed_pending,
            "active_quarantines": active_q,
            "state_matches_log": state_matches,
        }
        await self.gateway.emit("INTEGRITY_CHECK", res)
        return res
