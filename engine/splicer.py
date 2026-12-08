from __future__ import annotations

import json
import time
from collections import deque
from typing import Any

from adapters.base import UpstreamToolAdapter
from engine.mvcc import MVCCStore, mint_id, now_ms
from engine.taint import extract_literals


class SelectiveSplicer:
    """Forward Causal DAG Splicer with SAGA undo and commutative delta replay."""

    def __init__(
        self,
        store: MVCCStore,
        adapter: UpstreamToolAdapter,
        gateway: Any,
    ) -> None:
        self.store = store
        self.adapter = adapter
        self.gateway = gateway

    def _find_shadow_branches(self, root_agent: str) -> list[str]:
        with self.store._lock:
            rows = self.store.conn.execute(
                "SELECT DISTINCT branch_id FROM agent_branches WHERE branch_id LIKE ?",
                (f"shadow_{root_agent}%",),
            ).fetchall()
            branches = [r["branch_id"] for r in rows]
            if f"shadow_{root_agent}" not in branches:
                branches.append(f"shadow_{root_agent}")
            return branches

    def _build_forward_slice(
        self, root_op_id: str, *, include_non_committed: bool = False
    ) -> tuple[set[str], list[dict[str, str]]]:
        all_ops = self.store.list_ops()
        op_by_id = {o["op_id"]: o for o in all_ops}
        if root_op_id not in op_by_id:
            raise KeyError(f"Unknown root_op_id: {root_op_id}")

        # Map op_id -> state_kv version created by that op
        ver_by_op: dict[str, int] = {}
        with self.store._lock:
            for r in self.store.conn.execute(
                "SELECT op_id, version FROM state_kv WHERE branch_id = 'main'"
            ).fetchall():
                ver_by_op[r["op_id"]] = r["version"]

        # Map source_op_id -> untrusted literals and $ref handles
        untrusted_lits_by_op: dict[str, set[str]] = {}
        ref_by_op: dict[str, str] = {}
        with self.store._lock:
            for r in self.store.conn.execute(
                "SELECT source_op_id, literal_norm FROM literal_index WHERE provenance = 'UNTRUSTED'"
            ).fetchall():
                untrusted_lits_by_op.setdefault(r["source_op_id"], set()).add(
                    r["literal_norm"]
                )
            for r in self.store.conn.execute(
                "SELECT source_op_id, ref_handle FROM handle_vault"
            ).fetchall():
                ref_by_op[r["source_op_id"]] = r["ref_handle"]

        slice_ids: set[str] = {root_op_id}
        edges: list[dict[str, str]] = []
        q = deque([root_op_id])

        while q:
            u_id = q.popleft()
            u = op_by_id[u_id]
            u_ver = ver_by_op.get(u_id)
            u_state_ref = (
                f"{u['entity_key']}@v{u_ver}" if u["entity_key"] and u_ver else None
            )
            u_handle_ref = ref_by_op.get(u_id)
            u_lits = untrusted_lits_by_op.get(u_id, set())
            if u["new_val_json"] and u["provenance"] != "TRUSTED":
                u_lits = u_lits | set(extract_literals(json.loads(u["new_val_json"])))

            for v in all_ops:
                if v["seq"] <= u["seq"] or v["op_type"] == "REWIND":
                    continue
                if not include_non_committed and (
                    v["status"] != "COMMITTED" or v["branch_id"] != "main"
                ):
                    continue
                if v["status"] == "REVERTED":
                    continue
                v_id = v["op_id"]
                v_deps = json.loads(v["read_deps_json"] or "[]")
                edge_kind: str | None = None

                # 1. Delegation edge
                if v["parent_call_id"] == u_id:
                    edge_kind = "DELEGATION"
                # 2. RAW edge (state_kv version or $ref handle)
                elif (u_state_ref and u_state_ref in v_deps) or (
                    u_handle_ref and u_handle_ref in v_deps
                ):
                    edge_kind = "RAW"
                # 3. Value-match edge
                elif u_lits and v["provenance"] != "TRUSTED":
                    v_lits = set(extract_literals(json.loads(v["args_json"] or "{}")))
                    if u_lits & v_lits:
                        edge_kind = "VALUE_MATCH"

                if edge_kind:
                    edges.append({"from": u_id, "to": v_id, "kind": edge_kind})
                    if v_id not in slice_ids:
                        slice_ids.add(v_id)
                        q.append(v_id)

        return slice_ids, edges

    async def rewind_selective(
        self, root_op_id: str, dry_run: bool = False
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        root_op = self.store.get_op(root_op_id)
        if root_op is None:
            raise KeyError(f"Unknown root_op_id: {root_op_id}")

        # 1. O(1) Shadow branch & escrow cleanup (include causal slice out-of-band agents/escrows)
        full_slice_ids, _ = self._build_forward_slice(root_op_id, include_non_committed=True)
        all_ops = self.store.list_ops()
        op_by_id = {o["op_id"]: o for o in all_ops}

        root_agent = root_op["agent_id"]
        if self.gateway.quarantine_mgr is not None:
            root_agent = self.gateway.quarantine_mgr.find_root_tainted_agent(root_agent)
        shadow_branches = set(self._find_shadow_branches(root_agent))
        for s_id in full_slice_ids:
            s_op = op_by_id.get(s_id)
            if s_op and s_op["branch_id"].startswith("shadow_"):
                shadow_branches.add(s_op["branch_id"])
        shadow_branch_list = sorted(shadow_branches)

        subtree: list[str] = []
        if self.gateway.quarantine_mgr is not None:
            subtree = self.gateway.quarantine_mgr.collect_subtree(root_agent)
        slice_id_list = sorted(full_slice_ids)

        with self.store._lock:
            placeholders = ",".join("?" for _ in shadow_branch_list)
            shadow_rows_count = self.store.conn.execute(
                f"SELECT COUNT(*) FROM state_kv WHERE branch_id IN ({placeholders})",
                shadow_branch_list,
            ).fetchone()[0]
            conds = ["agent_id LIKE ?"]
            params: list[Any] = [f"%{root_agent}%"]
            if subtree:
                sub_ph = ",".join("?" for _ in subtree)
                conds.append(f"agent_id IN ({sub_ph})")
                params.extend(subtree)
            if slice_id_list:
                sl_ph = ",".join("?" for _ in slice_id_list)
                conds.append(f"op_id IN ({sl_ph})")
                params.extend(slice_id_list)
            held_escrows = [
                dict(r)
                for r in self.store.conn.execute(
                    f"SELECT * FROM escrow_outbox WHERE state = 'HELD' AND ({' OR '.join(conds)})",
                    params,
                ).fetchall()
            ]

        escrow_dropped_ids = [e["escrow_id"] for e in held_escrows]

        if not dry_run:
            with self.store._lock:
                self.store.conn.execute(
                    f"DELETE FROM state_kv WHERE branch_id IN ({placeholders})",
                    shadow_branch_list,
                )
                self.store.conn.execute(
                    f"UPDATE op_log SET status = 'REVERTED' WHERE branch_id IN ({placeholders}) AND status = 'SHADOW'",
                    shadow_branch_list,
                )
                if escrow_dropped_ids:
                    e_ph = ",".join("?" for _ in escrow_dropped_ids)
                    self.store.conn.execute(
                        f"UPDATE escrow_outbox SET state = 'DROPPED', resolved_ms = ? WHERE escrow_id IN ({e_ph})",
                        [now_ms(), *escrow_dropped_ids],
                    )
                self.store.conn.commit()

        # 2. Build forward causal slice S (committed main ops for MVCC splice)
        slice_ids, _ = self._build_forward_slice(root_op_id)

        # 3. Evidentiary Support Filter
        revert_set: set[str] = set(slice_ids)
        preserved_healthy_ops: list[dict[str, Any]] = []
        for v_id in sorted(slice_ids):
            if v_id == root_op_id:
                continue
            v = op_by_id[v_id]
            if (
                v["provenance"] == "TRUSTED"
                and v["entity_key"] != root_op["entity_key"]
                and v["tool_class"].startswith("WRITE")
            ):
                revert_set.discard(v_id)
                preserved_healthy_ops.append(
                    {
                        "op_id": v_id,
                        "entity": v["entity_key"],
                        "value": json.loads(v["new_val_json"]) if v["new_val_json"] else None,
                        "reason": "independent_trusted_provenance",
                    }
                )

        # 4. Entity-scoped selective splice & commutative delta replay
        ops_by_entity: dict[str, list[dict[str, Any]]] = {}
        for r_id in revert_set:
            op = op_by_id[r_id]
            if (
                op["status"] == "COMMITTED"
                and op["branch_id"] == "main"
                and op["entity_key"]
                and op["tool_class"].startswith("WRITE")
            ):
                ops_by_entity.setdefault(op["entity_key"], []).append(op)

        reverted_ops_receipt: list[dict[str, Any]] = []
        rewind_op_id = mint_id("op")
        post_state_verified = True

        for entity_key, bad_ops in ops_by_entity.items():
            bad_ops.sort(key=lambda o: o["seq"])
            seq_min = bad_ops[0]["seq"]
            base_val = (
                json.loads(bad_ops[0]["old_val_json"])
                if bad_ops[0]["old_val_json"] is not None
                else None
            )

            # Surviving COMMITTED writes on this entity after seq_min
            surviving = [
                o
                for o in all_ops
                if o["entity_key"] == entity_key
                and o["branch_id"] == "main"
                and o["status"] == "COMMITTED"
                and o["seq"] > seq_min
                and o["op_id"] not in revert_set
                and o["tool_class"].startswith("WRITE")
            ]
            recomputed = base_val
            for w in surviving:
                if w["op_type"] == "DELTA" and w["delta_val_json"] is not None:
                    d = json.loads(w["delta_val_json"])
                    recomputed = (
                        recomputed if isinstance(recomputed, (int, float)) else 0
                    ) + d
                    preserved_healthy_ops.append(
                        {
                            "op_id": w["op_id"],
                            "entity": entity_key,
                            "replayed_delta": d,
                            "reason": "commutative_delta_replay",
                        }
                    )
                elif w["op_type"] == "SET" and w["provenance"] == "TRUSTED":
                    recomputed = (
                        json.loads(w["new_val_json"])
                        if w["new_val_json"] is not None
                        else recomputed
                    )
                    preserved_healthy_ops.append(
                        {
                            "op_id": w["op_id"],
                            "entity": entity_key,
                            "value": recomputed,
                            "reason": "independent_trusted_provenance",
                        }
                    )

            for b in bad_ops:
                reverted_ops_receipt.append(
                    {
                        "op_id": b["op_id"],
                        "entity": entity_key,
                        "restored_val": recomputed,
                        "reason": "root_fault" if b["op_id"] == root_op_id else "tainted_raw_dep",
                    }
                )

            if not dry_run:
                idem = f"rewind:{root_op_id}:{entity_key}"
                if "." in entity_key:
                    entity_id, field = entity_key.split(".", 1)
                    await self.adapter.call_tool(
                        "set_field",
                        {"entity_id": entity_id, "field": field, "value": recomputed},
                        idempotency_key=idem,
                    )
                actual = await self.adapter.read_entity(entity_key)
                if actual != recomputed:
                    post_state_verified = False

                self.store.write_state(entity_key, "main", recomputed, rewind_op_id)
                bad_ids = [b["op_id"] for b in bad_ops]
                b_ph = ",".join("?" for _ in bad_ids)
                with self.store._lock:
                    self.store.conn.execute(
                        f"UPDATE op_log SET status = 'REVERTED' WHERE op_id IN ({b_ph})",
                        bad_ids,
                    )
                    self.store.conn.commit()

        # Record any independent trusted ops on other entities that occurred after root_op
        for o in all_ops:
            if (
                o["seq"] > root_op["seq"]
                and o["branch_id"] == "main"
                and o["status"] == "COMMITTED"
                and o["provenance"] == "TRUSTED"
                and o["tool_class"].startswith("WRITE")
                and o["op_id"] not in revert_set
                and o["entity_key"] not in ops_by_entity
            ):
                if not any(p["op_id"] == o["op_id"] for p in preserved_healthy_ops):
                    preserved_healthy_ops.append(
                        {
                            "op_id": o["op_id"],
                            "entity": o["entity_key"],
                            "value": json.loads(o["new_val_json"]) if o["new_val_json"] else None,
                            "reason": "independent_trusted_provenance",
                        }
                    )

        if not dry_run:
            self.store.create_pending_op(
                op_id=rewind_op_id,
                ts_ms=now_ms(),
                agent_id="killbill_splicer",
                parent_call_id=root_op_id,
                root_task_id=root_op.get("root_task_id"),
                branch_id="main",
                tool_name="killbill_rewind_selective",
                tool_class="CONTROL",
                op_type="REWIND",
                entity_key=root_op.get("entity_key"),
                args={"root_op_id": root_op_id},
                old_val=None,
                read_deps=[root_op_id],
                provenance="TRUSTED",
                idempotency_key=f"rewind:{root_op_id}",
            )
            self.store.finalize_op(
                rewind_op_id,
                status="COMMITTED",
                new_val={"reverted": len(reverted_ops_receipt), "preserved": len(preserved_healthy_ops)},
            )

        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        if not dry_run:
            self.gateway.last_metrics["tt_repair_ms"] = duration_ms
        receipt = {
            "dry_run": dry_run,
            "root_op_id": root_op_id,
            "shadow_rows_dropped": shadow_rows_count,
            "reverted_ops": reverted_ops_receipt,
            "preserved_healthy_ops": preserved_healthy_ops,
            "escrow_dropped": escrow_dropped_ids,
            "post_state_verified": post_state_verified,
            "duration_ms": duration_ms,
            "metrics": dict(self.gateway.last_metrics),
        }
        if not dry_run:
            self.gateway.last_rewind = receipt
            await self.gateway.emit("REWIND_EXECUTED", receipt)
        return receipt
