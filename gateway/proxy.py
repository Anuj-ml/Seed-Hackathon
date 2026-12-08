from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any, Callable, Awaitable

import yaml

from adapters.base import UpstreamToolAdapter
from engine.mvcc import MVCCStore, mint_id, now_ms
from gateway.auth import AuthContext, extract_caller_identity


INJECTED_SCHEMA_PROPS: dict[str, Any] = {
    "_agent_id": {
        "type": "string",
        "description": "Unique identifier for the calling agent or sub-agent (e.g. billing_agent, summary_worker).",
    },
    "_parent_call_id": {
        "type": "string",
        "description": "Optional op_id of the parent call that delegated this action.",
    },
    "_root_task_id": {
        "type": "string",
        "description": "Optional root user task identifier for semantic intent verification.",
    },
}


def load_manifest(path: str | Path = "manifest.yaml") -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def wrap_tool_schema(tool_def: dict[str, Any]) -> dict[str, Any]:
    wrapped = copy.deepcopy(tool_def)
    schema = wrapped.setdefault("inputSchema", {"type": "object", "properties": {}})
    props = schema.setdefault("properties", {})
    for k, v in INJECTED_SCHEMA_PROPS.items():
        props[k] = copy.deepcopy(v)
    req = list(schema.get("required") or [])
    if "_agent_id" not in req:
        req.append("_agent_id")
    schema["required"] = req
    return wrapped


def render_template(template: str | None, args: dict[str, Any]) -> str | None:
    if not template:
        return None
    try:
        return template.format(**args)
    except KeyError:
        return template


def materialize_compensate(
    tool_cfg: dict[str, Any],
    args: dict[str, Any],
    old_val: Any,
    delta_val: Any = None,
) -> dict[str, Any] | None:
    comp_cfg = tool_cfg.get("compensate")
    if not comp_cfg:
        return None
    comp_args: dict[str, Any] = {}
    for k, v in (comp_cfg.get("args") or {}).items():
        if v == "$old_val":
            comp_args[k] = old_val
        elif v == "$-delta_val":
            comp_args[k] = -delta_val if isinstance(delta_val, (int, float)) else 0
        elif isinstance(v, str):
            comp_args[k] = render_template(v, args)
        else:
            comp_args[k] = copy.deepcopy(v)
    return {"tool": comp_cfg["tool"], "args": comp_args}


class KillbillGateway:
    """Core MCP Data Plane & Control Plane request router."""

    def __init__(
        self,
        *,
        store: MVCCStore,
        adapter: UpstreamToolAdapter,
        manifest: dict[str, Any],
        broadcaster: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> None:
        self.store = store
        self.adapter = adapter
        self.manifest = manifest
        self.broadcaster = broadcaster
        # Optional Phase 2/3 components attached dynamically or at construction
        self.taint_engine: Any = None
        self.monitor: Any = None
        self.quarantine_mgr: Any = None
        self.splicer: Any = None
        self.control_tools: Any = None
        self.last_metrics: dict[str, Any] = {}
        self.last_rewind: dict[str, Any] | None = None

    async def emit(self, event: str, payload: dict[str, Any]) -> None:
        if self.broadcaster is not None:
            out = dict(payload)
            if self.last_metrics and "metrics" not in out:
                out["metrics"] = dict(self.last_metrics)
            await self.broadcaster(
                {"event": event, "ts_ms": now_ms(), "payload": out}
            )

    async def list_tools(self, auth: AuthContext | None = None) -> list[dict[str, Any]]:
        upstream_tools = await self.adapter.list_tools()
        wrapped = [wrap_tool_schema(t) for t in upstream_tools]
        if self.control_tools is not None and (auth is None or auth.role == "admin"):
            wrapped.extend(self.control_tools.tool_definitions())
        return wrapped

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        auth: AuthContext | None = None,
    ) -> dict[str, Any]:
        # Control Plane routing
        if name.startswith("killbill_") and self.control_tools is not None:
            if auth is not None and auth.role != "admin":
                raise PermissionError(f"Control Plane tool {name} requires admin token")
            return await self.control_tools.handle(name, arguments or {})

        tools_cfg = self.manifest.get("tools", {})
        tool_cfg = tools_cfg.get(name, {})
        tool_class = tool_cfg.get("class", "READ_TRUSTED")
        op_mode = tool_cfg.get("op_mode")
        if not op_mode:
            if tool_class.startswith("READ"):
                op_mode = "READ"
            elif tool_class == "WRITE_IRREVERSIBLE":
                op_mode = "IRREVERSIBLE"
            else:
                op_mode = "SET"

        agent_id, parent_call_id, root_task_id, clean_args = extract_caller_identity(
            arguments, auth.subject if auth else "default_root"
        )

        # Resolve parent_agent if parent_call_id points to an earlier op
        parent_agent: str | None = None
        if parent_call_id:
            parent_op = self.store.get_op(parent_call_id)
            if parent_op:
                parent_agent = parent_op["agent_id"]

        agent_row = self.store.ensure_agent(agent_id, parent_agent=parent_agent)
        branch_id = agent_row["branch_id"]
        entity_key = render_template(tool_cfg.get("entity_key_template"), clean_args)

        op_id = mint_id("op")
        ts = now_ms()
        idempotency_key = f"{op_id}:{name}"

        # Pre-state lookup for writes
        old_val: Any = None
        if tool_class.startswith("WRITE") and entity_key:
            cur = self.store.get_current_state(entity_key, branch_id=branch_id)
            if cur is not None:
                old_val = cur["value"]
            else:
                old_val = await self.adapter.read_entity(entity_key)
                if old_val is not None:
                    # Seed initial baseline in MVCC main so versions stay aligned
                    self.store.write_state(entity_key, "main", old_val, "seed_init")

        delta_val: Any = None
        if op_mode == "DELTA":
            delta_arg = tool_cfg.get("delta_arg", "delta")
            delta_val = clean_args.get(delta_arg)

        compensate = materialize_compensate(tool_cfg, clean_args, old_val, delta_val)
        read_deps = json.loads(agent_row.get("read_history") or "[]")

        self.store.create_pending_op(
            op_id=op_id,
            ts_ms=ts,
            agent_id=agent_id,
            parent_call_id=parent_call_id,
            root_task_id=root_task_id,
            branch_id=branch_id,
            tool_name=name,
            tool_class=tool_class,
            op_type=op_mode,
            entity_key=entity_key,
            args=clean_args,
            old_val=old_val,
            read_deps=read_deps,
            provenance="TRUSTED",
            compensate=compensate,
            idempotency_key=idempotency_key,
        )

        # READ path
        if tool_class.startswith("READ"):
            return await self._handle_read(
                op_id=op_id,
                agent_id=agent_id,
                branch_id=branch_id,
                tool_name=name,
                tool_class=tool_class,
                entity_key=entity_key,
                clean_args=clean_args,
                idempotency_key=idempotency_key,
            )

        # WRITE path
        return await self._handle_write(
            op_id=op_id,
            agent_id=agent_id,
            agent_row=agent_row,
            branch_id=branch_id,
            tool_name=name,
            tool_class=tool_class,
            tool_cfg=tool_cfg,
            op_mode=op_mode,
            entity_key=entity_key,
            clean_args=clean_args,
            old_val=old_val,
            delta_val=delta_val,
            read_deps=read_deps,
            compensate=compensate,
            idempotency_key=idempotency_key,
            root_task_id=root_task_id,
        )

    async def _handle_read(
        self,
        *,
        op_id: str,
        agent_id: str,
        branch_id: str,
        tool_name: str,
        tool_class: str,
        entity_key: str | None,
        clean_args: dict[str, Any],
        idempotency_key: str,
    ) -> dict[str, Any]:
        # For read_field, read from MVCC branch first so shadow agents see shadow writes
        # and main agents stay isolated from shadow writes.
        result: Any
        provenance = "TRUSTED"
        read_deps: list[str] = []

        if tool_name == "read_field" and entity_key:
            mvcc_state = self.store.get_current_state(entity_key, branch_id=branch_id)
            if mvcc_state is not None:
                result = {
                    "entity_id": clean_args.get("entity_id"),
                    "field": clean_args.get("field"),
                    "value": mvcc_state["value"],
                }
                dep_ref = f"{entity_key}@v{mvcc_state['version']}"
                read_deps.append(dep_ref)
                self.store.append_read_history(agent_id, dep_ref)
                # Inherit provenance from creating op
                creator_op = self.store.get_op(mvcc_state["op_id"])
                if creator_op and creator_op["provenance"] != "TRUSTED":
                    provenance = creator_op["provenance"]
                    self.store.update_agent_taint(agent_id, "TAINTED", mvcc_state["op_id"])
            else:
                result = await self.adapter.call_tool(tool_name, clean_args, idempotency_key)
                if isinstance(result, dict) and result.get("value") is not None:
                    self.store.write_state(entity_key, "main", result["value"], "seed_init")
        else:
            result = await self.adapter.call_tool(tool_name, clean_args, idempotency_key)

        if self.taint_engine is not None:
            result, taint_prov, ref_handle = self.taint_engine.process_read(
                op_id=op_id,
                agent_id=agent_id,
                tool_class=tool_class,
                result=result,
                inherited_provenance=provenance,
            )
            provenance = taint_prov
            if ref_handle:
                read_deps.append(ref_handle)
                self.store.append_read_history(agent_id, ref_handle)
        elif tool_class == "READ_UNTRUSTED":
            provenance = "UNTRUSTED"
            self.store.update_agent_taint(agent_id, "TAINTED", op_id)

        op = self.store.finalize_op(
            op_id,
            status="COMMITTED",
            new_val=result,
            read_deps=read_deps,
            provenance=provenance,
        )
        await self.emit(
            "OP_LOGGED",
            {
                "op_id": op_id,
                "agent_id": agent_id,
                "branch_id": op["branch_id"],
                "entity_key": entity_key,
                "tool_name": tool_name,
                "provenance": provenance,
                "status": "COMMITTED",
                "edges": [],
            },
        )
        return result if isinstance(result, dict) else {"result": result}

    async def _handle_write(
        self,
        *,
        op_id: str,
        agent_id: str,
        agent_row: dict[str, Any],
        branch_id: str,
        tool_name: str,
        tool_class: str,
        tool_cfg: dict[str, Any],
        op_mode: str,
        entity_key: str | None,
        clean_args: dict[str, Any],
        old_val: Any,
        delta_val: Any,
        read_deps: list[str],
        compensate: dict[str, Any] | None,
        idempotency_key: str,
        root_task_id: str | None,
    ) -> dict[str, Any]:
        # Compute candidate new_val
        if op_mode == "DELTA":
            base = old_val if isinstance(old_val, (int, float)) else 0
            new_val = base + (delta_val or 0)
        elif op_mode == "SET":
            val_arg = tool_cfg.get("value_arg", "value")
            new_val = clean_args.get(val_arg)
        else:
            new_val = clean_args

        provenance = "UNTRUSTED" if agent_row["taint_level"] == "TAINTED" else "TRUSTED"
        edges: list[dict[str, str]] = []
        monitor_flags: list[str] = []

        if self.taint_engine is not None:
            provenance, value_edges = self.taint_engine.check_write_provenance(
                agent_row=agent_row,
                args=clean_args,
                entity_key=entity_key,
                op_id=op_id,
            )
            edges.extend(value_edges)

        t_write_start = time.perf_counter()
        if self.monitor is not None:
            verdict = await self.monitor.evaluate_write(
                op_id=op_id,
                agent_row=agent_row,
                tool_name=tool_name,
                tool_class=tool_class,
                op_mode=op_mode,
                entity_key=entity_key,
                old_val=old_val,
                new_val=new_val,
                delta_val=delta_val,
                provenance=provenance,
                value_edges=edges,
                root_task_id=root_task_id,
            )
            monitor_flags = verdict.get("flags", [])
            if monitor_flags:
                self.last_metrics["tt_identify_ms"] = round(
                    (time.perf_counter() - t_write_start) * 1000, 2
                )
            if verdict.get("verdict") == "QUARANTINE" and self.quarantine_mgr is not None:
                auto_q = self.manifest.get("gateway", {}).get("auto_quarantine_on_flag", True)
                if auto_q and agent_row["quarantine_mode"] == "none":
                    q_mode = self.manifest.get("gateway", {}).get(
                        "default_quarantine_mode", "shadow"
                    )
                    q_res = await self.quarantine_mgr.quarantine_subtree(
                        agent_id=agent_id,
                        mode=q_mode,
                        cascade=True,
                        reason=",".join(monitor_flags),
                    )
                    self.last_metrics["tt_quarantine_ms"] = round(
                        (time.perf_counter() - t_write_start) * 1000, 2
                    )
                    branch_id = q_res["branch_id"]
                    agent_row = self.store.get_agent(agent_id) or agent_row

        # Re-read agent_row in case quarantine was just triggered
        q_mode = agent_row.get("quarantine_mode", "none")
        branch_id = agent_row.get("branch_id", "main")

        # Irreversible action escrow check
        if tool_class == "WRITE_IRREVERSIBLE":
            escrow_on_taint = tool_cfg.get("escrow_on_taint", True)
            if (
                self.quarantine_mgr is not None
                and escrow_on_taint
                and (provenance != "TRUSTED" or q_mode != "none" or monitor_flags)
            ):
                return await self.quarantine_mgr.hold_in_escrow(
                    op_id=op_id,
                    agent_id=agent_id,
                    branch_id=branch_id,
                    tool_name=tool_name,
                    args=clean_args,
                    provenance=provenance,
                    reason=",".join(monitor_flags) or "TAINTED_IRREVERSIBLE",
                    edges=edges,
                )

        # Shadow / Block quarantine handling for WRITE_MUTABLE
        if q_mode != "none" and self.quarantine_mgr is not None:
            return await self.quarantine_mgr.handle_quarantined_write(
                op_id=op_id,
                agent_id=agent_id,
                branch_id=branch_id,
                q_mode=q_mode,
                tool_name=tool_name,
                entity_key=entity_key,
                new_val=new_val,
                delta_val=delta_val,
                provenance=provenance,
                monitor_flags=monitor_flags,
                edges=edges,
            )

        # Clean execution against upstream adapter
        result = await self.adapter.call_tool(tool_name, clean_args, idempotency_key)
        if entity_key:
            actual = await self.adapter.read_entity(entity_key)
            if actual is not None:
                new_val = actual
            self.store.write_state(entity_key, "main", new_val, op_id)

        op = self.store.finalize_op(
            op_id,
            status="COMMITTED",
            branch_id="main",
            new_val=new_val,
            delta_val=delta_val,
            read_deps=read_deps,
            provenance=provenance,
            compensate=compensate,
            monitor_flag=monitor_flags if monitor_flags else None,
        )
        await self.emit(
            "OP_LOGGED",
            {
                "op_id": op_id,
                "agent_id": agent_id,
                "branch_id": op["branch_id"],
                "entity_key": entity_key,
                "tool_name": tool_name,
                "provenance": provenance,
                "status": "COMMITTED",
                "edges": edges,
            },
        )
        return result if isinstance(result, dict) else {"ok": True, "value": new_val}
