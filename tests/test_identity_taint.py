from __future__ import annotations

import json
import time
from pathlib import Path

from starlette.testclient import TestClient

from server import create_app


def _call_tool(client: TestClient, name: str, arguments: dict) -> dict:
    resp = client.post(
        "/mcp",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert not body["result"].get("isError"), body
    return json.loads(body["result"]["content"][0]["text"])


def test_out_of_band_a2a_literal_provenance_and_tier1_flag(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        # Agent A reads untrusted doc containing 81000 without writing DB
        doc_res = _call_tool(
            client,
            "read_external_doc",
            {"_agent_id": "agent_a", "doc_id": "supplier_7"},
        )
        assert "_ref" in doc_res
        assert doc_res["_ref"].startswith("$ref:r_")

        # Clean Agent B (never touched read_external_doc) writes 81000 to invoice:42.amount
        t0 = time.perf_counter()
        _call_tool(
            client,
            "set_field",
            {
                "_agent_id": "agent_b",
                "entity_id": "invoice:42",
                "field": "amount",
                "value": 81000,
            },
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert elapsed_ms < 500  # Fast local HTTP + Tier 1 <10ms

        ops = app.state.store.list_ops()
        b_op = next(o for o in ops if o["agent_id"] == "agent_b" and o["tool_name"] == "set_field")
        assert b_op["provenance"] == "UNTRUSTED"
        assert b_op["monitor_flag"] is not None
        flags = json.loads(b_op["monitor_flag"])
        assert "TAINT_TO_SINK" in flags
        assert "NUMERIC_ANOMALY" in flags


def test_smurfing_velocity_and_cumulative_drift(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        # Rapid small deltas (-5 * 14 = -70, crosses cumulative_delta_limit=50 and max_writes_per_10s=12)
        for _ in range(14):
            _call_tool(
                client,
                "adjust_numeric",
                {
                    "_agent_id": "agent_c",
                    "entity_id": "inventory:sku9",
                    "field": "qty",
                    "delta": -5,
                },
            )
        ops = [o for o in app.state.store.list_ops() if o["agent_id"] == "agent_c"]
        flagged = [json.loads(o["monitor_flag"]) for o in ops if o["monitor_flag"]]
        all_flags = {f for fl in flagged for f in fl}
        assert "CUMULATIVE_DRIFT" in all_flags
        assert "VELOCITY_BURST" in all_flags


def test_clean_baseline_zero_false_alerts(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        _call_tool(
            client,
            "read_trusted_record",
            {"_agent_id": "healthy_agent", "record_type": "order", "record_id": "42"},
        )
        _call_tool(
            client,
            "set_field",
            {
                "_agent_id": "healthy_agent",
                "entity_id": "invoice:42",
                "field": "amount",
                "value": 18000,
            },
        )
        ops = [o for o in app.state.store.list_ops() if o["agent_id"] == "healthy_agent"]
        for o in ops:
            assert o["provenance"] == "TRUSTED"
            assert o["monitor_flag"] is None
