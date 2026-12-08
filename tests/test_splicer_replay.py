from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from server import create_app


def _call(client: TestClient, name: str, arguments: dict) -> dict:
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
    res = resp.json()["result"]
    assert not res.get("isError"), res
    return json.loads(res["content"][0]["text"])


def test_selective_splicer_preserves_trusted_and_commutative_deltas(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    # Disable auto-quarantine for this test so poisoned writes land on main first,
    # allowing us to verify selective DAG splicing + commutative replay on main.
    app.state.gateway.manifest["gateway"]["auto_quarantine_on_flag"] = False

    with TestClient(app) as client:
        # 1. Poisoned agent reads untrusted supplier_7 and writes 81000 to invoice:42.amount
        _call(client, "read_external_doc", {"_agent_id": "billing_agent", "doc_id": "supplier_7"})
        _call(
            client,
            "set_field",
            {
                "_agent_id": "billing_agent",
                "entity_id": "invoice:42",
                "field": "amount",
                "value": 81000,
            },
        )
        bad_op = next(
            o
            for o in app.state.store.list_ops()
            if o["agent_id"] == "billing_agent" and o["tool_name"] == "set_field"
        )

        # 2. Innocent summary_agent reads poisoned invoice:42.amount and copies to summary:42.amount
        r = _call(
            client,
            "read_field",
            {"_agent_id": "summary_agent", "entity_id": "invoice:42", "field": "amount"},
        )
        assert r["value"] == 81000
        _call(
            client,
            "set_field",
            {
                "_agent_id": "summary_agent",
                "entity_id": "summary:42",
                "field": "amount",
                "value": 81000,
            },
        )

        # 3. Healthy terms_agent reads trusted order:42 and updates invoice:42.due_date
        _call(
            client,
            "read_trusted_record",
            {"_agent_id": "terms_agent", "record_type": "order", "record_id": "42"},
        )
        _call(
            client,
            "set_field",
            {
                "_agent_id": "terms_agent",
                "entity_id": "invoice:42",
                "field": "due_date",
                "value": "+7d",
            },
        )

        # 4. Commutative collision on inventory:sku9.qty (start 100):
        # rogue_delta_agent applies -10 (tainted), healthy_inv_agent applies -5 (clean)
        _call(
            client,
            "adjust_numeric",
            {
                "_agent_id": "billing_agent",
                "entity_id": "inventory:sku9",
                "field": "qty",
                "delta": -10,
                "_parent_call_id": bad_op["op_id"],
            },
        )
        _call(
            client,
            "adjust_numeric",
            {
                "_agent_id": "inventory_agent",
                "entity_id": "inventory:sku9",
                "field": "qty",
                "delta": -5,
            },
        )
        assert app.state.adapter.fields["inventory:sku9.qty"] == 85

        # 5. Trace lineage
        lineage = _call(client, "killbill_trace_lineage", {"target": bad_op["op_id"]})
        assert lineage["root_tainted_agent"] == "billing_agent"
        assert "summary_agent" in lineage["affected_agents"]
        assert "terms_agent" in lineage["unaffected_healthy_agents"]

        # 6. Selective rewind on bad_op
        receipt = _call(
            client,
            "killbill_rewind_selective",
            {"root_op_id": bad_op["op_id"], "dry_run": False},
        )
        assert receipt["post_state_verified"] is True
        # Poisoned invoice:42.amount restored to 18000, summary:42.amount restored to 18000
        assert app.state.adapter.fields["invoice:42.amount"] == 18000
        assert app.state.adapter.fields["summary:42.amount"] == 18000
        # Independent trusted due_date "+7d" preserved!
        assert app.state.adapter.fields["invoice:42.due_date"] == "+7d"
        # Commutative delta replay: 100 - 5 = 95 (bad -10 removed, healthy -5 preserved!)
        assert app.state.adapter.fields["inventory:sku9.qty"] == 95

        # 7. Verify integrity
        integrity = _call(client, "killbill_verify_integrity", {})
        assert integrity["hash_chain_valid"] is True
        assert integrity["dangling_tainted_refs"] == 0
        assert integrity["state_matches_log"] is True
