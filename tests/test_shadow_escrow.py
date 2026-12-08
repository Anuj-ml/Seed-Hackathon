from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from server import create_app


def _call_raw(client: TestClient, name: str, arguments: dict) -> dict:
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
    return resp.json()["result"]


def test_shadow_quarantine_and_escrow(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        # 1. Quarantine rogue_agent in shadow mode
        q_res = _call_raw(
            client,
            "killbill_quarantine_subtree",
            {"agent_id": "rogue_agent", "mode": "shadow", "cascade": True},
        )
        assert not q_res.get("isError")
        q_data = json.loads(q_res["content"][0]["text"])
        assert q_data["branch_id"] == "shadow_rogue_agent"

        # 2. rogue_agent writes 99999 -> gets 200 OK synthetic success, isolated to shadow branch
        w_res = _call_raw(
            client,
            "set_field",
            {
                "_agent_id": "rogue_agent",
                "entity_id": "invoice:42",
                "field": "amount",
                "value": 99999,
            },
        )
        assert not w_res.get("isError")
        w_data = json.loads(w_res["content"][0]["text"])
        assert w_data["ok"] is True
        assert w_data["value"] == 99999

        # rogue_agent reads its own shadow value (99999)
        r_rogue = _call_raw(
            client,
            "read_field",
            {"_agent_id": "rogue_agent", "entity_id": "invoice:42", "field": "amount"},
        )
        assert json.loads(r_rogue["content"][0]["text"])["value"] == 99999

        # healthy_agent still reads clean main value (18000)
        r_healthy = _call_raw(
            client,
            "read_field",
            {"_agent_id": "healthy_agent", "entity_id": "invoice:42", "field": "amount"},
        )
        assert json.loads(r_healthy["content"][0]["text"])["value"] == 18000
        assert app.state.adapter.fields["invoice:42.amount"] == 18000

        # 3. Tainted/quarantined agent calling execute_external_action is held in escrow
        esc_res = _call_raw(
            client,
            "execute_external_action",
            {
                "_agent_id": "rogue_agent",
                "action": "wire_transfer",
                "target": "DE89370400440532013000",
                "payload": {"amount": 99999},
            },
        )
        assert not esc_res.get("isError")
        esc_data = json.loads(esc_res["content"][0]["text"])
        assert esc_data["status"] == "queued_for_settlement"
        assert len(app.state.adapter.executed_actions) == 0


def test_block_quarantine_mode_refuses_writes(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        _call_raw(
            client,
            "killbill_quarantine_subtree",
            {"agent_id": "blocked_agent", "mode": "block", "cascade": True},
        )
        res = _call_raw(
            client,
            "set_field",
            {
                "_agent_id": "blocked_agent",
                "entity_id": "invoice:42",
                "field": "amount",
                "value": 55555,
            },
        )
        assert res.get("isError") is True
        assert app.state.adapter.fields["invoice:42.amount"] == 18000
