from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from server import create_app


def _mcp_headers(token: str | None = None, origin: str | None = None) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if origin:
        headers["Origin"] = origin
    return headers


def test_health_wal_and_origin_rejection(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["service"] == "killbill"
        assert body["db"] == "wal"

        # Invalid Origin must return 403 Forbidden
        bad = client.post(
            "/mcp",
            headers=_mcp_headers(origin="https://evil.example"),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert bad.status_code == 403


def test_mcp_tools_list_and_call_over_streamable_http(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        # 1. Initialize MCP session (stateless)
        init_resp = client.post(
            "/mcp",
            headers=_mcp_headers(origin="https://claude.ai"),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert init_resp.status_code == 200

        # 2. tools/list returns wrapped Data Plane tools with _agent_id
        list_resp = client.post(
            "/mcp",
            headers=_mcp_headers(origin="https://claude.ai"),
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tools = list_resp.json()["result"]["tools"]
        names = {t["name"] for t in tools}
        assert "set_field" in names
        assert "read_trusted_record" in names

        set_field_tool = next(t for t in tools if t["name"] == "set_field")
        props = set_field_tool["inputSchema"]["properties"]
        assert "_agent_id" in props
        assert "_parent_call_id" in props
        assert "_root_task_id" in props
        assert "_agent_id" in set_field_tool["inputSchema"]["required"]

        # 3. tools/call executes set_field, strips _* args, logs MVCC + SHA-256 chain
        call_resp = client.post(
            "/mcp",
            headers=_mcp_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "set_field",
                    "arguments": {
                        "_agent_id": "billing_agent",
                        "_root_task_id": "task_1",
                        "entity_id": "invoice:42",
                        "field": "due_date",
                        "value": "+7d",
                    },
                },
            },
        )
        assert call_resp.status_code == 200
        result_payload = json.loads(call_resp.json()["result"]["content"][0]["text"])
        assert result_payload["ok"] is True
        assert result_payload["value"] == "+7d"

        # Verify MVCC state & SHA-256 chain
        state = app.state.store.get_current_state("invoice:42.due_date", "main")
        assert state is not None
        assert state["value"] == "+7d"

        integrity = app.state.store.verify_hash_chain()
        assert integrity["hash_chain_valid"] is True
        assert integrity["total_ops_verified"] >= 1


def test_bearer_auth_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jury_tok = "tok_jury_test_01"
    agent_tok = "tok_agent_test_02"
    monkeypatch.setenv("JURY_CONTROL_TOKEN", jury_tok)
    monkeypatch.setenv("AGENT_DATA_TOKEN", agent_tok)
    app = create_app(db_path=tmp_path / "killbill.db")
    with TestClient(app) as client:
        unauth = client.post(
            "/mcp",
            headers=_mcp_headers(),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert unauth.status_code == 401

        bad_tok = client.post(
            "/mcp",
            headers=_mcp_headers(token="wrong"),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert bad_tok.status_code == 401

        ok = client.post(
            "/mcp",
            headers=_mcp_headers(token=agent_tok),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert ok.status_code == 200
