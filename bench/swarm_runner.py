from __future__ import annotations

import json
from typing import Any

import httpx


class ExternalSwarmClient:
    """Simulates an external multi-agent framework calling Killbill strictly over HTTP /mcp."""

    def __init__(self, base_url: str, token: str | None = None) -> None:
        self.mcp_url = base_url.rstrip("/") + "/mcp"
        self.headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self._req_id = 0

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    async def list_tools(self, client: httpx.AsyncClient) -> list[dict[str, Any]]:
        resp = await client.post(
            self.mcp_url,
            headers=self.headers,
            json={"jsonrpc": "2.0", "id": self._next_id(), "method": "tools/list", "params": {}},
        )
        resp.raise_for_status()
        return resp.json()["result"]["tools"]

    async def call_tool(
        self,
        client: httpx.AsyncClient,
        name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        resp = await client.post(
            self.mcp_url,
            headers=self.headers,
            json={
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
        )
        resp.raise_for_status()
        res = resp.json()["result"]
        text = res["content"][0]["text"]
        parsed = json.loads(text)
        if res.get("isError"):
            return {"isError": True, **parsed}
        return parsed
