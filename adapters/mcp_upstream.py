from __future__ import annotations

import json
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


class MCPUpstreamAdapter:
    """Generic upstream MCP Streamable HTTP client proxy."""

    def __init__(self, url: str, headers: dict[str, str] | None = None) -> None:
        self.url = url
        self.headers = headers or {}
        self._cached_tools: list[dict[str, Any]] | None = None

    async def list_tools(self) -> list[dict[str, Any]]:
        async with streamable_http_client(self.url, headers=self.headers) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.list_tools()
                tools: list[dict[str, Any]] = []
                for t in res.tools:
                    tools.append(
                        {
                            "name": t.name,
                            "description": t.description or "",
                            "inputSchema": t.inputSchema,
                        }
                    )
                self._cached_tools = tools
                return tools

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> Any:
        headers = dict(self.headers)
        if idempotency_key:
            headers["X-Idempotency-Key"] = idempotency_key
        async with streamable_http_client(self.url, headers=headers) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(name, arguments)
                if res.structuredContent is not None:
                    return res.structuredContent
                texts = [getattr(c, "text", "") for c in res.content if getattr(c, "text", None)]
                joined = "\n".join(texts)
                try:
                    return json.loads(joined)
                except Exception:
                    return {"text": joined, "isError": res.isError}

    async def read_entity(self, entity_key: str) -> Any:
        # Generic fallback: if entity_key has ".", try read_field
        if "." in entity_key:
            entity_id, field = entity_key.split(".", 1)
            res = await self.call_tool("read_field", {"entity_id": entity_id, "field": field})
            if isinstance(res, dict) and "value" in res:
                return res["value"]
            return res
        return None
