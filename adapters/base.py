from __future__ import annotations

from typing import Any, Protocol


class UpstreamToolAdapter(Protocol):
    async def list_tools(self) -> list[dict[str, Any]]:
        """Return list of tool definitions: {name, description, inputSchema}."""
        ...

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> Any:
        """Execute a downstream tool call."""
        ...

    async def read_entity(self, entity_key: str) -> Any:
        """Read current upstream value for readback verification."""
        ...
