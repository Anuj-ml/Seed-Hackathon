from __future__ import annotations

import contextvars
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp.server.lowlevel.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, HTMLResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from adapters.base import UpstreamToolAdapter
from adapters.mcp_upstream import MCPUpstreamAdapter
from adapters.mock_upstream import MockUpstreamAdapter
from engine.mvcc import MVCCStore
from gateway.auth import AuthContext, authenticate_request, is_origin_allowed
from gateway.proxy import KillbillGateway, load_manifest

_current_auth: contextvars.ContextVar[AuthContext | None] = contextvars.ContextVar(
    "_current_auth", default=None
)


class ConnectionManager:
    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        text = json.dumps(message)
        for ws in list(self.clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


def build_snapshot(gateway: KillbillGateway) -> dict[str, Any]:
    store = gateway.store
    ops = store.list_ops()
    agents = store.list_agents()
    escrows = [
        dict(r)
        for r in store.conn.execute(
            "SELECT * FROM escrow_outbox ORDER BY created_ms DESC"
        ).fetchall()
    ]
    nodes = []
    edges = []
    for op in ops:
        nodes.append(
            {
                "op_id": op["op_id"],
                "seq": op["seq"],
                "ts_ms": op["ts_ms"],
                "agent_id": op["agent_id"],
                "branch_id": op["branch_id"],
                "tool_name": op["tool_name"],
                "tool_class": op["tool_class"],
                "op_type": op["op_type"],
                "entity_key": op["entity_key"],
                "old_val": json.loads(op["old_val_json"]) if op["old_val_json"] else None,
                "new_val": json.loads(op["new_val_json"]) if op["new_val_json"] else None,
                "read_deps": json.loads(op["read_deps_json"]),
                "provenance": op["provenance"],
                "compensate": json.loads(op["compensate_json"]) if op["compensate_json"] else None,
                "status": op["status"],
                "monitor_flag": op["monitor_flag"],
                "entry_hash": op["entry_hash"],
            }
        )
        if op["parent_call_id"]:
            edges.append(
                {
                    "from": op["parent_call_id"],
                    "to": op["op_id"],
                    "kind": "DELEGATION",
                }
            )
    integrity = store.verify_hash_chain()
    return {
        "event": "SNAPSHOT",
        "nodes": nodes,
        "edges": edges,
        "agents": agents,
        "escrow": escrows,
        "last_rewind": gateway.last_rewind,
        "integrity": integrity,
        "metrics": gateway.last_metrics,
    }


def create_app(
    *,
    db_path: str | Path | None = None,
    manifest_path: str | Path = "manifest.yaml",
    adapter: UpstreamToolAdapter | None = None,
) -> Starlette:
    resolved_db = db_path or os.environ.get("DB_PATH", "killbill.db")
    manifest = load_manifest(manifest_path)
    store = MVCCStore(resolved_db)

    if adapter is None:
        upstream_url = os.environ.get("UPSTREAM_MCP_URL", "").strip()
        if upstream_url:
            adapter = MCPUpstreamAdapter(upstream_url)
        else:
            adapter = MockUpstreamAdapter()

    if isinstance(adapter, MockUpstreamAdapter):
        for entity_key, head in store.get_all_main_heads().items():
            adapter.seed_field(entity_key, head["value"])

    ws_manager = ConnectionManager()
    gateway = KillbillGateway(
        store=store,
        adapter=adapter,
        manifest=manifest,
        broadcaster=ws_manager.broadcast,
    )

    # Wire Phase 2 & 3 modules when present
    try:
        from engine.taint import TaintEngine

        gateway.taint_engine = TaintEngine(store)
    except ImportError:
        pass

    try:
        from engine.monitor import BehavioralMonitor

        gateway.monitor = BehavioralMonitor(store, manifest)
    except ImportError:
        pass

    try:
        from engine.quarantine import QuarantineManager

        gateway.quarantine_mgr = QuarantineManager(store, gateway)
    except ImportError:
        pass

    try:
        from engine.splicer import SelectiveSplicer

        gateway.splicer = SelectiveSplicer(store, adapter, gateway)
    except ImportError:
        pass

    try:
        from gateway.control_tools import ControlPlaneTools

        gateway.control_tools = ControlPlaneTools(gateway)
    except ImportError:
        pass

    async def on_list_tools(
        ctx: Any, params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        auth = _current_auth.get()
        tools_data = await gateway.list_tools(auth=auth)
        tools = [
            types.Tool(
                name=t["name"],
                description=t.get("description", ""),
                input_schema=t.get("inputSchema", {"type": "object", "properties": {}}),
            )
            for t in tools_data
        ]
        return types.ListToolsResult(tools=tools)

    async def on_call_tool(
        ctx: Any, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        auth = _current_auth.get()
        try:
            res = await gateway.call_tool(
                params.name, dict(params.arguments or {}), auth=auth
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(res))],
                structured_content=res if isinstance(res, dict) else None,
                is_error=False,
            )
        except Exception as exc:
            err = {"error": str(exc)}
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(err))],
                is_error=True,
            )

    mcp_server = Server(
        "killbill",
        version="0.1.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        json_response=True,
        stateless=True,
    )

    allowed_origins = manifest.get("gateway", {}).get("allowed_origins", [])

    class MCPASGIApp:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            request = Request(scope, receive)
            origin = request.headers.get("origin")
            if not is_origin_allowed(origin, allowed_origins):
                resp = JSONResponse(
                    {"error": f"Origin not allowed: {origin}"}, status_code=403
                )
                await resp(scope, receive, send)
                return

            auth_result = authenticate_request(request)
            if isinstance(auth_result, JSONResponse):
                await auth_result(scope, receive, send)
                return

            token = _current_auth.set(auth_result)
            try:
                await session_manager.handle_request(scope, receive, send)
            finally:
                _current_auth.reset(token)

    async def health(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "killbill",
                "db": store.get_journal_mode(),
            }
        )

    async def index(request: Request) -> Any:
        ui_file = Path("ui/index.html")
        if ui_file.exists():
            return FileResponse(ui_file)
        return HTMLResponse(
            "<html><body><h1>Killbill Microvisor</h1><p>UI pending Phase 4.</p></body></html>"
        )

    async def ws_endpoint(ws: WebSocket) -> None:
        await ws_manager.connect(ws)
        try:
            await ws.send_text(json.dumps(build_snapshot(gateway)))
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_manager.disconnect(ws)
        except Exception:
            ws_manager.disconnect(ws)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with session_manager.run():
            yield
        store.close()

    app = Starlette(
        routes=[
            Route("/health", endpoint=health, methods=["GET"]),
            Route("/mcp", endpoint=MCPASGIApp(), methods=["GET", "POST", "DELETE"]),
            WebSocketRoute("/ws", endpoint=ws_endpoint),
            Route("/", endpoint=index, methods=["GET"]),
        ],
        lifespan=lifespan,
    )
    app.state.gateway = gateway
    app.state.store = store
    app.state.adapter = adapter
    return app


app = create_app()
