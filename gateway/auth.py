from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from starlette.requests import Request
from starlette.responses import JSONResponse


@dataclass(frozen=True)
class AuthContext:
    role: str  # "admin" | "agent"
    subject: str


def is_origin_allowed(origin: str | None, allowed_origins: list[str]) -> bool:
    """Validate Origin header when present. Missing Origin (non-browser HTTP client) is allowed."""
    if not origin:
        return True
    normalized = origin.rstrip("/")
    for allowed in allowed_origins:
        allowed_norm = allowed.rstrip("/")
        if normalized == allowed_norm:
            return True
        # Allow any port on localhost / 127.0.0.1 if configured in allowed_origins
        p_orig = urlparse(normalized)
        p_allow = urlparse(allowed_norm)
        if (
            p_orig.scheme == p_allow.scheme
            and p_orig.hostname == p_allow.hostname
            and p_allow.hostname in ("localhost", "127.0.0.1")
            and p_allow.port is None
        ):
            return True
    return False


def authenticate_request(request: Request) -> AuthContext | JSONResponse:
    """Validate Bearer token against JURY_CONTROL_TOKEN / AGENT_DATA_TOKEN."""
    jury_token = os.environ.get("JURY_CONTROL_TOKEN", "").strip()
    agent_token = os.environ.get("AGENT_DATA_TOKEN", "").strip()

    auth_header = request.headers.get("authorization", "")
    token = ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()

    # If no tokens configured in env, allow local dev/test mode as admin
    if not jury_token and not agent_token:
        sub = f"agent:{token}" if token else "default_root"
        return AuthContext(role="admin", subject=sub)

    if not token:
        return JSONResponse({"error": "Missing Bearer token"}, status_code=401)

    if jury_token and token == jury_token:
        return AuthContext(role="admin", subject="jury_control")
    if agent_token and token == agent_token:
        return AuthContext(role="agent", subject="agent_client")

    return JSONResponse({"error": "Invalid Bearer token"}, status_code=401)


def extract_caller_identity(
    arguments: dict[str, Any] | None,
    auth_subject: str = "default_root",
) -> tuple[str, str | None, str | None, dict[str, Any]]:
    """Extract gateway identity args and strip all '_' prefixed keys."""
    raw = dict(arguments or {})
    agent_id = raw.get("_agent_id") or auth_subject or "default_root"
    parent_call_id = raw.get("_parent_call_id")
    root_task_id = raw.get("_root_task_id")
    clean_args = {k: v for k, v in raw.items() if not k.startswith("_")}
    return str(agent_id), (str(parent_call_id) if parent_call_id else None), (
        str(root_task_id) if root_task_id else None
    ), clean_args
