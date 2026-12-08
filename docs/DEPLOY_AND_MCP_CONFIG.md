# Killbill Hosting & Jury MCP Configuration (`DEPLOY_AND_MCP_CONFIG.md`)

## 1. Dockerfile (Single-Container Python 3.12)

```dockerfile
FROM python:3.12-slim
WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
COPY pyproject.toml uv.lock* ./
RUN uv sync --frozen --no-dev || uv sync --no-dev

COPY . .
RUN mkdir -p /data
ENV DB_PATH=/data/killbill.db
ENV PORT=8080

EXPOSE 8080
CMD ["uv", "run", "uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8080"]
```

## 2. Hosting Targets (Fly.io or Railway)

### Fly.io (Recommended — Persistent SQLite Volume)
1. `fly launch --no-deploy` (app name e.g. `killbill-mcp`)
2. `fly volumes create killbill_data --size 1 --region sin`
3. Mount `/data` in `fly.toml` and keep 1 machine warm during evaluation (`min_machines_running = 1`, `auto_stop_machines = "off"`):
   ```toml
   [mounts]
     source = "killbill_data"
     destination = "/data"
   ```
4. Set secrets:
   ```bash
   fly secrets set JURY_CONTROL_TOKEN="<strong-random-token>"                    AGENT_DATA_TOKEN="<strong-random-token>"                    VERIFIER_API_KEY="<optional-llm-key>"
   ```
5. `fly deploy` -> Live HTTPS at `https://killbill-mcp.fly.dev/mcp`.

### Railway
- Connect repo, mount volume at `/data`, set `DB_PATH=/data/killbill.db` + token env vars, expose public HTTPS domain.

## 3. Jury Submission File (`mcp-config.json`)

> **Mandatory for Claude:** `"type": "http"` MUST be included. Omitting it causes silent config validation failure in Claude clients.

```json
{
  "mcpServers": {
    "killbill": {
      "type": "http",
      "url": "https://<your-deployed-host>/mcp",
      "headers": {
        "Authorization": "Bearer <JURY_CONTROL_TOKEN>"
      }
    }
  }
}
```

Ship an `ACCESS.txt` alongside `mcp-config.json` with:
- MCP Endpoint: `https://<your-deployed-host>/mcp`
- Health Check: `https://<your-deployed-host>/health`
- Live Observer UI: `https://<your-deployed-host>/`
- Auth Header: `Authorization: Bearer <JURY_CONTROL_TOKEN>`
- Smoke prompt for jury: *"Run `killbill_verify_integrity` and summarize Killbill gateway status."*

## 4. Pre-Finale Verification Checklist
1. `curl -i https://<host>/health` -> `200 OK` (`{"status":"ok","service":"killbill","db":"wal"}`).
2. `curl -i -H "Origin: https://evil.example" https://<host>/mcp` -> `403 Forbidden`.
3. `npx @modelcontextprotocol/inspector` (Streamable HTTP + Bearer header) -> lists wrapped Data Plane tools + 4 `killbill_*` Control Plane tools.
4. Connect Claude account with `mcp-config.json` -> invoke all 4 `killbill_*` tools end to end.
