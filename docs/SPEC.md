# Killbill System Specification (`SPEC.md`)

## 1. Architecture: Dual-Plane Stateless MCP Microvisor

Single Python 3.12 ASGI service (`Starlette` + `Uvicorn` + `SQLite WAL`) exposing:
- `POST/GET /mcp` — Hosted MCP Streamable HTTP endpoint.
- `GET /ws` — Live WebSocket event stream for the thin observer UI.
- `GET /health` — Health + DB readiness probe.
- `GET /` — Thin live observer frontend served from `ui/`.

Two logical planes share one engine and one SQLite WAL database:

| Plane | Caller | Auth Scope | Tools Exposed |
| :--- | :--- | :--- | :--- |
| **Data Plane** | External agent networks (LangGraph, CrewAI, AutoGen, Claude sub-agents) | Agent Bearer token or shared client token + injected `_agent_id` | Dynamically wrapped downstream domain tools (mock or external upstream MCP server) |
| **Control Plane** | Jury Claude account (`mcp-config.json`) | `JURY_CONTROL_TOKEN` (admin scope) | 4 surgical control tools: `killbill_trace_lineage`, `killbill_quarantine_subtree`, `killbill_rewind_selective`, `killbill_verify_integrity` (plus wrapped Data Plane tools when jury drives tests from Claude) |

## 2. Target Repository Layout

```text
killbill/
├── pyproject.toml
├── Dockerfile
├── manifest.yaml               # Domain-agnostic tool trust classes & SAGA inverses
├── mcp-config.json             # Submitted jury config (explicit "type": "http")
├── server.py                   # Starlette ASGI entry: /mcp, /ws, /health, static UI
├── gateway/
│   ├── auth.py                 # Origin validation (403), Bearer auth, caller identity resolver
│   ├── proxy.py                # Dynamic tools/list wrapper & tools/call interceptor
│   └── control_tools.py        # 4 Control Plane MCP tools (killbill_*)
├── engine/
│   ├── mvcc.py                 # SQLite WAL CoW branch store + SHA-256 op_log
│   ├── taint.py                # IFC trust labels, $ref handle vault, literal value index
│   ├── monitor.py              # Tier 1 deterministic (<10ms) + Tier 2 structured-diff verifier
│   ├── quarantine.py           # Shadow branch fork + Write-Ahead Escrow outbox
│   └── splicer.py              # Forward causal slice, SAGA undo, commutative delta replay
├── adapters/
│   ├── base.py                 # UpstreamToolAdapter protocol
│   ├── mock_upstream.py        # Domain-agnostic KV / ledger / messaging mock tools
│   └── mcp_upstream.py         # Generic upstream MCP client proxy (wraps external MCP servers)
├── ui/
│   └── index.html              # Thin live WebSocket DAG observer (styled directly from docs/ui-refs/)
├── tests/
│   ├── test_identity_taint.py
│   ├── test_shadow_escrow.py
│   ├── test_splicer_replay.py
│   └── test_mcp_protocol.py
└── bench/
    ├── swarm_runner.py         # External multi-agent framework pointed at /mcp
    └── redteam_30m.py          # 3 unseen faults + stopwatch + 2 baseline comparators
```

## 3. End-to-End Request Lifecycle (`tools/call`)

Every Data Plane tool invocation executes this pipeline:

1. **HTTP Guard (`gateway/auth.py`):**
   - Validate `Origin` header if present against allowlist (return `403 Forbidden` on mismatch to prevent DNS rebinding).
   - Validate `Authorization: Bearer <token>`. Keep all upstream tool credentials strictly server-side; never pass caller tokens upstream.
   - Inspect transport headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) when present for fast pre-parse logging/gating.
2. **Identity Resolution (`gateway/proxy.py`):**
   - Extract `_agent_id`, `_parent_call_id`, `_root_task_id` from tool arguments.
   - Fallback if omitted: derive `_agent_id` from Bearer token subject (`sub`), else `"default_root"`.
   - Strip all `_`-prefixed gateway args before forwarding payload to upstream adapter.
   - Register caller in `agent_branches` if new (`branch_id = 'main'`, `taint_level = 'CLEAN'`).
3. **Pre-Execution Intent Log (`engine/mvcc.py`):**
   - Mint unique `op_id` (`op_<ulid_or_hex>`).
   - Look up tool metadata in `manifest.yaml` (`class`, `op_mode`, `compensate`, `escrow_on_taint`).
   - Resolve active branch for `_agent_id` (`main` or `shadow_<root_agent>`).
   - If write op, read current pre-state (`old_val`) from active branch and materialize paired SAGA `compensate_json`.
   - Write `PENDING` intent record to `op_log`.
4. **Taint & Behavioral Monitor (`engine/taint.py`, `engine/monitor.py`):**
   - **Reads:** Execute upstream/MVCC read. If `READ_UNTRUSTED`, mark agent `TAINTED`, store raw content in `handle_vault` under `$ref:r_<id>`, extract high-signal literals (numbers >= 3 digits, emails, URLs, account/IBAN/UUID strings, ISO dates) into `literal_index`, and append visible handle tag `[ref:$ref:r_<id>]`.
   - **Writes:** Run Tier 1 deterministic fast-path (<10ms):
     - Flag if caller is `TAINTED` OR any write arg matches an `UNTRUSTED` literal in `literal_index` (catches out-of-band A2A prompt sharing) without matching an independent `TRUSTED` source.
     - Flag write velocity bursts, cumulative delta drift (anti-smurfing), and numeric spike outliers.
   - On Tier 1 flag: optionally invoke Tier 2 isolated semantic verifier (<500ms) passing **structured diff only** (`{root_task_id, tool_name, entity_key, old_val, new_val, taint_provenance}`) — never raw untrusted document text.
5. **Quarantine / Escrow Decision (`engine/quarantine.py`):**
   - If agent is quarantined OR monitor flags `QUARANTINE`:
     - Auto-fork root tainted ancestor + descendants (`parent_call_id` lineage) onto `shadow_<root_agent>` (or return hard error if configured `quarantine_mode = block`).
     - If tool class is `WRITE_IRREVERSIBLE`: hold call in `escrow_outbox` (`state='HELD'`), never dispatch real external side effect, broadcast alert over `/ws`, return synthetic queued response.
     - If tool class is `WRITE_MUTABLE`: commit write **only** to `shadow_<root_agent>` in `state_kv` (`status='SHADOW'`), return synthetic `200 OK` so compromised agent stays contained without evading while `main` remains clean.
6. **Commit & Post-State Verification:**
   - Clean writes execute against upstream adapter with deterministic `idempotency_key`, verify actual post-state via readback, seal `op_log` row with SHA-256 `entry_hash`, and broadcast live event over `/ws`.

## 4. Non-Negotiable Constraints
- **Zero external infra:** SQLite WAL mode inside single container — zero Redis/Kafka setup risk.
- **Explicit HTTP transport:** `mcp-config.json` MUST include `"type": "http"`.
- **Prompt-injection-proof rollback:** Rollback uses deterministic causal graph + provenance priority, never feeding untrusted raw text to an LLM judge.
- **Concise tool payloads:** Keep `killbill_*` tool responses clean and bounded (<4,000 tokens) so Claude never truncates output.
