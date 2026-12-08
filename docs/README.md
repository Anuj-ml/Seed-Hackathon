# Killbill — Master Build Docs

End-to-end build specification for **Killbill**, a hosted Streamable HTTP MCP Microvisor for Seed Hackathon (Sub-theme 03: Agent Safety — The Kill Switch).

## Core Objective
Build a domain-agnostic, hosted **Streamable HTTP MCP Gateway** that sits **in front of** any external multi-agent network and exposes a **Control Plane** directly to the jury's Claude account.

Killbill answers three runtime questions without breaking healthy agents:
1. **What changed?** — Append-only, SHA-256 hash-chained operation log + field-level MVCC state.
2. **Which agent changed it (and why)?** — Dynamic schema identity wrapping (`_agent_id`, `_parent_call_id`) + server-minted `$ref` handles + literal value-provenance index (catches out-of-band agent-to-agent prompt poisoning).
3. **How do you undo it without wiping healthy work?** — Copy-on-Write (`branch_id`) shadow quarantine + Write-Ahead Escrow for irreversible actions + Forward Causal DAG Splicing with SAGA compensating calls and commutative delta replay.

## Reading Order (Mandatory Before Coding)
Read every file in this order before writing code:
1. `docs/SPEC.md` — Architecture, Dual-Plane MCP design, request lifecycle, core principles.
2. `docs/DATA_AND_CONTRACTS.md` — SQLite WAL schema, `manifest.yaml`, MCP tool contracts, WebSocket schema.
3. `docs/ENGINE_ALGORITHMS.md` — Exact algorithms for taint/literal provenance, 2-tier monitor, shadow quarantine, escrow, selective DAG splicing, and SHA-256 verification.
4. `docs/PHASES.md` — 4-phase autonomous execution plan, pytest exit gates, and 30-minute red-team benchmark.
5. `docs/DEPLOY_AND_MCP_CONFIG.md` — Docker, HTTPS hosting, jury `mcp-config.json`, and connection verification.
6. `docs/FRONTEND_CONTRACT.md` + **every image inside `docs/ui-refs/`** — Functional observer spec + visual-first design extraction.

## Autonomous Engineering Rules
- **Zero hardcoded domain rules:** Never write invoice/billing-specific `if` checks inside `gateway/` or `engine/`. All tool trust classes, op modes, and SAGA inverses live in `manifest.yaml`.
- **Adapt cleanly to installed `mcp` SDK:** Check the installed Python `mcp` package version (`mcp` Streamable HTTP server API mounted in Starlette/Uvicorn) rather than failing on hardcoded minor-version imports. Keep transport stateless Streamable HTTP and never depend on server-initiated client push prompts.
- **Zero human-in-the-loop (HITL) pauses:** All conflict resolution and selective rollback decisions must resolve deterministically on the clock.
- **Visual-first frontend:** Never design the UI from generic text assumptions. Directly inspect every image in `docs/ui-refs/` and synthesize the visual system from what you actually see there.
- **Pass every phase gate** before advancing to the next phase. Do not stop after Phase 1 — run continuously through Phase 4.
