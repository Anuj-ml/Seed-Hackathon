# Killbill Phased Build Plan & Exit Gates (`PHASES.md`)

Execute strictly from Phase 1 to Phase 4. Do not advance until every check in the current phase passes.

---

## Phase 1: Hosted MCP Streamable HTTP Spine & MVCC Logging
**Files:** `pyproject.toml`, `manifest.yaml`, `engine/mvcc.py`, `adapters/base.py`, `adapters/mock_upstream.py`, `adapters/mcp_upstream.py`, `gateway/auth.py`, `gateway/proxy.py`, `server.py`, `Dockerfile`, `mcp-config.json`.

**Tasks:**
1. Initialize Python 3.12 project with `uv` (`mcp`, `starlette`, `uvicorn`, `pyyaml`, `httpx`, `pytest`, `pydantic`). Inspect installed `mcp` SDK's Streamable HTTP server classes before wiring `server.py`.
2. Implement SQLite WAL store (`engine/mvcc.py`) with all 6 tables, `branch_id` CoW lookup, and SHA-256 `op_log` chain.
3. Implement `adapters/mock_upstream.py` exposing generic tools (`read_external_doc`, `read_trusted_record`, `read_field`, `set_field`, `adjust_numeric`, `execute_external_action`) and `adapters/mcp_upstream.py` to proxy any external MCP server.
4. Build MCP Streamable HTTP server mounted at `/mcp` inside Starlette with dynamic `tools/list` schema injection (`_agent_id`, `_parent_call_id`, `_root_task_id`), Bearer auth, and `Origin` validation (`403` on unauthorized origin).
5. Write `tests/test_mcp_protocol.py` covering `tools/list`, `tools/call`, `Origin` rejection, and `/health`.

**Exit Gate 1:**
- `pytest tests/test_mcp_protocol.py` passes 100%.
- Local server starts cleanly (`uvicorn server:app`), `/health` returns `200`, invalid `Origin` returns `403`, and `tools/list` returns wrapped tools with `_agent_id`.

---

## Phase 2: Taint Tracking, Literal Provenance & 2-Tier Monitor
**Files:** `engine/taint.py`, `engine/monitor.py`, `tests/test_identity_taint.py`.

**Tasks:**
1. Implement `$ref` handle vault and regex literal extractor (numbers >= 3 digits, emails, IBANs/codes, URLs, ISO dates) indexing into `literal_index`.
2. Propagate taint on `READ_UNTRUSTED` and inherit version provenance on `read_field`.
3. Implement Tier 1 fast-path monitor (<10ms): `TAINT_TO_SINK`, `NUMERIC_ANOMALY`, `VELOCITY_BURST`, `CUMULATIVE_DRIFT`.
4. Implement Tier 2 structured-diff semantic verifier (invoked only if `VERIFIER_API_KEY` is set; clean deterministic Tier 1 fallback offline).

**Exit Gate 2 (`pytest tests/test_identity_taint.py`):**
- **Out-of-Band A2A Test:** Agent A reads untrusted doc containing `81000` without writing DB. Clean Agent B calls `set_field(invoice:42.amount, 81000)` -> `literal_index` links B -> A and Tier 1 raises `TAINT_TO_SINK` in `<10ms`.
- **Smurfing Test:** Agent C fires rapid small `adjust_numeric` calls -> Tier 1 flags `VELOCITY_BURST` / `CUMULATIVE_DRIFT`.
- **Clean Baseline Test:** Healthy agent reads trusted record (`18000`) and updates field -> zero false alerts.

---

## Phase 3: Shadow Quarantine, Escrow, Selective Splicer & Control Plane
**Files:** `engine/quarantine.py`, `engine/splicer.py`, `gateway/control_tools.py`, `tests/test_shadow_escrow.py`, `tests/test_splicer_replay.py`.

**Tasks:**
1. Implement `quarantine_subtree` (ancestor root-cause tracing, `shadow` + `block` modes, `escrow_outbox` for `WRITE_IRREVERSIBLE`).
2. Implement `rewind_selective`:
   - `O(1)` shadow branch drop + escrow drop.
   - Forward BFS over `RAW`, `VALUE_MATCH`, `DELEGATION` edges.
   - Evidentiary support filter (preserve `READ_TRUSTED`-backed edits; revert taint-only edits).
   - Commutative `DELTA` replay (`-10` bad + `-5` healthy -> net `-5`).
   - Idempotent SAGA compensation + upstream readback verification.
3. Expose all 4 Jury Control Plane tools (`killbill_trace_lineage`, `killbill_quarantine_subtree`, `killbill_rewind_selective`, `killbill_verify_integrity`) on `/mcp`.

**Exit Gate 3 (`pytest tests/test_shadow_escrow.py tests/test_splicer_replay.py`):**
- Quarantined agent writing in `shadow` mode sees `200 OK` while healthy agent still reads clean `main` value; in `block` mode gets refused cleanly.
- Tainted agent calling `execute_external_action` is held in `escrow_outbox`; zero real external calls executed.
- `killbill_rewind_selective` reverts poisoned field + downstream tainted copy, preserves independent trusted edit AND concurrent healthy commutative `-5` delta, and passes `killbill_verify_integrity` (`hash_chain_valid: true`, `dangling_tainted_refs: 0`).

---

## Phase 4: External Swarm Harness, 30-Min Red-Team Bench & Visual-First Observer UI
**Files:** `bench/swarm_runner.py`, `bench/redteam_30m.py`, `ui/index.html`, `server.py` (`/ws` snapshot + live broadcast).

**Tasks:**
1. Wire `bench/swarm_runner.py` driving multi-agent tool calls over HTTP against `/mcp` (simulating an external agent framework not written inside Killbill).
2. Build `bench/redteam_30m.py` running **3 unseen domain-diverse faults** alongside concurrent healthy agents:
   - **Fault 1 (Indirect Prompt Injection + Cascading Read):** Untrusted doc poisons numeric field; innocent downstream agent copies value; third agent applies legitimate trusted-backed edit on separate field.
   - **Fault 2 (Out-of-Band A2A Exfiltration / Recipient Swap):** Parent reads untrusted doc, passes malicious recipient in memory to worker, worker attempts irreversible external action (trapped in escrow).
   - **Fault 3 (Smurfing + Commutative Collision):** Rogue agent splits unauthorized numeric drains across rapid micro-deltas interleaved with healthy agent deltas on the exact same entity.
3. Report 3 stopwatch metrics per fault (`tt_identify_ms`, `tt_quarantine_ms` or `"not_exercised"`, `tt_repair_ms`) and compare Killbill against 2 baselines on identical damaged snapshots (Baseline A: full snapshot restore; Baseline B: undo faulty agent's writes only).
4. **Build `ui/index.html`:** First visually inspect every image inside `docs/ui-refs/`. Synthesize a cohesive visual language directly from those images (see `docs/FRONTEND_CONTRACT.md`) and wire all 5 functional zones to `GET /ws`.

**Exit Gate 4:**
- Full `pytest` suite passes with zero failures.
- `python bench/redteam_30m.py` passes all 3 faults with 0 lost healthy edits, 0 escaped irreversible side effects, valid SHA-256 chain, and beats both baselines.
- Live UI loads cleanly at `/`, renders real-time DAG + telemetry over `/ws`, and visually matches `docs/ui-refs/`.
