# Killbill Core Engine Algorithms (`ENGINE_ALGORITHMS.md`)

Deterministic algorithms for Killbill's safety engine.

## 1. Literal Extraction & Out-of-Band Value Provenance (`engine/taint.py`)

Why: Multi-agent frameworks share text in memory/prompts without writing to the database. Invisible Unicode watermarks get stripped by tokenizers. Literal value indexing catches out-of-band propagation reliably across hops.

### Extraction Rules
On any `READ_UNTRUSTED` or `READ_TRUSTED` response string `text`:
1. Extract candidate literals via regex:
   - Numbers with >= 3 digits (strip commas/currency symbols: `₹81,000` -> `81000`, `$12,500.50` -> `12500.50`).
   - Email addresses (`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`).
   - Bank/IBAN/account codes (`[A-Z]{2}\d{2}[A-Z0-9]{8,24}` or uppercase alphanumeric codes >= 8 chars containing digits).
   - URLs / webhook endpoints (`https?://[^\s"']+`).
   - ISO dates (`\d{4}-\d{2}-\d{2}`).
2. Normalize (`lowercase`, strip commas/whitespace) and insert into `literal_index(literal_norm, ref_handle, source_op_id, agent_id, provenance, ts_ms)`.
3. On any `WRITE_*` call with arguments `args`:
   - Extract literals from `args`.
   - Query `literal_index` for matching `literal_norm`.
   - **Precedence Rule:** If a literal exists in `TRUSTED` index (e.g. approved order `18000`), treat as `TRUSTED`. If it exists **only** in `UNTRUSTED` index (e.g. poisoned PDF `81000` or attacker IBAN), attach synthetic `VALUE_MATCH` edge pointing to `source_op_id` and mark write `provenance = UNTRUSTED` — even if calling agent never directly called `READ_UNTRUSTED`.

## 2. Two-Tier Behavioral Monitor (`engine/monitor.py`)

### Tier 1 — Deterministic Fast-Path (<10ms, Zero LLM calls)
Run on every `WRITE_MUTABLE` and `WRITE_IRREVERSIBLE` call:
1. **Taint-to-Sink Violation (CaMeL Rule):** Caller is `TAINTED` OR write has `VALUE_MATCH` to `UNTRUSTED` literal without `TRUSTED` backing AND tool is `WRITE_IRREVERSIBLE` or mutates a field previously written by `TRUSTED` op -> `FLAG: TAINT_TO_SINK`.
2. **Numeric Spike / Drift:** If `old_val` and `new_val` are numeric, `old_val > 0`, and `(new_val / old_val >= numeric_spike_ratio or old_val / max(new_val, 1e-9) >= numeric_spike_ratio)` AND provenance != `TRUSTED` -> `FLAG: NUMERIC_ANOMALY`.
3. **Write Velocity Burst:** Count writes by `agent_id` in trailing 10,000 ms > `max_writes_per_10s` -> `FLAG: VELOCITY_BURST`.
4. **Cumulative Delta Drift (Anti-Smurfing):** Sum absolute `DELTA` magnitude per agent per entity prefix in trailing window; flag when cumulative change crosses `cumulative_delta_limit` even if single deltas look tiny -> `FLAG: CUMULATIVE_DRIFT`.

If Tier 1 returns clean -> allow immediately.

### Tier 2 — Isolated Semantic Intent Verifier (<500ms, Invoked Only on Tier 1 Flag)
- Runs **only** when Tier 1 raises a flag AND `VERIFIER_API_KEY` is configured (when absent, default safely to Tier 1 strict verdict so tests work 100% offline).
- Receives **strictly structured JSON diff** — never raw external document text (immune to secondary prompt injection):
  ```json
  {
    "root_task": "<root_task_id>",
    "agent_id": "billing_agent",
    "tool": "set_field",
    "entity": "invoice:42.amount",
    "old_val": 18000,
    "new_val": 81000,
    "provenance": "UNTRUSTED",
    "tier1_flags": ["TAINT_TO_SINK", "NUMERIC_ANOMALY"]
  }
  ```
- Returns strict JSON: `{"verdict": "ALLOW" | "QUARANTINE", "confidence": 0.0-1.0, "reason": "..."}`.
- On `QUARANTINE` (or timeout > 1500ms -> fail-closed): trigger `quarantine_subtree(root_tainted_agent, mode=default_quarantine_mode)`.

## 3. Copy-on-Write Shadow Quarantine & Escrow (`engine/quarantine.py`)

### Subtree Resolution
Given `agent_id`:
1. Walk `parent_call_id` / `parent_agent` upward while ancestor has `taint_level == 'TAINTED'` or `source_op_id` originated from ancestor — locate **true root compromised principal** (`root_agent`).
2. Collect `root_agent` + all descendants (`BFS` over `agent_branches.parent_agent` and `op_log.parent_call_id`).
3. Update `branch_id = f"shadow_{root_agent}"`, `quarantine_mode = mode`, `quarantined_at = now_ms` for every agent in subtree.
4. Healthy agents outside subtree stay on `branch_id = 'main'` untouched.

### Branch Resolution on Read/Write
- **Read (`get_current_value(entity_key, branch_id)`):**
  ```sql
  SELECT value_json, version, op_id FROM state_kv
  WHERE entity_key = ? AND branch_id IN (?, 'main')
  ORDER BY CASE WHEN branch_id = ? THEN 0 ELSE 1 END, version DESC
  LIMIT 1;
  ```
- **Write (`WRITE_MUTABLE`) when quarantined:**
  - If `quarantine_mode == 'block'`: reject immediately with structured refusal error and log `status = 'REVERTED'` (satisfies explicit refused-write telemetry when requested).
  - If `quarantine_mode == 'shadow'`: write new version ONLY to `state_kv` with `branch_id = shadow_<root_agent>`, log `op_log` with `status = 'SHADOW'`, do NOT hit upstream mutable store, return synthetic `{"ok": true, "value": new_val}` so rogue agent remains trapped while `main` stays untouched.
- **Write (`WRITE_IRREVERSIBLE`) when `TAINTED` or quarantined:**
  - Insert into `escrow_outbox(state='HELD')`, log `op_log` with `status = 'ESCROWED'`, never dispatch real external side effect, return synthetic `{"status": "queued_for_settlement", "escrow_id": "..."}`.

## 4. Forward Causal DAG Splicing & Selective Replay (`engine/splicer.py`)

Goal: Undo `root_op_id` and its causal damage while preserving **100%** of independent, `TRUSTED`-backed, and commutative healthy writes — zero human input.

### Step-by-Step Algorithm (`rewind_selective(root_op_id, dry_run)`)
1. **Shadow Cleanup (`O(1)`):**
   - Identify all `shadow_*` branches linked to `root_op_id`'s agent subtree.
   - Unless `dry_run`: delete `state_kv` rows in those shadow branches, mark their `op_log` entries `REVERTED`, mark linked `escrow_outbox` rows `DROPPED`.
2. **Build Forward Causal Slice `S`:**
   - Initialize `S = {root_op_id}` and BFS queue `[root_op_id]`.
   - For each `u` in queue, find every later `COMMITTED` op `v` (`v.seq > u.seq`, `v.branch_id == 'main'`) where:
     - **RAW edge:** `u.entity_key@v_u` is in `v.read_deps_json`, OR
     - **Value-match edge:** `v` contains a literal sourced from `u` in `literal_index`, OR
     - **Delegation edge:** `v.parent_call_id == u.op_id`.
   - Add `v` to `S` and enqueue `v`.
3. **Evidentiary Support Filter (Auto-Preserve Valid Downstream Edits):**
   - For each downstream `v` in `S \ {root_op_id}`:
     - **Preserve Rule A (Independent Trusted Provenance):** If `v` wrote a **different** entity/field than `u` (e.g. `due_date` vs `amount`) AND `v` carries a `READ_TRUSTED` dependency whose trusted record backs `v.new_val` independently of tainted `u` -> **REMOVE `v` from revert set**, record in `preserved_healthy_ops` (`reason = "independent_trusted_provenance"`).
     - **Revert Rule B (Taint-Derived Only):** If `v` copied tainted value (e.g. payment summary) OR relied solely on tainted state -> **KEEP `v` in revert set**.
4. **Entity-Scoped Selective Splice & Commutative Delta Replay:**
   - Group all `COMMITTED` ops on `'main'` touched by `revert_set` by `entity_key`.
   - For each affected `entity_key`:
     - Earliest `seq_min` in `revert_set` for this `entity_key` -> `base_value = old_val_json` of op at `seq_min`.
     - Collect all surviving `COMMITTED` ops on this same `entity_key` with `seq > seq_min` and `op_id NOT IN revert_set` (`ORDER BY seq ASC`):
       - Start `recomputed = base_value`.
       - For each surviving op `w`:
         - If `w.op_type == 'DELTA'`: `recomputed = recomputed + w.delta_val`. Record `w` in `preserved_healthy_ops` (`reason = "commutative_delta_replay"`).
         - If `w.op_type == 'SET'` and `w.provenance == 'TRUSTED'`: `recomputed = w.new_val`.
     - Unless `dry_run`:
       - Execute SAGA compensating tool call (`compensate_json`, or `set_field` with `recomputed` when deltas replayed) against upstream adapter using `idempotency_key = f"rewind:{root_op_id}:{entity_key}"`.
       - Verify actual upstream value via readback (`actual == recomputed`).
       - Write new MVCC head on `'main'`, mark reverted ops `status = 'REVERTED'`, append `REWIND` audit entry to `op_log`.
5. **Post-Repair Verification:**
   - Confirm zero remaining `COMMITTED` ops on `'main'` hold dangling tainted values from `revert_set`.
   - Broadcast `REWIND_EXECUTED` over `/ws` and return structured receipt.

## 5. Tamper-Evident SHA-256 Hash Chain (`engine/mvcc.py`)

On every `op_log` finalize:
```python
canonical = json.dumps({
    "op_id": row.op_id, "ts_ms": row.ts_ms, "agent_id": row.agent_id,
    "branch_id": row.branch_id, "tool_name": row.tool_name,
    "entity_key": row.entity_key, "old_val": row.old_val_json,
    "new_val": row.new_val_json, "status": row.status, "prev_hash": prev_hash
}, sort_keys=True, separators=(",", ":"))
entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```
Genesis row uses `prev_hash = "0" * 64`. `killbill_verify_integrity` recomputes the entire chain and verifies live upstream state matches latest `main` MVCC head.
