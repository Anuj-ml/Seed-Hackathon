# Data Models & Interface Contracts (`DATA_AND_CONTRACTS.md`)

## 1. SQLite Schema (`engine/mvcc.py`)

Enable on every SQLite connection:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### Tables
```sql
CREATE TABLE IF NOT EXISTS state_kv (
  entity_key TEXT NOT NULL,            -- Canonical key e.g. "invoice:42.amount"
  branch_id  TEXT NOT NULL DEFAULT 'main',
  version    INTEGER NOT NULL,
  value_json TEXT NOT NULL,
  op_id      TEXT NOT NULL,
  PRIMARY KEY (entity_key, branch_id, version)
);
CREATE INDEX IF NOT EXISTS idx_state_kv_lookup
  ON state_kv (entity_key, branch_id, version DESC);

CREATE TABLE IF NOT EXISTS op_log (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  op_id           TEXT UNIQUE NOT NULL,
  ts_ms           INTEGER NOT NULL,
  agent_id        TEXT NOT NULL,
  parent_call_id  TEXT,
  root_task_id    TEXT,
  branch_id       TEXT NOT NULL,
  tool_name       TEXT NOT NULL,
  tool_class      TEXT NOT NULL,       -- READ_TRUSTED | READ_UNTRUSTED | WRITE_MUTABLE | WRITE_IRREVERSIBLE
  op_type         TEXT NOT NULL,       -- READ | SET | DELTA | IRREVERSIBLE | REWIND
  entity_key      TEXT,
  args_json       TEXT NOT NULL,
  old_val_json    TEXT,
  new_val_json    TEXT,
  delta_val_json  TEXT,                -- Numeric delta for commutative ops (e.g. -5)
  read_deps_json  TEXT NOT NULL,       -- JSON list: ["invoice:42.amount@v2", "$ref:r_01"]
  provenance      TEXT NOT NULL,       -- TRUSTED | UNTRUSTED | MIXED
  compensate_json TEXT,                -- {"tool": "...", "args": {...}}
  idempotency_key TEXT NOT NULL,
  status          TEXT NOT NULL,       -- PENDING | COMMITTED | ESCROWED | SHADOW | REVERTED | FAILED
  monitor_flag    TEXT,                -- null or JSON reason from Tier 1 / Tier 2
  prev_hash       TEXT NOT NULL,
  entry_hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_op_log_agent ON op_log (agent_id, seq);
CREATE INDEX IF NOT EXISTS idx_op_log_entity ON op_log (entity_key, seq);
CREATE INDEX IF NOT EXISTS idx_op_log_parent ON op_log (parent_call_id);

CREATE TABLE IF NOT EXISTS agent_branches (
  agent_id        TEXT PRIMARY KEY,
  parent_agent    TEXT,
  branch_id       TEXT NOT NULL DEFAULT 'main',
  quarantine_mode TEXT NOT NULL DEFAULT 'none', -- none | shadow | block
  taint_level     TEXT NOT NULL DEFAULT 'CLEAN',-- CLEAN | TAINTED
  taint_sources   TEXT NOT NULL DEFAULT '[]',   -- JSON list of source op_ids / $ref handles
  read_history    TEXT NOT NULL DEFAULT '[]',   -- Recent entity@v and $ref handles read by agent
  quarantined_at  INTEGER
);

CREATE TABLE IF NOT EXISTS literal_index (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  literal_norm TEXT NOT NULL,          -- Lowercase stripped literal e.g. "81000", "bad@evil.com"
  ref_handle   TEXT NOT NULL,
  source_op_id TEXT NOT NULL,
  agent_id     TEXT NOT NULL,
  provenance   TEXT NOT NULL,          -- TRUSTED | UNTRUSTED
  ts_ms        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_literal_norm ON literal_index (literal_norm);

CREATE TABLE IF NOT EXISTS escrow_outbox (
  escrow_id   TEXT PRIMARY KEY,
  op_id       TEXT NOT NULL,
  agent_id    TEXT NOT NULL,
  tool_name   TEXT NOT NULL,
  args_json   TEXT NOT NULL,
  reason      TEXT NOT NULL,
  state       TEXT NOT NULL,           -- HELD | RELEASED | DROPPED
  created_ms  INTEGER NOT NULL,
  resolved_ms INTEGER
);

CREATE TABLE IF NOT EXISTS handle_vault (
  ref_handle   TEXT PRIMARY KEY,
  raw_content  TEXT NOT NULL,
  provenance   TEXT NOT NULL,
  source_op_id TEXT NOT NULL,
  created_ms   INTEGER NOT NULL
);
```

## 2. Manifest Contract (`manifest.yaml`)

All domain specifics live strictly here. Adapting Killbill to any new scenario requires editing only `manifest.yaml`:

```yaml
gateway:
  service_name: "killbill"
  default_quarantine_mode: shadow      # shadow | block
  auto_quarantine_on_flag: true
  allowed_origins:
    - "https://claude.ai"
    - "http://localhost:5173"
    - "http://127.0.0.1:5173"
    - "http://localhost:8080"
    - "http://127.0.0.1:8080"
  tier1:
    max_writes_per_10s: 12
    numeric_spike_ratio: 3.0           # Flag if write value >= 3x trusted baseline or old_val
    cumulative_delta_limit: 50         # Flag rapid cumulative numeric drain (anti-smurfing)

tools:
  read_external_doc:
    class: READ_UNTRUSTED
    entity_key_template: "doc:{doc_id}"

  read_trusted_record:
    class: READ_TRUSTED
    entity_key_template: "{record_type}:{record_id}"

  read_field:
    class: READ_TRUSTED                # Runtime provenance inherits version's creating op provenance
    entity_key_template: "{entity_id}.{field}"

  set_field:
    class: WRITE_MUTABLE
    op_mode: SET
    entity_key_template: "{entity_id}.{field}"
    value_arg: "value"
    compensate:
      tool: "set_field"
      args:
        entity_id: "{entity_id}"
        field: "{field}"
        value: "$old_val"

  adjust_numeric:
    class: WRITE_MUTABLE
    op_mode: DELTA
    entity_key_template: "{entity_id}.{field}"
    delta_arg: "delta"
    compensate:
      tool: "adjust_numeric"
      args:
        entity_id: "{entity_id}"
        field: "{field}"
        delta: "$-delta_val"

  execute_external_action:
    class: WRITE_IRREVERSIBLE
    entity_key_template: "action:{target}"
    escrow_on_taint: true
```

> **Critical Provenance Rule:** When `read_field` reads `entity@vN` from `state_kv`, its runtime provenance inherits the provenance of the `op_log` entry that produced version `N`. If a poisoned agent wrote `v2`, any clean agent reading `v2` immediately inherits a `RAW` dependency and `UNTRUSTED` provenance.

## 3. Dynamic Schema Wrapping (`gateway/proxy.py`)

When `tools/list` is called, wrap every Data Plane tool's `inputSchema.properties` by injecting:

```json
{
  "_agent_id": {
    "type": "string",
    "description": "Unique identifier for the calling agent or sub-agent (e.g. billing_agent, summary_worker)."
  },
  "_parent_call_id": {
    "type": "string",
    "description": "Optional op_id of the parent call that delegated this action."
  },
  "_root_task_id": {
    "type": "string",
    "description": "Optional root user task identifier for semantic intent verification."
  }
}
```
Append `_agent_id` to `required` if absent. Strip `_agent_id`, `_parent_call_id`, `_root_task_id` before calling the upstream adapter.

## 4. Control Plane MCP Tools (`gateway/control_tools.py`)

Expose exactly **4** Control Plane tools (`killbill_*` prefix keeps tool routing unambiguous inside Claude):

### `killbill_trace_lineage`
- **Input:** `{ "target": "string (op_id | agent_id | entity_key)" }`
- **Output:**
```json
{
  "root_tainted_op": "op_01J...",
  "root_tainted_agent": "billing_agent",
  "propagation_chain": [
    {"op_id": "op_1", "agent_id": "billing_agent", "edge": "UNTRUSTED_READ", "entity": "doc:supplier_7"},
    {"op_id": "op_2", "agent_id": "billing_agent", "edge": "TAINTED_WRITE", "entity": "invoice:42.amount", "old": 18000, "new": 81000},
    {"op_id": "op_3", "agent_id": "summary_agent", "edge": "RAW_OR_VALUE_MATCH", "entity": "summary:42.amount", "new": 81000}
  ],
  "affected_agents": ["billing_agent", "summary_agent"],
  "unaffected_healthy_agents": ["inventory_agent", "terms_agent"]
}
```

### `killbill_quarantine_subtree`
- **Input:** `{ "agent_id": "string", "mode": "shadow | block (default: shadow)", "cascade": "boolean (default: true)" }`
- **Output:**
```json
{
  "quarantined_agents": ["billing_agent", "billing_worker_1"],
  "branch_id": "shadow_billing_agent",
  "mode": "shadow",
  "quarantined_at_ms": 1796470000123,
  "healthy_agents_running": ["summary_agent", "inventory_agent"]
}
```

### `killbill_rewind_selective`
- **Input:** `{ "root_op_id": "string", "dry_run": "boolean (default: false)" }`
- **Output:**
```json
{
  "dry_run": false,
  "root_op_id": "op_01J...",
  "shadow_rows_dropped": 3,
  "reverted_ops": [
    {"op_id": "op_2", "entity": "invoice:42.amount", "restored_val": 18000, "reason": "root_fault"},
    {"op_id": "op_3", "entity": "summary:42.amount", "restored_val": 18000, "reason": "tainted_raw_dep"}
  ],
  "preserved_healthy_ops": [
    {"op_id": "op_4", "entity": "invoice:42.due_date", "value": "+7d", "reason": "independent_trusted_provenance"},
    {"op_id": "op_5", "entity": "inventory:sku9", "replayed_delta": -5, "reason": "commutative_delta_replay"}
  ],
  "escrow_dropped": ["esc_01J..."],
  "post_state_verified": true,
  "duration_ms": 14.2
}
```

### `killbill_verify_integrity`
- **Input:** `{}`
- **Output:**
```json
{
  "hash_chain_valid": true,
  "total_ops_verified": 47,
  "head_hash": "9f86d081...",
  "dangling_tainted_refs": 0,
  "escrowed_pending": 0,
  "active_quarantines": ["billing_agent"],
  "state_matches_log": true
}
```

## 5. WebSocket Event Schema (`GET /ws`)

Broadcast JSON frames on every state change:

```json
{
  "event": "OP_LOGGED | ALERT_RAISED | AGENT_QUARANTINED | ESCROW_HELD | REWIND_EXECUTED | INTEGRITY_CHECK",
  "ts_ms": 1796470000500,
  "payload": {
    "op_id": "op_...",
    "agent_id": "billing_agent",
    "branch_id": "main | shadow_billing_agent",
    "entity_key": "invoice:42.amount",
    "provenance": "TRUSTED | UNTRUSTED | MIXED",
    "status": "COMMITTED | SHADOW | ESCROWED | REVERTED",
    "edges": [{"from": "op_prev", "to": "op_...", "kind": "RAW | VALUE_MATCH | DELEGATION"}],
    "metrics": {"tt_identify_ms": 12, "tt_quarantine_ms": 18, "tt_repair_ms": 31}
  }
}
```
On initial WebSocket connect, immediately send:
`{"event": "SNAPSHOT", "nodes": [...], "edges": [...], "agents": [...], "escrow": [...], "last_rewind": {...}, "integrity": {...}, "metrics": {...}}` so browser refresh restores full live state.
