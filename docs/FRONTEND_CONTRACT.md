# Killbill Observer Frontend Contract (`FRONTEND_CONTRACT.md`)

## Visual Design Mandate (Read Images First — Do Not Design From Text)

**CRITICAL INSTRUCTION FOR CODING AGENT:**
1. **Before writing a single line of HTML/CSS/JS**, directly open and visually inspect **every image file** placed in `docs/ui-refs/`.
2. **Derive the entire visual design system directly from those reference images** — do NOT invent colors, fonts, shadows, layouts, or generic AI dashboard styling from text descriptions.
3. Let the reference images directly govern:
   - Base polarity (pick one unified polarity from the references and commit cleanly across the whole screen — never clash light and dark panes accidentally).
   - Surface hierarchy, corner radii, borders, grid/dot-matrix textures, and spacing density.
   - Typography weight, numeric display style, and hierarchy.
   - Accent color usage and telemetry/meter styling.
   - Node-graph styling (node card proportions, curved connector style, inline edge status badges, inspector drawer structure).
4. After building `ui/index.html`, visually check your rendered output (or review your layout/CSS carefully against the images in `docs/ui-refs/`) to ensure it genuinely looks like it belongs in the same design family as the references.

---

## Functional Scope & Data Bindings Only

Lightweight single-page live observer (`ui/index.html`, zero heavy build tooling required — clean HTML/CSS/JS + lightweight graph library like Cytoscape.js or crisp custom SVG/Canvas) served at `/` and bound to `GET /ws`.

Judges drive actions via Claude MCP; this screen provides instant live visual verification of everything Killbill catches and repairs.

### 5 Required Functional Zones

1. **Header / Telemetry Strip**
   - Brand mark: **KILLBILL** + live WebSocket connection status (`LIVE` / `RECONNECTING`).
   - Live counters hydrated from `SNAPSHOT` & events: `Total Ops`, `Active Agents`, `Quarantined`, `Escrowed`, and `Integrity` (short head SHA-256 + valid/invalid state).
   - Latest incident stopwatch metrics: `TT-Identify`, `TT-Quarantine`, `TT-Repair` (in `ms`) + compact incident timeline progress view.

2. **Primary Workspace: Live Causal DAG**
   - Interactive directed graph showing all operations (`op_id`) and causal propagation edges in real time.
   - **Node payload shown:** `agent_id`, `tool_name`, `entity_key`, and distinct visual state for:
     - Clean / Trusted Committed (`main`)
     - Tainted / Flagged
     - Shadow-Quarantined (`shadow_*` branch visually separated from `main`)
     - Escrowed (`HELD` irreversible action)
     - Reverted (dimmed / marked undone after `killbill_rewind_selective`)
     - Preserved Survivor (highlighted healthy op that survived selective splice)
   - **Edge labels:** `RAW`, `VALUE_MATCH`, `DELEGATION`.
   - **Node Selection:** Clicking any node opens an Inspector Panel showing exact details (`op_id`, `agent_id`, `branch_id`, `old_val`, `new_val`, `read_deps`, `provenance`, `compensate_json`, `entry_hash`).

3. **Agent & Branch Roster**
   - Live list of agents split cleanly by active branch (`main` healthy vs `shadow_*` quarantined) with `taint_level` and `quarantine_mode`.

4. **Escrow Outbox & Rewind Diff Panel**
   - **Escrow View:** Trapped `WRITE_IRREVERSIBLE` calls (`tool_name`, target/args, reason, `HELD`/`DROPPED`).
   - **Rewind Diff View:** Clear two-part proof of the last `killbill_rewind_selective` run:
     - `Reverted Bad Changes` (entity, old -> restored value, reason).
     - `Preserved Healthy Work` (entity, surviving value or replayed delta, reason).

5. **Tamper-Evident Operation Feed**
   - Compact chronological stream of `op_log` events (`seq`, timestamp, `agent_id`, `tool_name`, `entity_key`, `status`, truncated `entry_hash`).

### WebSocket Binding Rules
- Connect to `ws(s)://<current-host>/ws` with auto-reconnect.
- Hydrate complete state from initial `SNAPSHOT` frame.
- Apply incremental updates (`OP_LOGGED`, `ALERT_RAISED`, `AGENT_QUARANTINED`, `ESCROW_HELD`, `REWIND_EXECUTED`, `INTEGRITY_CHECK`) smoothly without full page reloads.
- Keep UI **read-only by default** so judges know every mutation comes authentically from Claude MCP + external agents.
