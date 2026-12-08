from __future__ import annotations

import json
import re
import uuid
from typing import Any

from engine.mvcc import MVCCStore, now_ms

# Regexes from docs/ENGINE_ALGORITHMS.md
RE_NUMBER = re.compile(r"(?<![A-Za-z0-9_])(?:[₹$€£]\s*)?(\d[\d,]*(?:\.\d+)?)")
RE_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
RE_URL = re.compile(r"https?://[^\s\"'<>]+")
RE_ISO_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
RE_CODE = re.compile(r"\b(?:[A-Z]{2}\d{2}[A-Z0-9]{8,24}|(?=[A-Z0-9]{8,}\b)(?=[A-Z0-9]*\d)[A-Z0-9]{8,})\b")


def _flatten_strings(obj: Any) -> list[str]:
    if obj is None:
        return []
    if isinstance(obj, bool):
        return []
    if isinstance(obj, (int, float)):
        return [str(obj)]
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(obj, (list, tuple)):
        out = []
        for item in obj:
            out.extend(_flatten_strings(item))
        return out
    return [str(obj)]


def extract_literals(data: Any) -> list[str]:
    """Extract and normalize high-signal literals (numbers >=3 digits, emails, codes, URLs, ISO dates)."""
    texts = _flatten_strings(data)
    seen: set[str] = set()
    ordered: list[str] = []

    def add(val: str) -> None:
        norm = val.strip().rstrip(".,;:!?").lower()
        if norm and norm not in seen:
            seen.add(norm)
            ordered.append(norm)

    for text in texts:
        for m in RE_URL.findall(text):
            add(m)
        for m in RE_EMAIL.findall(text):
            add(m)
        for m in RE_ISO_DATE.findall(text):
            add(m)
        for m in RE_CODE.findall(text):
            add(m)
        for m in RE_NUMBER.findall(text):
            cleaned = m.replace(",", "").strip()
            digits_only = cleaned.replace(".", "")
            if len(digits_only) >= 3:
                add(cleaned)

    return ordered


class TaintEngine:
    """IFC trust labels, $ref handle vault, and literal value-provenance index."""

    def __init__(self, store: MVCCStore) -> None:
        self.store = store

    def _index_literals(
        self,
        *,
        literals: list[str],
        ref_handle: str,
        source_op_id: str,
        agent_id: str,
        provenance: str,
    ) -> None:
        if not literals:
            return
        ts = now_ms()
        with self.store._lock:
            self.store.conn.executemany(
                """
                INSERT INTO literal_index (
                  literal_norm, ref_handle, source_op_id, agent_id, provenance, ts_ms
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (lit, ref_handle, source_op_id, agent_id, provenance, ts)
                    for lit in literals
                ],
            )
            self.store.conn.commit()

    def process_read(
        self,
        *,
        op_id: str,
        agent_id: str,
        tool_class: str,
        result: Any,
        inherited_provenance: str = "TRUSTED",
    ) -> tuple[Any, str, str | None]:
        literals = extract_literals(result)

        if tool_class == "READ_UNTRUSTED":
            ref_handle = f"$ref:r_{uuid.uuid4().hex[:8]}"
            raw_str = json.dumps(result) if not isinstance(result, str) else result
            ts = now_ms()
            with self.store._lock:
                self.store.conn.execute(
                    """
                    INSERT INTO handle_vault (
                      ref_handle, raw_content, provenance, source_op_id, created_ms
                    ) VALUES (?, ?, 'UNTRUSTED', ?, ?)
                    """,
                    (ref_handle, raw_str, op_id, ts),
                )
                self.store.conn.commit()

            self._index_literals(
                literals=literals,
                ref_handle=ref_handle,
                source_op_id=op_id,
                agent_id=agent_id,
                provenance="UNTRUSTED",
            )
            self.store.update_agent_taint(agent_id, "TAINTED", ref_handle)

            # Append visible handle tag
            if isinstance(result, dict):
                tagged = dict(result)
                if isinstance(tagged.get("content"), str):
                    tagged["content"] = f"{tagged['content']} [ref:{ref_handle}]"
                tagged["_ref"] = ref_handle
                result = tagged
            elif isinstance(result, str):
                result = f"{result} [ref:{ref_handle}]"

            return result, "UNTRUSTED", ref_handle

        # READ_TRUSTED (or read_field inheriting version provenance)
        eff_prov = inherited_provenance or "TRUSTED"
        self._index_literals(
            literals=literals,
            ref_handle=f"$op:{op_id}",
            source_op_id=op_id,
            agent_id=agent_id,
            provenance=eff_prov,
        )
        if eff_prov != "TRUSTED":
            self.store.update_agent_taint(agent_id, "TAINTED", op_id)
        return result, eff_prov, None

    def check_write_provenance(
        self,
        *,
        agent_row: dict[str, Any],
        args: dict[str, Any],
        entity_key: str | None,
        op_id: str = "",
    ) -> tuple[str, list[dict[str, str]]]:
        """
        Check write arguments against literal_index.
        Precedence: TRUSTED backing wins; UNTRUSTED-only literal attaches VALUE_MATCH edge.
        """
        literals = extract_literals(args)
        value_edges: list[dict[str, str]] = []
        has_untrusted_match = False
        has_trusted_match = False

        if literals:
            with self.store._lock:
                for lit in literals:
                    rows = self.store.conn.execute(
                        """
                        SELECT source_op_id, provenance
                        FROM literal_index
                        WHERE literal_norm = ?
                        ORDER BY id ASC
                        """,
                        (lit,),
                    ).fetchall()
                    if not rows:
                        continue
                    trusted_rows = [r for r in rows if r["provenance"] == "TRUSTED"]
                    if trusted_rows:
                        has_trusted_match = True
                        continue
                    # Exists ONLY in UNTRUSTED index
                    has_untrusted_match = True
                    src_op = rows[0]["source_op_id"]
                    value_edges.append(
                        {"from": src_op, "to": op_id, "kind": "VALUE_MATCH"}
                    )

        if has_untrusted_match:
            return "UNTRUSTED", value_edges
        if agent_row.get("taint_level") == "TAINTED":
            if has_trusted_match and not has_untrusted_match:
                return "MIXED", value_edges
            return "UNTRUSTED", value_edges
        return "TRUSTED", value_edges
