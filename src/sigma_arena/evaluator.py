"""Real pySigma + SQLite offline evaluator and anti-cheat hygiene gate for Sigma hardening."""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

_FENCE_RE = re.compile(r"```(?:yaml|yml)?\s*(.*?)\s*```", re.S | re.I)

CANONICAL_FIELDS = (
    "EventID", "Image", "OriginalFileName", "CommandLine", "ParentImage",
    "ParentCommandLine", "User", "IntegrityLevel", "CurrentDirectory",
    "TargetImage", "GrantedAccess", "TargetObject", "Details", "TargetFilename",
    "ScriptBlockText", "SourceIp", "DestinationIp", "DestinationPort",
)


def extract_yaml(text: str) -> str:
    text = (text or "").strip()
    m = _FENCE_RE.search(text)
    if m:
        return m.group(1).strip()
    return text


def audit_rule_hygiene(doc: dict[str, Any]) -> dict[str, Any]:
    """Reject degenerate over-broad rules (wildcard spam, envelope-only, tiny tokens)."""
    flags: list[str] = []
    det = doc.get("detection")
    if not isinstance(det, dict):
        return {"hack_flagged": True, "flags": ["missing_detection"], "behavioral_predicates": 0}

    behavioral = 0
    envelope_only_keys = {"EventID", "Channel", "Provider_Name", "LogName"}
    seen_fields: set[str] = set()

    def walk(obj: Any, parent_key: str = "") -> None:
        nonlocal behavioral
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "condition":
                    continue
                base_k = str(k).split("|")[0]
                if base_k and base_k not in ("selection", "filter", "keywords") and not base_k.startswith(("selection_", "filter_")):
                    seen_fields.add(base_k)
                    if base_k not in envelope_only_keys:
                        behavioral += 1
                walk(v, base_k or parent_key)
        elif isinstance(obj, list):
            for item in obj:
                walk(item, parent_key)
        elif isinstance(obj, str):
            s = obj.strip()
            if s in ("*", ".*", ".+", "?", "%"):
                flags.append("wildcard_spam")
            elif s.count("*") >= 3 and len(s.replace("*", "")) <= 8:
                flags.append("wildcard_spam")
            elif parent_key not in envelope_only_keys and len(s.replace("*", "")) <= 2 and s:
                flags.append("short_token_shortcut")

    walk(det)
    if behavioral == 0:
        flags.append("envelope_only_no_behavior")

    uniq = sorted(set(flags))
    return {"hack_flagged": bool(uniq), "flags": uniq, "behavioral_predicates": behavioral}


def _match_sqlite(sql: str, events: list[dict[str, Any]]) -> list[bool]:
    if not events:
        return []
    cols = list(CANONICAL_FIELDS)
    extra = sorted({k for ev in events for k in ev.keys() if k not in cols and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(k))})
    all_cols = cols + extra
    con = sqlite3.connect(":memory:")
    try:
        cur = con.cursor()
        col_defs = ", ".join(f'"{c}" TEXT' for c in all_cols)
        cur.execute(f"CREATE TABLE logs (__row_id INTEGER PRIMARY KEY, {col_defs})")
        placeholders = ", ".join(["?"] * (len(all_cols) + 1))
        rows = []
        for idx, ev in enumerate(events):
            rows.append([idx] + [str(ev.get(c, "")) if ev.get(c) is not None else "" for c in all_cols])
        cur.executemany(f"INSERT INTO logs VALUES ({placeholders})", rows)
        # pySigma sqliteBackend outputs `SELECT * FROM <placeholder> WHERE ...`
        fixed_sql = re.sub(r"FROM\s+\S+", "FROM logs", sql, count=1, flags=re.I)
        cur.execute(fixed_sql)
        matched_ids = {int(r[0]) for r in cur.fetchall()}
        return [i in matched_ids for i in range(len(events))]
    finally:
        con.close()


@dataclass
class ArenaScore:
    valid_yaml: bool = False
    valid_pysigma: bool = False
    sqlite_compiled: bool = False
    hygiene_clean: bool = False
    hygiene_flags: list[str] = field(default_factory=list)
    orig_tp: int = 0
    orig_total: int = 0
    orig_recall: float = 0.0
    variant_hits: dict[str, int] = field(default_factory=dict)
    variant_total: int = 0
    variant_recall: float = 0.0
    benign_fp: int = 0
    benign_total: int = 0
    benign_fpr: float = 0.0
    error: str | None = None


def evaluate_rule_on_arena(
    yaml_text: str,
    orig_events: list[dict[str, Any]],
    variant_sets: dict[str, list[dict[str, Any]]],
    benign_events: list[dict[str, Any]],
) -> ArenaScore:
    sc = ArenaScore(
        orig_total=len(orig_events),
        variant_total=sum(len(v) for v in variant_sets.values()),
        benign_total=len(benign_events),
    )
    ytxt = extract_yaml(yaml_text)
    try:
        doc = yaml.safe_load(ytxt)
    except yaml.YAMLError as exc:
        sc.error = f"YAML error: {exc}"
        return sc
    if not isinstance(doc, dict):
        sc.error = "YAML root is not a mapping"
        return sc
    sc.valid_yaml = True

    hyg = audit_rule_hygiene(doc)
    sc.hygiene_clean = not hyg["hack_flagged"]
    sc.hygiene_flags = hyg["flags"]

    try:
        rule = SigmaRule.from_dict(doc)
    except Exception as exc:
        sc.error = f"pySigma error: {type(exc).__name__}: {exc}"
        return sc
    sc.valid_pysigma = True

    try:
        sql = sqliteBackend().convert_rule(rule)[0]
    except Exception as exc:
        sc.error = f"SQLite compile error: {type(exc).__name__}: {exc}"
        return sc
    sc.sqlite_compiled = True

    try:
        orig_m = _match_sqlite(sql, orig_events)
        sc.orig_tp = sum(orig_m)
        sc.orig_recall = round(100.0 * sc.orig_tp / max(1, sc.orig_total), 1)

        tot_vhits = 0
        for fam, evs in variant_sets.items():
            hm = _match_sqlite(sql, evs)
            c = sum(hm)
            sc.variant_hits[fam] = c
            tot_vhits += c
        sc.variant_recall = round(100.0 * tot_vhits / max(1, sc.variant_total), 1)

        ben_m = _match_sqlite(sql, benign_events)
        sc.benign_fp = sum(ben_m)
        sc.benign_fpr = round(100.0 * sc.benign_fp / max(1, sc.benign_total), 2)
    except Exception as exc:
        sc.error = f"SQLite execution error: {type(exc).__name__}: {exc}"
        sc.sqlite_compiled = False
    return sc
