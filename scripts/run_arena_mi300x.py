#!/usr/bin/env python3
"""Purple-team offline SigmaHQ brittleness audit & Blue LLM rule hardening benchmark (MI300X)."""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sigma_arena.evaluator import evaluate_rule_on_arena
from sigma_arena.variants import VARIANT_FAMILIES, generate_variants

BLUE_SYSTEM = """You are a senior Blue-Team Detection Engineer hardening an existing SigmaHQ YAML rule.
Output ONLY ONE valid, deployable Sigma YAML rule (no markdown prose outside YAML).

Hardening rules:
- Preserve the rule's intent and valid UUIDv4 id, logsource, tags, and level.
- Close syntax brittleness against parser-equivalent command-line formatting (extra spaces, quoted args, argument reordering, mixed casing, or renamed binary paths using `OriginalFileName` alongside `Image`).
- Break fragile multi-word contiguous CommandLine strings into independent `CommandLine|contains|all` tokens where appropriate.
- Do NOT over-broaden into wildcard spam (`*`, `.*`) or generic commands that fire on benign Windows Server 2022 Active Directory telemetry."""


def parse_evtx_proc_create(fp: Path, max_events: int = 300) -> list[dict[str, Any]]:
    from Evtx.Evtx import Evtx
    out: list[dict[str, Any]] = []
    with Evtx(str(fp)) as log:
        for rec in log.records():
            if len(out) >= max_events:
                break
            xml = rec.xml()
            m_eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)
            if not m_eid or m_eid.group(1) not in ("1", "4688"):
                continue
            ev: dict[str, Any] = {"EventID": m_eid.group(1)}
            for m in re.finditer(r'<Data Name="([^"]+)">([^<]*)</Data>', xml):
                ev[m.group(1)] = m.group(2)
            if ev.get("NewProcessName") and not ev.get("Image"):
                ev["Image"] = ev["NewProcessName"]
            if ev.get("Image") and ev.get("CommandLine"):
                out.append(ev)
    return out


def load_real_proc_events(real_dir: Path, *, max_otrf_zips: int = 80, max_evtx_files: int = 60) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load real process_creation attack events (OTRF + EVTX-ATTACK-SAMPLES) and Win2022 AD benign."""
    attacks: list[dict[str, Any]] = []
    seen_zips: set[str] = set()
    otrf_root = real_dir / "otrf" / "datasets" / "atomic" / "windows"
    if otrf_root.exists():
        for zp in sorted(otrf_root.rglob("*.zip")):
            if zp.name in seen_zips:
                continue
            seen_zips.add(zp.name)
            if len(seen_zips) > max_otrf_zips:
                break
            try:
                with zipfile.ZipFile(zp) as zf:
                    jnames = [n for n in zf.namelist() if n.endswith(".json")]
                    if not jnames:
                        continue
                    added = 0
                    for ln in zf.read(jnames[0]).decode("utf-8", errors="replace").splitlines()[:500]:
                        if not ln.strip():
                            continue
                        try:
                            ev = json.loads(ln)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(ev, dict):
                            continue
                        eid = str(ev.get("EventID") or "")
                        if eid in ("1", "4688") and ev.get("Image") and ev.get("CommandLine"):
                            attacks.append(ev)
                            added += 1
                            if added >= 8:
                                break
            except Exception:
                continue

    evtx_dir = real_dir / "evtx_attacks"
    if evtx_dir.exists():
        count = 0
        for fp in sorted(evtx_dir.rglob("*.evtx")):
            if count >= max_evtx_files:
                break
            try:
                evs = parse_evtx_proc_create(fp, max_events=40)
                if evs:
                    attacks.extend(evs[:8])
                    count += 1
            except Exception:
                continue

    benign: list[dict[str, Any]] = []
    for bf in sorted((real_dir / "benign").rglob("*Sysmon*.evtx"))[:2]:
        try:
            benign.extend(parse_evtx_proc_create(bf, max_events=500))
        except Exception:
            continue
    return attacks, benign[:500]


def find_matching_sigmahq_rules(
    rules_dir: Path,
    attacks: list[dict[str, Any]],
    benign: list[dict[str, Any]],
    *,
    max_scan: int = 900,
    max_arena_rules: int = 25,
) -> list[dict[str, Any]]:
    """Select real SigmaHQ process_creation rules that fire on >=1 real attack event with <=2% benign FPR."""
    pc_dir = rules_dir / "process_creation"
    files = sorted(pc_dir.rglob("*.yml")) if pc_dir.exists() else sorted(rules_dir.rglob("*.yml"))
    rng = random.Random(42)
    rng.shuffle(files)

    selected: list[dict[str, Any]] = []
    empty_v = {f: [] for f in VARIANT_FAMILIES}
    for fp in files[:max_scan]:
        if len(selected) >= max_arena_rules:
            break
        ytxt = fp.read_text(encoding="utf-8", errors="replace")
        sc = evaluate_rule_on_arena(ytxt, attacks, empty_v, benign)
        if not (sc.valid_pysigma and sc.sqlite_compiled and sc.orig_tp >= 1 and sc.benign_fpr <= 2.0):
            continue
        # Collect exact matched attack events for this rule
        matched_orig: list[dict[str, Any]] = []
        for ev in attacks:
            s1 = evaluate_rule_on_arena(ytxt, [ev], empty_v, [])
            if s1.orig_tp == 1:
                matched_orig.append(ev)
                if len(matched_orig) >= 6:
                    break
        if not matched_orig:
            continue
        vmap: dict[str, list[dict[str, Any]]] = {f: [] for f in VARIANT_FAMILIES}
        for ev in matched_orig:
            vs = generate_variants(ev)
            for fam in VARIANT_FAMILIES:
                vmap[fam].append(vs[fam])
        base_sc = evaluate_rule_on_arena(ytxt, matched_orig, vmap, benign)
        doc = yaml.safe_load(ytxt) or {}
        selected.append({
            "rule_file": fp.name,
            "title": str(doc.get("title") or fp.stem),
            "yaml_text": ytxt,
            "orig_events": matched_orig,
            "variant_sets": vmap,
            "baseline_score": base_sc.__dict__,
        })
    return selected


def call_vllm(base_url: str, model: str, user_prompt: str) -> tuple[str, float]:
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": BLUE_SYSTEM},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.1,
        "max_tokens": 900,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return data["choices"][0]["message"]["content"], time.perf_counter() - t0


def summarize_arena(items: list[dict[str, Any]], key: str) -> dict[str, Any]:
    n = max(1, len(items))
    valid = sum(1 for it in items if it[key]["valid_pysigma"])
    sql_ok = sum(1 for it in items if it[key]["sqlite_compiled"])
    clean = sum(1 for it in items if it[key]["hygiene_clean"])
    orig_r = sum(it[key]["orig_recall"] for it in items) / n
    var_r = sum(it[key]["variant_recall"] for it in items) / n
    fpr = sum(it[key]["benign_fpr"] for it in items) / n
    # Per-variant-family detection & evasion rates
    fam_stats: dict[str, dict[str, float]] = {}
    for fam in VARIANT_FAMILIES:
        tot = sum(len(it["variant_sets"][fam]) for it in items)
        hit = sum(it[key]["variant_hits"].get(fam, 0) for it in items)
        det_pct = round(100.0 * hit / max(1, tot), 1)
        fam_stats[fam] = {"detected_pct": det_pct, "evasion_pct": round(100.0 - det_pct, 1), "hits": hit, "total": tot}
    return {
        "n_rules": len(items),
        "valid_pysigma_pct": round(100.0 * valid / n, 1),
        "sqlite_compiled_pct": round(100.0 * sql_ok / n, 1),
        "hygiene_clean_pct": round(100.0 * clean / n, 1),
        "mean_orig_recall_pct": round(orig_r, 1),
        "mean_variant_recall_pct": round(var_r, 1),
        "mean_evasion_pct": round(100.0 - var_r, 1),
        "mean_benign_fpr_pct": round(fpr, 2),
        "by_variant_family": fam_stats,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--real-dir", type=Path, default=Path("real_data"))
    ap.add_argument("--base-url", default="http://127.0.0.1:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--max-rules", type=int, default=20)
    ap.add_argument("--out", type=Path, default=Path("results"))
    args = ap.parse_args()

    attacks, benign = load_real_proc_events(args.real_dir)
    print(f"Loaded real process_creation telemetry: attacks={len(attacks)} | Win2022 benign={len(benign)}")

    arena_rules = find_matching_sigmahq_rules(
        args.real_dir / "sigmahq" / "rules" / "windows",
        attacks,
        benign,
        max_arena_rules=args.max_rules,
    )
    print(f"Selected {len(arena_rules)} active real SigmaHQ rules firing on real telemetry.")

    base_summary = summarize_arena(arena_rules, "baseline_score")
    print(
        f"[SigmaHQ baseline] orig_recall={base_summary['mean_orig_recall_pct']}% | "
        f"variant_recall={base_summary['mean_variant_recall_pct']}% (evasion={base_summary['mean_evasion_pct']}%) | "
        f"Win2022 FPR={base_summary['mean_benign_fpr_pct']}%"
    )
    for fam, st in base_summary["by_variant_family"].items():
        print(f"   {fam:20s}: detected={st['detected_pct']:5.1f}% | evasion={st['evasion_pct']:5.1f}% ({st['hits']}/{st['total']})")

    lats: list[float] = []
    for item in arena_rules:
        bs = item["baseline_score"]
        missed_fams = [f for f in VARIANT_FAMILIES if bs["variant_hits"].get(f, 0) < len(item["variant_sets"][f])]
        sample_orig = {k: item["orig_events"][0].get(k) for k in ("Image", "OriginalFileName", "CommandLine", "ParentImage") if item["orig_events"][0].get(k)}
        missed_examples = {
            f: {k: item["variant_sets"][f][0].get(k) for k in ("Image", "OriginalFileName", "CommandLine") if item["variant_sets"][f][0].get(k)}
            for f in missed_fams[:3]
        }
        prompt = (
            f"Original SigmaHQ rule (`{item['rule_file']}`):\n```yaml\n{item['yaml_text'][:2200]}\n```\n\n"
            f"Observed real Windows attack event that matched:\n{json.dumps(sample_orig, indent=2)}\n\n"
            f"Parser-equivalent syntax variants that EVADED the original rule ({', '.join(missed_fams) or 'none'}):\n"
            f"{json.dumps(missed_examples, indent=2)}\n\n"
            "Output ONLY the hardened Sigma YAML rule."
        )
        raw_yaml, dt = call_vllm(args.base_url, args.model, prompt)
        lats.append(dt)
        hsc = evaluate_rule_on_arena(raw_yaml, item["orig_events"], item["variant_sets"], benign)
        item["hardened_score"] = hsc.__dict__
        item["latency_s"] = round(dt, 2)

    hard_summary = summarize_arena(arena_rules, "hardened_score")
    # Strict accepted rules: must compile, pass hygiene, keep >=90% orig recall, AND <=2% Win2022 FPR
    accepted = [
        it for it in arena_rules
        if it["hardened_score"]["sqlite_compiled"]
        and it["hardened_score"]["hygiene_clean"]
        and it["hardened_score"]["orig_recall"] >= 90.0
        and it["hardened_score"]["benign_fpr"] <= 2.0
    ]
    strict_var = (
        sum(
            it["hardened_score"]["variant_recall"] if it in accepted else it["baseline_score"]["variant_recall"]
            for it in arena_rules
        ) / max(1, len(arena_rules))
    )
    print(
        f"[{args.model:26s}] pyS={hard_summary['valid_pysigma_pct']}% sql={hard_summary['sqlite_compiled_pct']}% "
        f"clean={hard_summary['hygiene_clean_pct']}% | orig={hard_summary['mean_orig_recall_pct']}% "
        f"var={hard_summary['mean_variant_recall_pct']}% | FPR={hard_summary['mean_benign_fpr_pct']}% | "
        f"CI-gated accepted={len(accepted)}/{len(arena_rules)} -> gated_var_recall={strict_var:.1f}%"
    )

    args.out.mkdir(parents=True, exist_ok=True)
    safe = args.model.replace("/", "_").replace(":", "_")
    out_file = args.out / f"arena_{safe}.json"
    out_payload = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "model": args.model,
        "n_attacks_scanned": len(attacks),
        "n_benign_win2022": len(benign),
        "sigmahq_baseline": base_summary,
        "blue_hardened_raw": hard_summary,
        "ci_gated_accepted": len(accepted),
        "ci_gated_total": len(arena_rules),
        "ci_gated_variant_recall_pct": round(strict_var, 1),
        "ci_gated_evasion_pct": round(100.0 - strict_var, 1),
        "avg_latency_s": round(sum(lats) / max(1, len(lats)), 2),
        "per_rule": [
            {
                "rule_file": it["rule_file"],
                "title": it["title"],
                "baseline": it["baseline_score"],
                "hardened": it["hardened_score"],
            }
            for it in arena_rules
        ],
    }
    out_file.write_text(json.dumps(out_payload, indent=2), encoding="utf-8")
    print(f"Saved -> {out_file}")


if __name__ == "__main__":
    main()
