"""Deterministic syntax-normalization test transforms for auditing Sigma rule brittleness.

Purely offline string transforms applied to recorded Windows process_creation telemetry
fields (`CommandLine`, `Image`) to test whether static Sigma detection rules break on
benign parser-equivalent command-line formatting differences (extra spaces, quoting,
path casing, short flag ordering). Does NOT generate or execute payloads.
"""
from __future__ import annotations

import copy
import re
from typing import Any

VARIANT_FAMILIES = (
    "extra_whitespace",
    "flag_quoting",
    "mixed_casing",
    "arg_reordering",
    "renamed_binary_path",
)


def _swap_case(text: str) -> str:
    return "".join(ch.upper() if i % 2 else ch.lower() for i, ch in enumerate(text))


def generate_variants(event: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Produce 5 parser-equivalent syntax-normalized variants of a process_creation event."""
    cmd = str(event.get("CommandLine") or "").strip()
    img = str(event.get("Image") or "").strip()
    out: dict[str, dict[str, Any]] = {}

    # 1. Extra whitespace between tokens (breaks exact contiguous substring rules)
    ev1 = copy.deepcopy(event)
    if cmd:
        ev1["CommandLine"] = re.sub(r"\s+", "  ", cmd)
    out["extra_whitespace"] = ev1

    # 2. Benign quoting around flags/arguments (standard Windows CreateProcess parsing)
    ev2 = copy.deepcopy(event)
    if cmd:
        parts = cmd.split()
        if len(parts) > 1:
            quoted = [parts[0]] + [f'"{p}"' if (not p.startswith('"') and len(p) > 2) else p for p in parts[1:]]
            ev2["CommandLine"] = " ".join(quoted)
    out["flag_quoting"] = ev2

    # 3. Mixed casing on Image and CommandLine (tests case-sensitive rules / |cased)
    ev3 = copy.deepcopy(event)
    if cmd:
        ev3["CommandLine"] = _swap_case(cmd)
    if img:
        ev3["Image"] = _swap_case(img)
    out["mixed_casing"] = ev3

    # 4. Flag / argument reordering (tests rigid single-string ordered matches)
    ev4 = copy.deepcopy(event)
    if cmd:
        parts = cmd.split()
        if len(parts) >= 3:
            ev4["CommandLine"] = " ".join([parts[0]] + list(reversed(parts[1:])))
    out["arg_reordering"] = ev4

    # 5. Relocated/renamed binary path while preserving OriginalFileName (tests Image-only brittleness)
    ev5 = copy.deepcopy(event)
    if img:
        base = img.rsplit("\\", 1)[-1]
        if not ev5.get("OriginalFileName") and base.lower().endswith(".exe"):
            ev5["OriginalFileName"] = base
        ev5["Image"] = r"C:\Users\Public\AppData\Local\Temp\svctool.exe"
        if cmd:
            ev5["CommandLine"] = re.sub(re.escape(base), "svctool.exe", cmd, count=1, flags=re.I)
    out["renamed_binary_path"] = ev5

    return out
