# sigma-evasion-arena-rocm

Offline purple-team detection engineering benchmark: audits real **`SigmaHQ/sigma`** Windows `process_creation` rules against 5 parser-equivalent syntax-normalization families purely offline in `pySigma` + `SQLite` (zero live execution, zero malware, zero external targets), then evaluates **Blue-Team LLM rule hardening** (`Qwen2.5-7B / 32B / 72B-Instruct`, AMD Instinct MI300X, `ROCm 10.2`) gated by real **Win2022 AD benign telemetry** (`NextronSystems/evtx-baseline` `v0.8.5`).

## How the Purple-Team Loop Works
1. **Select active real rules:** Scans real `SigmaHQ/sigma` `process_creation` rules and keeps rules that fire on real `OTRF/Security-Datasets` or `EVTX-ATTACK-SAMPLES` events with `<= 2.0%` Win2022 AD benign FPR.
2. **Audit brittleness offline (5 syntax-normalization families):**
   - `extra_whitespace` (multiple spaces between arguments)
   - `flag_quoting` (standard Windows quoted arguments)
   - `mixed_casing` (mixed case on `Image` and `CommandLine`)
   - `arg_reordering` (reversed CLI arguments)
   - `renamed_binary_path` (relocated binary path while preserving `OriginalFileName`)
3. **Blue-Team LLM Hardening + Deterministic CI Gate:** Prompts unquantized `bf16` models to patch each brittle rule, then accepts a hardened rule **only** if it:
   - Compiles strictly under `pysigma==2.5.0` + `pysigma-backend-sqlite==2.3.0`
   - Passes anti-cheat hygiene (rejects wildcard spam & envelope-only shortcuts)
   - Preserves `>= 90%` original attack recall
   - Keeps Win2022 AD benign FPR `<= 2.0%`

## Local CPU Unit Tests
```powershell
..\sigma-rlvr-rocm\.venv\Scripts\python.exe -m pytest -v
```
Runs 100% locally on harmless synthetic fixtures (no real `.evtx` captures on Windows).
